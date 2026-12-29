"""Minimal OpenAI-compatible chat client (tool calling supported).

Deliberately implemented over httpx instead of a vendor SDK: the only wire
format we need is /chat/completions with `tools`, and this keeps the agent
portable across DeepSeek / OpenAI / local vLLM / Ollama endpoints.
"""

from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx


class LLMError(Exception):
    pass


@dataclass
class LLMResponse:
    message: dict
    usage: dict
    finish_reason: str
    raw: dict
    elapsed: float


class LLMClient:
    def __init__(self, api_base: str, api_key: str, model: str, timeout: float = 180.0, max_retries: int = 2):
        self.api_base = (api_base or "https://api.deepseek.com").rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries
        self._http = httpx.Client(timeout=httpx.Timeout(timeout, connect=20.0))

    @property
    def endpoint(self) -> str:
        if self.api_base.endswith("/chat/completions"):
            return self.api_base
        return self.api_base + "/chat/completions"

    def close(self) -> None:
        self._http.close()

    def chat(
        self,
        messages: List[dict],
        tools: Optional[List[dict]] = None,
        temperature: float = 0.0,
        force_tool: Optional[str] = None,
        max_tokens: Optional[int] = None,
    ) -> LLMResponse:
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if force_tool:
            payload["tool_choice"] = {"type": "function", "function": {"name": force_tool}}
        if max_tokens:
            payload["max_tokens"] = max_tokens
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            started = time.time()
            try:
                resp = self._http.post(self.endpoint, headers=headers, json=payload)
            except Exception as exc:  # network errors
                last_err = exc
                if attempt < self.max_retries:
                    time.sleep(min(2**attempt + random.random(), 8))
                    continue
                raise LLMError(f"LLM 请求失败: {exc}") from exc
            elapsed = time.time() - started
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                time.sleep(min(2**attempt + random.random(), 8))
                continue
            if resp.status_code >= 400:
                raise LLMError(f"LLM HTTP {resp.status_code}: {resp.text[:1200]}")
            try:
                data = resp.json()
            except Exception as exc:
                raise LLMError(f"LLM 返回非 JSON: {resp.text[:500]}") from exc
            choices = data.get("choices") or []
            if not choices:
                raise LLMError(f"LLM 返回没有 choices: {json.dumps(data, ensure_ascii=False)[:800]}")
            choice = choices[0]
            message = choice.get("message") or {}
            return LLMResponse(
                message=message,
                usage=data.get("usage") or {},
                finish_reason=choice.get("finish_reason") or "",
                raw=data,
                elapsed=elapsed,
            )
        raise LLMError(f"LLM 请求失败: {last_err}")


def message_to_record(message: dict) -> dict:
    """Normalize an assistant message into a plain serializable record."""
    out: Dict[str, Any] = {"role": message.get("role", "assistant")}
    if message.get("content") is not None:
        out["content"] = message.get("content")
    if message.get("reasoning_content"):
        out["reasoning_content"] = message.get("reasoning_content")
    if message.get("tool_calls"):
        out["tool_calls"] = message["tool_calls"]
    return out


def parse_tool_arguments(raw: str) -> tuple[Optional[dict], str]:
    if raw is None or raw == "":
        return {}, ""
    if isinstance(raw, dict):
        return raw, ""
    try:
        val = json.loads(raw)
    except Exception as exc:
        return None, f"参数不是合法 JSON: {exc}; 原始参数: {str(raw)[:300]}"
    if not isinstance(val, dict):
        return None, f"参数必须是 JSON 对象，收到 {type(val).__name__}"
    return val, ""
