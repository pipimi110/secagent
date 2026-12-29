"""The generic model-driven tool-calling loop.

Key property: the controller does not know *which* tool should come next.  It
only offers the tool schemas, executes whatever the model requests, and stops
when the model calls its terminal tool or a budget is exhausted.
"""

from __future__ import annotations

import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .config import Config
from .llm import LLMClient, LLMError, LLMResponse, parse_tool_arguments
from .tools import Tool, ToolError, ToolContext
from .util import estimate_chars, now_iso, to_json, truncate


@dataclass
class AgentResult:
    role: str
    messages: List[dict] = field(default_factory=list)
    final: Optional[dict] = None
    stop_reason: str = ""
    error: str = ""
    turns: int = 0
    usage: Dict[str, int] = field(default_factory=dict)
    events: List[dict] = field(default_factory=list)
    stats: Dict[str, int] = field(default_factory=dict)
    files_read: Dict[str, int] = field(default_factory=dict)
    probes: List[dict] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""


class ToolAgent:
    def __init__(
        self,
        config: Config,
        role: str,
        system_prompt: str,
        user_prompt: str,
        tools_impl: Any,
        tools: List[Tool],
        llm: Any,
        max_turns: int,
        temperature: float = 0.0,
        verbose: bool = False,
        event_callback: Optional[Callable[[dict], None]] = None,
    ):
        self.config = config
        self.role = role
        self.system_prompt = system_prompt
        self.user_prompt = user_prompt
        self.tools_impl = tools_impl
        self.tools = tools
        self.tool_map = {t.name: t for t in tools}
        self.llm = llm
        self.max_turns = max_turns
        self.temperature = temperature
        self.verbose = verbose
        self.event_callback = event_callback
        self.result = AgentResult(role=role, started_at=now_iso())
        self._reminded: set = set()

    # --------------------------------------------------------------- events
    def _emit(self, event: dict) -> None:
        event = dict(event)
        event.setdefault("ts", now_iso())
        self.result.events.append(event)
        if self.event_callback:
            try:
                self.event_callback(event)
            except Exception:
                pass
        if self.verbose:
            kind = event.get("type")
            if kind == "assistant":
                calls = [c["name"] for c in event.get("tool_calls", [])] or ["<text>"]
                print(f"[{self.role}] turn {event.get('turn')}: {', '.join(calls)}", flush=True)
            elif kind == "tool_result":
                print(f"[{self.role}]   -> {event.get('name')} ({event.get('duration_ms')} ms, {event.get('result_chars')} chars)", flush=True)
            elif kind in ("stop", "error", "compaction"):
                print(f"[{self.role}] {kind}: {event.get('reason', event.get('error', ''))}", flush=True)

    # -------------------------------------------------------------- context
    def _compact_if_needed(self, messages: List[dict]) -> None:
        if estimate_chars(messages) <= self.config.max_context_chars:
            return
        tool_indices = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
        keep = self.config.keep_recent_tool_results
        candidates = tool_indices[:-keep] if keep > 0 else tool_indices
        removed_chars = 0
        removed = 0
        for i in candidates:
            content = str(messages[i].get("content") or "")
            if content.startswith("[compacted"):
                continue
            removed_chars += len(content)
            messages[i]["content"] = (
                f"[compacted: 早期工具结果已省略（原 {len(content)} 字符）。"
                "如需该内容请重新调用工具。]"
            )
            removed += 1
            if estimate_chars(messages) <= self.config.max_context_chars:
                break
        if removed:
            self._emit(
                {
                    "type": "compaction",
                    "reason": "context_budget",
                    "compacted_tool_results": removed,
                    "removed_chars": removed_chars,
                    "estimated_chars": estimate_chars(messages),
                }
            )

    # -------------------------------------------------------------- budget
    @staticmethod
    def _has_called_tool(messages: List[dict], tool_name: str) -> bool:
        """Check if a specific tool has been called in the conversation."""
        for m in messages:
            if m.get("role") == "assistant":
                for tc in m.get("tool_calls", []):
                    if tc.get("name") == tool_name or (isinstance(tc.get("function"), dict) and tc["function"].get("name") == tool_name):
                        return True
            if m.get("role") == "tool" and m.get("name") == tool_name:
                return True
        return False

    def _maybe_remind(self, messages: List[dict], turn: int) -> None:
        """Soft budget guardrail: still lets the model choose every tool.

        Without this, a thorough model can spend an entire turn budget reading
        files and only start submitting when the budget is exhausted.
        """
        if self.max_turns < 4:
            return
        
        # Mandatory ast_scan check (analyst only, first 5 turns)
        if self.role == "analyst" and turn <= 5 and "ast_scan_nudge" not in self._reminded:
            if not self._has_called_tool(messages, "ast_scan"):
                text = (
                    f"⚠️ 强制提醒（第 {turn} 轮）：你尚未调用 ast_scan。"
                    "这是强制步骤——请立即调用 ast_scan(min_severity='LOW') 获取 AST 预扫描结果，"
                    "然后对每条发现用 read_file 确认并 submit_finding。处理完所有 AST 发现后才能自主探索。"
                )
                messages.append({"role": "user", "content": text})
                self._reminded.add("ast_scan_nudge")
                self._emit({"type": "mandatory_reminder", "turn": turn, "text": text})
                return
        for frac, label in ((0.55, "budget_55"), (0.75, "budget_75"), (0.90, "budget_90")):
            if label in self._reminded:
                continue
            trigger = max(1, int(round(self.max_turns * frac)))
            if turn < trigger:
                continue
            ctx = self.tools_impl.ctx
            if ctx.finished:
                return
            remaining = max(0, self.max_turns - turn + 1)
            last_chance = frac >= 0.90
            tail = (
                f"这是收尾阶段，最多还有 {remaining} 轮：不要开始新的大范围调查，下一轮必须调用 finish（可先提交已核实发现）。"
                if last_chance
                else "请优先提交已核实发现；覆盖主要范围后请及时 finish，并如实写明覆盖范围与未决问题。"
            )
            if self.role == "reviewer":
                reviews = getattr(self.tools_impl, "reviews", [])
                all_ids = [f.get("id") for f in getattr(self.tools_impl, "findings", [])]
                done_ids = {r.get("finding_id") for r in reviews}
                pending = [i for i in all_ids if i not in done_ids]
                if pending:
                    text = (
                        f"轮次提醒（第 {turn}/{self.max_turns} 轮，约 {int(frac * 100)}% 预算）："
                        f"已复核 {len(reviews)}/{len(all_ids)} 条，仍需复核 {pending}。"
                        "请优先对剩余条目逐条调用 submit_review，完成后调用 finish_review。"
                    )
                    if last_chance:
                        text += f" 还剩约 {remaining} 轮，优先处理最关键的 pending 条目；全部完成后必须调用 finish_review。"
                else:
                    text = (
                        f"轮次提醒（第 {turn}/{self.max_turns} 轮）：所有 {len(all_ids)} 条发现均已复核，"
                        "请立即调用 finish_review，不要再做额外阅读。"
                    )
            else:
                text = (
                    f"轮次提醒（第 {turn}/{self.max_turns} 轮，约 {int(frac * 100)}% 预算）："
                    f"当前已登记 {len(ctx.findings)} 条发现，剩余约 {remaining} 轮。"
                    "请优先把已核实的发现 submit_finding（每条发现一条），不要等待批量提交；" + tail
                )
            messages.append({"role": "user", "content": text})
            self._reminded.add(label)
            self._emit({"type": "budget_reminder", "turn": turn, "label": label, "text": text})
            return

    # ------------------------------------------------------------------ loop
    def run(self) -> AgentResult:
        messages: List[dict] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": self.user_prompt},
        ]
        tool_schemas = [t.openai_schema() for t in self.tools]
        total_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        nudge_count = 0
        stop_reason = "max_turns"
        error_text = ""
        turn = 0
        try:
            for turn in range(1, self.max_turns + 1):
                self._maybe_remind(messages, turn)
                self._compact_if_needed(messages)
                force_tool = None
                if turn >= self.max_turns and not self.tools_impl.ctx.finished:
                    terminal = "finish" if self.role != "reviewer" else "finish_review"
                    if any(t.name == terminal for t in self.tools):
                        force_tool = terminal
                        self._emit(
                            {
                                "type": "forced_terminal",
                                "turn": turn,
                                "tool": terminal,
                                "reason": "last_turn_without_finish",
                            }
                        )
                try:
                    resp: LLMResponse = self.llm.chat(
                        messages,
                        tools=tool_schemas,
                        temperature=self.temperature,
                        force_tool=force_tool,
                    )
                except LLMError:
                    if not force_tool:
                        raise
                    # Some OpenAI-compatible servers don't implement forced
                    # tool_choice; fall back to a normal call on the last turn.
                    self._emit(
                        {
                            "type": "forced_terminal_fallback",
                            "turn": turn,
                            "reason": "forced tool_choice rejected by provider",
                        }
                    )
                    force_tool = None
                    resp = self.llm.chat(
                        messages,
                        tools=tool_schemas,
                        temperature=self.temperature,
                    )
                usage = resp.usage or {}
                for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
                    total_usage[k] = total_usage.get(k, 0) + int(usage.get(k, 0) or 0)
                message = dict(resp.message or {})
                message.setdefault("role", "assistant")
                tool_calls = message.get("tool_calls") or []

                self._emit(
                    {
                        "type": "assistant",
                        "turn": turn,
                        "content": (message.get("content") or "")[:4000],
                        "reasoning": (message.get("reasoning_content") or "")[:4000],
                        "tool_calls": [
                            {
                                "id": tc.get("id"),
                                "name": (tc.get("function") or {}).get("name"),
                                "arguments": (tc.get("function") or {}).get("arguments", ""),
                            }
                            for tc in tool_calls
                        ],
                        "usage": usage,
                        "finish_reason": resp.finish_reason,
                        "elapsed_ms": int(resp.elapsed * 1000),
                    }
                )

                if not tool_calls:
                    text = message.get("content") or ""
                    if text:
                        messages.append({"role": "assistant", "content": text})
                    # A model that ends with plain text without finish() is allowed
                    # one reminder, then we stop rather than loop forever.
                    if getattr(self.tools_impl, "ctx", None) is not None and self.tools_impl.ctx.finished:
                        stop_reason = "finished"
                        break
                    nudge_count += 1
                    if nudge_count >= 2 or not text:
                        stop_reason = "no_tool_calls"
                        break
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "你还没有调用 finish/finish_review。如果审计/复核已完成，请调用它；"
                                "否则继续用工具核实尚未检查的部分。不要直接输出最终文本。"
                            ),
                        }
                    )
                    continue

                # Append assistant message exactly as required by the API.
                assistant_msg: Dict[str, Any] = {"role": "assistant", "content": message.get("content") or ""}
                assistant_msg["tool_calls"] = tool_calls
                messages.append(assistant_msg)

                terminal = False
                for tc in tool_calls:
                    tc_id = tc.get("id") or f"call_{turn}_{len(messages)}"
                    fn = tc.get("function") or {}
                    name = fn.get("name") or ""
                    raw_args = fn.get("arguments")
                    started = time.time()
                    args, err = parse_tool_arguments(raw_args)
                    if args is None:
                        result_text = f"ERROR: {err}"
                        self._emit(
                            {
                                "type": "tool_result",
                                "turn": turn,
                                "name": name,
                                "arguments": raw_args,
                                "ok": False,
                                "result": result_text,
                                "result_chars": len(result_text),
                                "duration_ms": int((time.time() - started) * 1000),
                            }
                        )
                        messages.append({"role": "tool", "tool_call_id": tc_id, "content": result_text})
                        continue
                    tool = self.tool_map.get(name)
                    if tool is None:
                        available = ", ".join(sorted(self.tool_map))
                        result_text = f"ERROR: 未知工具 {name!r}。可用工具: {available}"
                    else:
                        try:
                            result_text = tool.handler(**args)
                            if result_text is None:
                                result_text = "(无输出)"
                            result_text = str(result_text)
                        except ToolError as exc:
                            result_text = f"ERROR: {exc}"
                        except TypeError as exc:
                            result_text = f"ERROR: 工具 {name} 参数不匹配: {exc}"
                        except Exception as exc:  # keep the loop alive, report clearly
                            result_text = f"ERROR: 工具 {name} 内部异常: {type(exc).__name__}: {exc}"
                            self._emit({"type": "error", "where": f"tool:{name}", "error": traceback.format_exc()[:3000]})
                    result_text = truncate(result_text, self.config.max_tool_chars)
                    self._emit(
                        {
                            "type": "tool_result",
                            "turn": turn,
                            "name": name,
                            "arguments": raw_args,
                            "ok": not result_text.startswith("ERROR:"),
                            "result": result_text,
                            "result_chars": len(result_text),
                            "duration_ms": int((time.time() - started) * 1000),
                        }
                    )
                    messages.append({"role": "tool", "tool_call_id": tc_id, "content": result_text})
                    if name in ("finish", "finish_review"):
                        terminal = True

                if terminal or self.tools_impl.ctx.finished:
                    stop_reason = "finished"
                    break
        except LLMError as exc:
            stop_reason = "llm_error"
            error_text = str(exc)
            self._emit({"type": "error", "where": "llm", "error": error_text})
        except Exception as exc:  # never lose the trace
            stop_reason = "error"
            error_text = f"{type(exc).__name__}: {exc}"
            self._emit({"type": "error", "where": "agent", "error": traceback.format_exc()[:4000]})

        self.result.messages = messages
        self.result.stop_reason = stop_reason
        self.result.error = error_text
        self.result.turns = turn
        self.result.usage = total_usage
        self.result.final = self.tools_impl.ctx.final
        self.result.stats = dict(self.tools_impl.ctx.stats)
        self.result.files_read = dict(self.tools_impl.ctx.files_read)
        self.result.probes = list(getattr(self.tools_impl.ctx, "probes", []))
        self.result.findings = list(getattr(self.tools_impl.ctx, "findings", []))
        self.result.finished_at = now_iso()
        if self.result.final is None:
            # Derive a usable final record so reports never crash on budget stops.
            last_text = ""
            for m in reversed(messages):
                if m.get("role") == "assistant" and m.get("content"):
                    last_text = m["content"]
                    break
            reason_zh = {
                "max_turns": "达到轮次预算，未显式调用 finish",
                "no_tool_calls": "模型未调用 finish 就结束了输出",
                "llm_error": f"LLM 调用失败: {error_text}",
                "error": f"控制器异常: {error_text}",
                "finished": "正常结束",
            }.get(stop_reason, stop_reason)
            self.result.final = {
                "summary": (last_text or "").strip() or reason_zh,
                "coverage": "",
                "open_questions": reason_zh,
            }
        self._emit(
            {
                "type": "stop",
                "reason": stop_reason,
                "error": error_text,
                "turns": turn,
                "findings": len(self.result.findings),
                "usage": total_usage,
            }
        )
        return self.result
