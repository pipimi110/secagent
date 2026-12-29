"""Runtime configuration, all through explicit options or environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse


SCOPE_CATEGORIES = [
    "xss",
    "access_control",
    "csrf",
    "authentication",
    "injection",
    "file_handling",
    "deserialization",
    "misconfiguration",
    "open_redirect",
    "denial_of_service",
    "crypto",
]


@dataclass
class Config:
    repo: Path
    out: Path
    model: str = "deepseek-chat"
    api_base: str = "https://api.deepseek.com"
    api_key: str = ""
    live_url: Optional[str] = None
    enable_review: bool = True
    max_turns: int = 36
    review_max_turns: int = 24
    temperature: float = 0.0
    request_timeout: float = 180.0
    max_tool_chars: int = 12000
    max_http_chars: int = 3000
    max_context_chars: int = 300000
    keep_recent_tool_results: int = 8
    max_findings: int = 20
    max_evidence_items: int = 5
    review_max_findings: int = 15
    http_timeout: float = 15.0

    @classmethod
    def from_env(cls, repo: Path, out: Path, **overrides) -> "Config":
        env = os.environ
        cfg = cls(
            repo=Path(repo).resolve(),
            out=Path(out).resolve(),
            model=env.get("SECAGENT_MODEL") or env.get("OPENAI_MODEL") or "deepseek-chat",
            api_base=env.get("SECAGENT_API_BASE") or env.get("OPENAI_BASE_URL") or "https://api.deepseek.com",
            api_key=env.get("SECAGENT_API_KEY") or env.get("OPENAI_API_KEY") or env.get("DEEPSEEK_API_KEY") or "",
        )
        for key, value in overrides.items():
            if value is not None and hasattr(cfg, key):
                setattr(cfg, key, value)
        cfg.repo = Path(cfg.repo).resolve()
        cfg.out = Path(cfg.out).resolve()
        if cfg.live_url:
            cfg.live_url = cfg.live_url.rstrip("/")
            parsed = urlparse(cfg.live_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError(f"Invalid live_url: {cfg.live_url}")
        return cfg

    def validate(self) -> None:
        if not self.repo.is_dir():
            raise ValueError(f"Target repository does not exist: {self.repo}")
        if not self.api_key:
            raise ValueError(
                "No API key. Set SECAGENT_API_KEY, OPENAI_API_KEY or DEEPSEEK_API_KEY."
            )
        if not self.api_base:
            raise ValueError("api_base is empty")
        if self.max_turns < 1 or self.review_max_turns < 1:
            raise ValueError("turn budgets must be positive")
        if self.live_url and not self.live_url.startswith(("http://", "https://")):
            raise ValueError("live_url must be http(s)")
