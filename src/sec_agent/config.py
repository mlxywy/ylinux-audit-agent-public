"""Configuration loading for the security audit agent."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from pydantic import BaseModel, Field


class AgentConfig(BaseModel):
    """Runtime configuration loaded from environment variables / `.env`."""

    llm_api_key: Optional[str] = Field(default=None, repr=False)
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"
    llm_timeout_sec: float = 120.0
    llm_temperature: float = 0.1
    audit_max_steps: int = 35
    verify_max_steps: int = 35

    @classmethod
    def from_env(cls, env_file: Optional[Path] = None) -> "AgentConfig":
        """Load configuration from `.env` (if present) and environment variables."""
        if env_file is not None:
            if env_file.exists():
                load_dotenv(dotenv_path=env_file, override=False)
        else:
            default_env = Path.cwd() / ".env"
            if default_env.exists():
                load_dotenv(dotenv_path=default_env, override=False)

        api_key = (
            os.getenv("LLM_API_KEY")
            or os.getenv("OPENAI_API_KEY")
            or None
        )
        base_url = (
            os.getenv("LLM_BASE_URL")
            or os.getenv("OPENAI_BASE_URL")
            or "https://api.openai.com/v1"
        ).rstrip("/")
        model = os.getenv("LLM_MODEL") or "gpt-4o-mini"

        return cls(
            llm_api_key=api_key.strip() if api_key else None,
            llm_base_url=base_url,
            llm_model=model.strip(),
            llm_timeout_sec=float(os.getenv("LLM_TIMEOUT_SEC", "120")),
            llm_temperature=float(os.getenv("LLM_TEMPERATURE", "0.1")),
            audit_max_steps=int(os.getenv("AUDIT_MAX_STEPS", "35")),
            verify_max_steps=int(os.getenv("VERIFY_MAX_STEPS", "35")),
        )

    def require_api_key(self) -> str:
        """Return configured API key or raise a clear configuration error."""
        if not self.llm_api_key or self.llm_api_key == "your-api-key-here":
            raise ValueError(
                "Missing LLM_API_KEY (or OPENAI_API_KEY). "
                "Copy `.env.example` to `.env` and set your OpenAI-compatible API key."
            )
        return self.llm_api_key
