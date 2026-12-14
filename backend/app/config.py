"""Runtime configuration for the AgentSec backend.

Settings come from environment variables (see .env.example at the repository root); a
production environment refuses insecure defaults such as the bootstrap password.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=False)

PRODUCTION_FRONTEND_ORIGIN = "https://agentsec-ai.vercel.app"
LOCAL_FRONTEND_ORIGIN = "http://localhost:5173"


def _cors_origins() -> tuple[str, ...]:
    configured = (
        item.strip()
        for item in os.getenv("AGENTSEC_CORS_ORIGINS", LOCAL_FRONTEND_ORIGIN).split(",")
    )
    return tuple(dict.fromkeys((*filter(None, configured), LOCAL_FRONTEND_ORIGIN, PRODUCTION_FRONTEND_ORIGIN)))


@dataclass(frozen=True)
class Settings:
    environment: str = os.getenv("AGENTSEC_ENV", "development")
    database_url: str | None = os.getenv("DATABASE_URL") or None
    database_path: str = os.getenv("AGENTSEC_DATABASE_PATH", "agentsec.db")
    secret_key: str = os.getenv("AGENTSEC_SECRET_KEY", "development-only-change-me-32-bytes")
    bootstrap_admin: str = os.getenv("AGENTSEC_BOOTSTRAP_ADMIN", "admin")
    bootstrap_password: str = os.getenv("AGENTSEC_BOOTSTRAP_PASSWORD", "change-me-in-production")
    cors_origins: tuple[str, ...] = _cors_origins()
    # LLM investigation. Provider: disabled | deterministic | openai_compatible | anthropic.
    # "disabled" and "deterministic" both use the deterministic policy provider.
    llm_provider: str = os.getenv("AGENTSEC_LLM_PROVIDER", "disabled")
    llm_api_key: str = os.getenv("AGENTSEC_LLM_API_KEY", "")
    llm_base_url: str = os.getenv("AGENTSEC_LLM_BASE_URL", "http://localhost:11434/v1")
    llm_model: str = os.getenv("AGENTSEC_LLM_MODEL", "qwen2.5:7b-instruct")
    llm_timeout_seconds: float = float(os.getenv("AGENTSEC_LLM_TIMEOUT_SECONDS", "60"))
    # Defense preset, see app/llm/defenses.py. structured_gated or full are recommended.
    llm_defense: str = os.getenv("AGENTSEC_LLM_DEFENSE", "structured_gated")
    # Mask credential-like substrings in attacker-authored text before it is sent to a hosted model.
    redact_secrets: bool = os.getenv("AGENTSEC_REDACT_SECRETS", "true").lower() in {"1", "true", "yes"}
    # Comma-separated targets that automated recommendations may never act on.
    protected_targets: tuple[str, ...] = tuple(
        item.strip() for item in os.getenv("AGENTSEC_PROTECTED_TARGETS", "").split(",") if item.strip()
    )

    def validate(self) -> None:
        if self.llm_provider not in {"disabled", "deterministic", "openai_compatible", "anthropic"}:
            raise RuntimeError("AGENTSEC_LLM_PROVIDER is not a supported provider")
        from .llm.defenses import PRESETS
        if self.llm_defense not in PRESETS:
            raise RuntimeError(f"AGENTSEC_LLM_DEFENSE must be one of {sorted(PRESETS)}")
        if self.environment == "production" and self.llm_defense not in {"structured_gated", "full"} \
                and self.llm_provider not in {"disabled", "deterministic"}:
            raise RuntimeError("Production LLM investigation requires AGENTSEC_LLM_DEFENSE=structured_gated or full")
        if self.environment == "production":
            if len(self.secret_key) < 32 or "change" in self.secret_key.lower():
                raise RuntimeError("AGENTSEC_SECRET_KEY must be a strong production secret")
            if len(self.bootstrap_password) < 12 or "change" in self.bootstrap_password.lower():
                raise RuntimeError("Bootstrap password must be strong and changed in production")
            if not self.bootstrap_admin.strip():
                raise RuntimeError("AGENTSEC_BOOTSTRAP_ADMIN must not be empty")


settings = Settings()

