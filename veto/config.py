"""Validated environment configuration."""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_prefix="VETO_", extra="ignore"
    )

    database_url: str = "postgresql+psycopg://veto:veto_dev_only@localhost:5435/veto"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:3b"
    policy_file: str = "policies/default.yaml"
    environment: str = "local"
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    require_presidio: bool = True
    nlp_backend: Literal["native", "wsl"] = "native"
    token_employee: str = ""
    token_hr_manager: str = ""
    token_finance_analyst: str = ""
    token_auditor: str = ""
    token_admin: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()
