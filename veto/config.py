"""Validated environment configuration."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="VETO_", extra="ignore")

    database_url: str = "postgresql+psycopg://veto:veto_dev_only@localhost:5435/veto"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:3b"
    policy_file: str = "policies/default.yaml"
    environment: str = "local"


@lru_cache
def get_settings() -> Settings:
    return Settings()
