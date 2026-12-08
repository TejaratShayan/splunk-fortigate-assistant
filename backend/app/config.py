"""All site-specific values come from the environment (or a .env file). Nothing is hard-coded."""
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', env_file_encoding='utf-8', extra='ignore')

    # --- SIEM -----------------------------------------------------------------------------
    # "demo" serves synthetic data so the UI can be tried without Splunk.
    splunk_mode: Literal['demo', 'splunk'] = 'demo'
    splunk_base_url: str = ''  # e.g. https://splunk.example.com:8089
    splunk_token: SecretStr | None = None  # preferred: a token of a read-only role
    splunk_username: str = ''
    splunk_password: SecretStr | None = None
    splunk_ca_file: str = ''  # pin a self-signed management certificate
    splunk_verify_tls: bool = True
    splunk_timeout_seconds: float = Field(default=60, ge=5, le=300)

    # --- Data source ------------------------------------------------------------------------
    # Fixed search prefix. Only this text and validated filters reach the SIEM.
    fortigate_search: str = 'index=fortigate sourcetype=fortigate_traffic'
    # Sources an operator may hide with one checkbox (scanners, monitoring). Comma separated.
    excluded_sources: str = ''
    excluded_sources_label: str = 'Exclude monitoring sources'

    # --- Optional LLM (any OpenAI-compatible endpoint: vLLM, Ollama, LiteLLM, OpenAI…) -------
    llm_base_url: str = ''  # e.g. http://localhost:11434/v1 ; empty = no model, user picks the view
    llm_api_key: SecretStr | None = None
    llm_writer_model: str = ''
    llm_reviewer_model: str = ''  # independent reviewer; defaults to the writer model
    llm_timeout_seconds: float = Field(default=60, ge=5, le=300)

    # --- Limits and presentation ------------------------------------------------------------
    rate_limit_per_10_minutes: int = Field(default=15, ge=1, le=1000)
    max_rows: int = Field(default=200, ge=10, le=1000)
    max_days: int = Field(default=30, ge=1, le=90)
    timezone: str = 'UTC'  # IANA name used for "today" and for display
    calendar: Literal['gregory', 'persian'] = 'gregory'  # display calendar in the UI
    # Header set by a trusted reverse proxy with the signed-in user (rate limits per user).
    trusted_user_header: str = ''

    @field_validator('fortigate_search')
    @classmethod
    def _plain_search(cls, value: str) -> str:
        if '|' in value or '`' in value or '[' in value:
            raise ValueError('FORTIGATE_SEARCH must be plain search terms (no pipes, macros or subsearches).')
        return value.strip()

    @property
    def excluded(self) -> list[str]:
        return [item.strip() for item in self.excluded_sources.split(',') if item.strip()]

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_base_url and self.llm_writer_model)


@lru_cache
def get_settings() -> Settings:
    return Settings()
