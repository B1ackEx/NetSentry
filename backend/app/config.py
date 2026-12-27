
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NETSENTRY_",
        env_file=".env",
        extra="ignore"
    )

    database_url: str = "sqlite:///./database/netsentry.db"
    app_name: str = "NetSentry"
    api_version: str = "1.0.0"
    api_key: SecretStr | None = None
    viewer_key: SecretStr | None = None
    nvd_api_key: SecretStr | None = None
    ai_api_key: SecretStr | None = None
    ai_base_url: str = "https://api.groq.com/openai/v1"
    ai_model: str = "openai/gpt-oss-20b"


settings = Settings()
