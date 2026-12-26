
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NETSENTRY_",
        extra="ignore"
    )

    database_url: str = "sqlite:///./database/netsentry.db"
    app_name: str = "NetSentry"
    api_version: str = "1.0.0"


settings = Settings()
