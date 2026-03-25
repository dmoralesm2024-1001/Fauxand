from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List, Optional
from functools import lru_cache


class Settings(BaseSettings):
    APP_NAME: str = "Fauxand"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    DATABASE_URL: str
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 0
    REDIS_URL: str
    REDIS_CACHE_EXPIRE: int = 3600
    CELERY_BROKER_URL: str
    CELERY_RESULT_BACKEND: str
    BACKEND_CORS_ORIGINS: List[str] = []
    MAX_UPLOAD_SIZE: int = 26214400
    ALLOWED_EXTENSIONS: List[str] = [".eml", ".msg"]
    VIRUSTOTAL_API_KEY: Optional[str] = None
    SHODAN_API_KEY: Optional[str] = None
    ABUSEIPDB_API_KEY: Optional[str] = None
    URLSCAN_API_KEY: Optional[str] = None
    OTX_API_KEY: Optional[str] = None
    PHISHING_SCORE_THRESHOLD: int = 70
    MALWARE_SCORE_THRESHOLD: int = 80
    SPAM_SCORE_THRESHOLD: int = 60
    ADMIN_USERNAME: str = "admin"
    ADMIN_PASSWORD: str = "admin1234"

    model_config = SettingsConfigDict(
        env_file=".env",
        case_sensitive=True,
        extra="ignore"
    )


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
