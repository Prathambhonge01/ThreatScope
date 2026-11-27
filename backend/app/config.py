import os
from functools import lru_cache
from dotenv import load_dotenv

load_dotenv()


class Settings:
    PROJECT_NAME: str = "ThreatScope"
    VERSION: str = "1.3.0"
    TAGLINE: str = "See threats. Understand risks. Stay protected."
    ENVIRONMENT: str = os.getenv("THREATSCOPE_ENV", "live-feeds")

    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite:////tmp/threatscope.db" if os.getenv("VERCEL") else "sqlite:///./threatscope.db",
    )
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    JWT_SECRET: str = os.getenv("JWT_SECRET", "threatscope-dev-secret-change-in-production")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "720"))

    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    OTX_API_KEY: str = os.getenv("OTX_API_KEY", "")

    OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3.1")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")

    MAX_IMPORT_BYTES: int = int(os.getenv("MAX_IMPORT_BYTES", str(5 * 1024 * 1024)))

    CORS_ORIGINS: list[str] = [
        o.strip()
        for o in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,http://127.0.0.1:3001",
        ).split(",")
        if o.strip()
    ]


@lru_cache
def get_settings() -> Settings:
    return Settings()
