import os
from functools import lru_cache
from dotenv import load_dotenv

load_dotenv()

DEFAULT_DEV_JWT_SECRET = "threatscope-dev-secret-change-in-production"


class Settings:
    PROJECT_NAME: str = "ThreatScope"
    VERSION: str = "2.0.0-alpha.1"
    TAGLINE: str = "See threats. Understand risks. Stay protected."
    ENVIRONMENT: str = os.getenv("THREATSCOPE_ENV", "development")
    IS_PRODUCTION: bool = ENVIRONMENT.lower() in ("production", "prod", "vercel-production")

    # Isolate demo/lab quick-login endpoints from strict production unless explicitly enabled
    ENABLE_DEMO_AUTH: bool = (
        os.getenv(
            "ENABLE_DEMO_AUTH",
            "false" if ENVIRONMENT.lower() in ("production", "prod") else "true",
        ).lower()
        == "true"
    )
    ENABLE_EXTERNAL_ENRICHMENT: bool = (
        os.getenv("ENABLE_EXTERNAL_ENRICHMENT", "true").lower() == "true"
    )

    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite:////tmp/threatscope.db" if os.getenv("VERCEL") else "sqlite:///./threatscope.db",
    )
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    JWT_SECRET: str = os.getenv("JWT_SECRET", DEFAULT_DEV_JWT_SECRET)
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
            "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,http://127.0.0.1:3001,https://threatscope-mcpv.vercel.app,https://threatscope-ashy.vercel.app",
        ).split(",")
        if o.strip()
    ]
    CORS_ORIGIN_REGEX: str = os.getenv(
        "CORS_ORIGIN_REGEX",
        r"^https://threatscope-[a-z0-9-]+\.vercel\.app$",
    )

    @property
    def uses_default_jwt_secret(self) -> bool:
        return self.JWT_SECRET == DEFAULT_DEV_JWT_SECRET


@lru_cache
def get_settings() -> Settings:
    return Settings()
