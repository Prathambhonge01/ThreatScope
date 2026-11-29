import os
from functools import lru_cache
from dotenv import load_dotenv

load_dotenv()

DEFAULT_DEV_JWT_SECRET = "threatscope-dev-secret-change-in-production"


class ConfigurationError(RuntimeError):
    """Raised when production startup detects unsafe security configuration."""


class Settings:
    PROJECT_NAME: str = "ThreatScope"
    VERSION: str = "3.0.0-alpha.1"
    TAGLINE: str = "See threats. Understand risks. Stay protected."

    def __init__(self) -> None:
        self.ENVIRONMENT: str = os.getenv("THREATSCOPE_ENV", "development")
        env_lower = self.ENVIRONMENT.lower()
        self.IS_PRODUCTION: bool = env_lower in ("production", "prod", "vercel-production")
        self.STRICT_PRODUCTION: bool = env_lower in ("production", "prod")

        # Isolate demo/lab quick-login endpoints from strict production unless explicitly enabled
        self.ENABLE_DEMO_AUTH: bool = (
            os.getenv(
                "ENABLE_DEMO_AUTH",
                "false" if self.STRICT_PRODUCTION else "true",
            ).lower()
            == "true"
        )
        self.ENABLE_EXTERNAL_ENRICHMENT: bool = (
            os.getenv("ENABLE_EXTERNAL_ENRICHMENT", "true").lower() == "true"
        )
        self.ALLOW_SQLITE_IN_PRODUCTION: bool = (
            os.getenv("ALLOW_SQLITE_IN_PRODUCTION", "false").lower() == "true"
        )

        self.DATABASE_URL: str = os.getenv(
            "DATABASE_URL",
            "sqlite:////tmp/threatscope.db" if os.getenv("VERCEL") else "sqlite:///./threatscope.db",
        )
        self.REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

        self.JWT_SECRET: str = os.getenv("JWT_SECRET", DEFAULT_DEV_JWT_SECRET)
        self.JWT_ALGORITHM: str = "HS256"
        self.ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "720"))

        self.ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
        self.OTX_API_KEY: str = os.getenv("OTX_API_KEY", "")

        self.OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "")
        self.OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3.1")
        self.OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
        self.ALLOW_EXTERNAL_AI_PROVIDERS: bool = (
            os.getenv("ALLOW_EXTERNAL_AI_PROVIDERS", "true").lower() == "true"
        )

        self.MAX_IMPORT_BYTES: int = int(os.getenv("MAX_IMPORT_BYTES", str(5 * 1024 * 1024)))
        self.MAX_WS_CONNECTIONS: int = int(os.getenv("MAX_WS_CONNECTIONS", "200"))
        self.MAX_WS_PER_USER: int = int(os.getenv("MAX_WS_PER_USER", "5"))

        self.CORS_ORIGINS: list[str] = [
            o.strip()
            for o in os.getenv(
                "CORS_ORIGINS",
                "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,http://127.0.0.1:3001,https://threatscope-mcpv.vercel.app,https://threatscope-ashy.vercel.app",
            ).split(",")
            if o.strip()
        ]
        self.CORS_ORIGIN_REGEX: str = os.getenv(
            "CORS_ORIGIN_REGEX",
            r"^https://threatscope-[a-z0-9-]+\.vercel\.app$",
        )

    @property
    def uses_default_jwt_secret(self) -> bool:
        return self.JWT_SECRET == DEFAULT_DEV_JWT_SECRET


def validate_production_configuration(cfg: Settings | None = None) -> list[str]:
    """
    Validate security-critical configuration without exposing secret values.
    Returns a list of human-readable violation messages (empty if valid).
    """
    active = cfg or get_settings()
    issues: list[str] = []

    if active.uses_default_jwt_secret or len(active.JWT_SECRET.strip()) < 24:
        issues.append(
            "JWT_SECRET is missing, using the default development value, or shorter than 24 characters."
        )
    if any(origin == "*" for origin in active.CORS_ORIGINS):
        issues.append("CORS_ORIGINS must not contain wildcard '*'; configure explicit trusted origins.")
    if active.STRICT_PRODUCTION and active.ENABLE_DEMO_AUTH:
        issues.append("ENABLE_DEMO_AUTH must be 'false' in strict production environments.")
    if (
        active.STRICT_PRODUCTION
        and active.DATABASE_URL.startswith("sqlite")
        and not active.ALLOW_SQLITE_IN_PRODUCTION
    ):
        issues.append(
            "SQLite DATABASE_URL is not allowed in strict production; configure PostgreSQL or set ALLOW_SQLITE_IN_PRODUCTION=true for isolated labs."
        )
    return issues


def enforce_production_configuration(cfg: Settings | None = None) -> None:
    """Fail fast on startup if running in strict production with unsafe defaults."""
    active = cfg or get_settings()
    if not active.STRICT_PRODUCTION:
        return
    issues = validate_production_configuration(active)
    if issues:
        raise ConfigurationError(
            "Unsafe production configuration detected: " + " | ".join(issues)
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
