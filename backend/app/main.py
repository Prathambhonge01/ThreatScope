import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from .auth import authenticate_ws_token
from .config import get_settings
from .database import Base, SessionLocal, engine, ensure_schema_columns
from .routers import agent, auth_users, operations, telemetry
from .seed import seed_database_async
from .ws import ws_manager

settings = get_settings()
logger = logging.getLogger("threatscope")


@asynccontextmanager
async def lifespan(_: FastAPI):
    if settings.IS_PRODUCTION and settings.uses_default_jwt_secret:
        logger.warning(
            "SECURITY WARNING: Running in production mode with the default development JWT_SECRET. "
            "Configure a strong JWT_SECRET environment variable."
        )
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    db = SessionLocal()
    try:
        await seed_database_async(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title=f"{settings.PROJECT_NAME} API",
    version=settings.VERSION,
    description="ThreatScope – AI-Assisted Security Operations & Threat Intelligence Platform",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_origin_regex=settings.CORS_ORIGIN_REGEX or None,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api/auth/"):
        response.headers["Cache-Control"] = "no-store"
    return response


app.include_router(auth_users.router)
app.include_router(telemetry.router)
app.include_router(operations.router)
app.include_router(agent.router)


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "threatscope-api",
        "version": settings.VERSION,
        "environment": settings.ENVIRONMENT,
        "tagline": settings.TAGLINE,
        "database_driver": "postgresql" if "postgres" in settings.DATABASE_URL else "sqlite",
        "demo_auth_enabled": settings.ENABLE_DEMO_AUTH,
        "jwt_secret_configured": not settings.uses_default_jwt_secret,
    }


@app.websocket("/ws/feed")
async def websocket_feed(websocket: WebSocket):
    token = websocket.query_params.get("token")
    if not token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()

    db = SessionLocal()
    try:
        user = authenticate_ws_token(token, db)
    finally:
        db.close()

    if not user:
        await websocket.close(code=1008, reason="Authentication required")
        return

    await ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "connected",
                "data": {
                    "message": "ThreatScope Live SOC Telemetry Stream Active",
                    "user": user.email,
                    "role": user.role,
                },
            }
        )
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong", "data": {}})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
