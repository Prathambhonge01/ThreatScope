import time
import uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse

from .auth import authenticate_ws_token
from .config import enforce_production_configuration, get_settings
from .database import Base, SessionLocal, engine, ensure_schema_columns
from .routers import agent, auth_users, lab, ml, operations, telemetry, workspaces
from .seed import seed_database_async
from .services.logging_config import get_logger
from .ws import ws_manager

settings = get_settings()
logger = get_logger("threatscope.api")


@asynccontextmanager
async def lifespan(_: FastAPI):
    active_settings = get_settings()
    enforce_production_configuration(active_settings)
    if active_settings.IS_PRODUCTION and active_settings.uses_default_jwt_secret:
        logger.warning(
            "Running in production preview with the default development JWT_SECRET. Configure a strong JWT_SECRET."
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
app.add_middleware(GZipMiddleware, minimum_size=1024)


@app.middleware("http")
async def request_context_and_security_headers(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or str(uuid.uuid4())[:12]
    request.state.request_id = request_id
    started = time.time()
    response = await call_next(request)
    duration_ms = round((time.time() - started) * 1000, 2)

    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api/auth/"):
        response.headers["Cache-Control"] = "no-store"

    logger.info(
        "HTTP request completed",
        extra={
            "request_id": request_id,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    return response


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    request_id = getattr(request.state, "request_id", str(uuid.uuid4())[:12])
    return JSONResponse(
        status_code=422,
        content={
            "detail": "Input validation failed",
            "request_id": request_id,
            "errors": jsonable_encoder(exc.errors()),
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    request_id = getattr(request.state, "request_id", str(uuid.uuid4())[:12])
    logger.error(
        "Unhandled server exception",
        exc_info=exc,
        extra={"request_id": request_id, "path": request.url.path},
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error",
            "request_id": request_id,
        },
    )


app.include_router(auth_users.router)
app.include_router(telemetry.router)
app.include_router(operations.router)
app.include_router(agent.router)
app.include_router(ml.router)
app.include_router(workspaces.router)
app.include_router(lab.router)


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

    connected = await ws_manager.connect(
        websocket,
        user_id=user.id,
        email=user.email,
        role=user.role,
        jti=getattr(user, "_session_jti", ""),
    )
    if not connected:
        return
    try:
        await websocket.send_json(
            {
                "type": "connected",
                "data": {
                    "message": "ThreatScope Live SOC Telemetry Stream Active",
                    "user": user.email,
                    "role": user.role,
                    "is_demo": bool(getattr(user, "_is_demo", False)),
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
