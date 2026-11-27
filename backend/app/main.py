from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from .config import get_settings
from .database import Base, SessionLocal, engine, ensure_schema_columns
from .routers import agent, auth_users, operations, telemetry
from .seed import seed_database_async
from .ws import ws_manager

settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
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
    allow_origins=settings.CORS_ORIGINS + ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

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
    }


@app.websocket("/ws/feed")
async def websocket_feed(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "data": {"message": "ThreatScope Live SOC Telemetry Stream Active"}})
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong", "data": {}})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
