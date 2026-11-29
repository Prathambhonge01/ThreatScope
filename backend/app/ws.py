import json
from datetime import datetime, timezone
from typing import Any
from fastapi import WebSocket

from .config import get_settings


class ConnectionManager:
    """Manages authenticated WebSocket clients with global and per-user connection caps."""

    def __init__(self):
        self.active_connections: list[WebSocket] = []
        self._meta: dict[WebSocket, dict[str, Any]] = {}

    def can_accept(self, user_id: int) -> tuple[bool, str]:
        cfg = get_settings()
        if len(self.active_connections) >= cfg.MAX_WS_CONNECTIONS:
            return False, "Server WebSocket connection limit reached"
        user_count = sum(1 for m in self._meta.values() if m.get("user_id") == user_id)
        if user_count >= cfg.MAX_WS_PER_USER:
            return False, "Per-user WebSocket connection limit reached"
        return True, ""

    async def connect(
        self,
        websocket: WebSocket,
        *,
        user_id: int = 0,
        email: str = "",
        role: str = "viewer",
        jti: str = "",
    ) -> bool:
        allowed, reason = self.can_accept(user_id)
        if not allowed:
            await websocket.close(code=1013, reason=reason)
            return False
        await websocket.accept()
        self.active_connections.append(websocket)
        self._meta[websocket] = {
            "user_id": user_id,
            "email": email,
            "role": role,
            "jti": jti,
            "connected_at": datetime.now(timezone.utc).isoformat(),
        }
        return True

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        self._meta.pop(websocket, None)

    async def disconnect_session(self, jti: str) -> int:
        """Close any active WebSocket connections bound to a revoked session jti."""
        if not jti:
            return 0
        targets = [ws for ws, meta in self._meta.items() if meta.get("jti") == jti]
        for ws in targets:
            try:
                await ws.close(code=1008, reason="Session revoked")
            except Exception:
                pass
            self.disconnect(ws)
        return len(targets)

    def get_stats(self) -> dict[str, Any]:
        cfg = get_settings()
        return {
            "active_connections": len(self.active_connections),
            "max_connections": cfg.MAX_WS_CONNECTIONS,
            "max_per_user": cfg.MAX_WS_PER_USER,
        }

    async def broadcast(self, message_type: str, payload: dict[str, Any]):
        if not self.active_connections:
            return
        frame = json.dumps({"type": message_type, "data": payload}, default=str)
        stale: list[WebSocket] = []
        for ws in list(self.active_connections):
            try:
                await ws.send_text(frame)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)


ws_manager = ConnectionManager()
