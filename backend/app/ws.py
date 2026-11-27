import json
from typing import Any
from fastapi import WebSocket


class ConnectionManager:
    """Manages active WebSocket clients for live SOC telemetry streaming."""

    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message_type: str, payload: dict[str, Any]):
        if not self.active_connections:
            return
        frame = json.dumps({"type": message_type, "data": payload}, default=str)
        stale: list[WebSocket] = []
        for ws in self.active_connections:
            try:
                await ws.send_text(frame)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)


ws_manager = ConnectionManager()

