"""WebSocket connection manager for real-time dashboard alerts."""
from fastapi import WebSocket

from app.schemas import EventOut, IncidentOut


class ConnectionManager:
    def __init__(self) -> None:
        self.active: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self.active.discard(websocket)

    async def broadcast(self, message: dict) -> None:
        for websocket in list(self.active):
            try:
                await websocket.send_json(message)
            except Exception:  # client went away
                self.disconnect(websocket)


manager = ConnectionManager()


async def publish(event, incident_results) -> None:
    """Tell dashboards about a new event and any created/updated incidents."""
    await manager.broadcast(
        {"type": "event_created", "event": EventOut.model_validate(event).model_dump(mode="json")}
    )
    for result in incident_results:
        await manager.broadcast(
            {
                "type": "incident_created" if result["created"] else "incident_updated",
                "escalated": result["escalated"],
                "incident": IncidentOut.model_validate(result["incident"]).model_dump(mode="json"),
            }
        )
