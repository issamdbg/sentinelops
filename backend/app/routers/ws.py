"""WebSocket live alert feed (JWT access token via query string)."""

from __future__ import annotations

import jwt
from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from ..security import decode_token

router = APIRouter(prefix="/ws", tags=["websocket"])


@router.websocket("/alerts")
async def alerts_socket(websocket: WebSocket, token: str = Query(default="")) -> None:
    settings = websocket.app.state.settings
    try:
        claims = decode_token(token, settings.jwt_secret, expected_type="access")
    except jwt.InvalidTokenError:
        await websocket.close(code=1008)
        return
    session_factory = websocket.app.state.db.session_factory
    from ..models import User

    async with session_factory() as session:
        user = await session.get(User, claims.get("sub"))
        if not user or not user.is_active:
            await websocket.close(code=1008)
            return
    broadcaster = websocket.app.state.broadcaster
    await broadcaster.connect(websocket)
    try:
        await websocket.send_json({"type": "hello", "message": "connected to SentinelOps alert feed"})
        while True:
            # Client pings are answered; we do not need payloads from clients.
            message = await websocket.receive_text()
            if message == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    finally:
        await broadcaster.disconnect(websocket)
