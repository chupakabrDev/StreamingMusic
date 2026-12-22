from __future__ import annotations

import logging

import anyio
from fastapi import Depends, FastAPI, Request, Query

from config import Settings
from security import Principal, TokenVerifier
from streaming import build_audio_response, resolve_user_track, resolve_track


def create_app(settings: Settings | None = None, verifier: TokenVerifier | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    verifier = verifier or TokenVerifier(settings)

    app = FastAPI(title="Audio streaming resource server",
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.verifier = verifier

    async def require_scope(request: Request) -> Principal:
        return await verifier.authenticate(request.headers.get("authorization"))

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        return {"status": "ok"}

    @app.api_route("/api/audio/{track_id}", methods=["GET", "HEAD"])
    async def stream_audio(track_id: str, request: Request,
                           principal: Principal = Depends(require_scope),
                           persist: bool = Query(True, description="read from persistent storage"),
                           ):
        if track_id.isdigit(): track_id = track_id + ".mp3"
        if persist:  # persist/<name>
            track = await anyio.to_thread.run_sync(
                resolve_track, settings.persist_folder, track_id)
        else:  # workspaces/<sub>/<name>
            track = await anyio.to_thread.run_sync(
                resolve_user_track, settings.workspaces_folder, principal.subject, track_id)

        logging.getLogger("audio.access").info(
            "sub=%s track=%s range=%s", principal.subject, track_id, request.headers.get("range"))
        return build_audio_response(request, track, settings.chunk_size)

    return app