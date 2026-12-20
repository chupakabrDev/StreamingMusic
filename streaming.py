"""Раздача файлов с поддержкой Range (RFC 9110 §14), ETag, If-Range, If-None-Match."""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import timezone
from email.utils import formatdate, parsedate_to_datetime
from pathlib import Path
from typing import AsyncIterator

import anyio
from fastapi import HTTPException, Request
from starlette.responses import Response, StreamingResponse

MEDIA_TYPES = {
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".ogg": "audio/ogg",
    ".opus": "audio/ogg",
    ".flac": "audio/flac",
    ".wav": "audio/wav",
    ".weba": "audio/webm",
}
_TRACK_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


@dataclass(frozen=True)
class Track:
    path: Path
    size: int
    mtime_ns: int
    media_type: str

    @property
    def etag(self) -> str:
        return f'"{self.mtime_ns:x}-{self.size:x}"'

    @property
    def last_modified(self) -> str:
        return formatdate(self.mtime_ns / 1e9, usegmt=True)


def resolve_track(root: Path, track_id: str) -> Track:
    """track_id = имя файла в audio_root. Защита от path traversal и симлинков наружу."""
    not_found = HTTPException(404, "track not found")
    root = root.resolve()
    if not _TRACK_ID.fullmatch(track_id):
        raise not_found
    media_type = MEDIA_TYPES.get(Path(track_id).suffix.lower())
    if media_type is None:
        raise not_found
    try:
        path = (root / track_id).resolve(strict=True)
    except (FileNotFoundError, OSError):
        raise not_found
    if not path.is_relative_to(root) or not path.is_file():
        raise not_found
    st = path.stat()
    return Track(path, st.st_size, st.st_mtime_ns, media_type)


def resolve_user_track(base: Path, sub: str, track_id: str) -> Track:
    """Файл из личной папки пользователя: <base>/<sub-uuid>/<track_id>.

    sub должен быть UUID (Keycloak), в путь идёт только каноническая форма
    (нижний регистр, с дефисами): никаких `..`, слэшей и подмены регистром.
    """
    try:
        owner = str(uuid.UUID(sub))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(403, "invalid subject")
    base = base.resolve()
    root = (base / owner).resolve()
    if not root.is_relative_to(base):          # симлинк пользовательской папки наружу
        raise HTTPException(404, "track not found")
    return resolve_track(root, track_id)       # внутри — тот же whitelist и проверка симлинков


# ---------------------------------------------------------------- Range

class RangeNotSatisfiable(Exception):
    pass


_RANGE = re.compile(r"(\d*)-(\d*)")


def parse_range(header: str, size: int) -> tuple[int, int] | None:
    """Возвращает (start, end) включительно.
    None — заголовок нужно проигнорировать и отдать 200 целиком
    (неизвестная единица, битый синтаксис, multi-range — это разрешено RFC).
    Бросает RangeNotSatisfiable -> 416.
    """
    unit, _, spec = header.partition("=")
    if unit.strip().lower() != "bytes":
        return None
    spec = spec.strip()
    if "," in spec:
        return None
    m = _RANGE.fullmatch(spec)
    if not m or spec == "-":
        return None
    first, last = m.groups()

    if first == "":                      # suffix: последние N байт
        n = int(last)
        if n == 0 or size == 0:
            raise RangeNotSatisfiable
        return max(size - n, 0), size - 1

    start = int(first)
    if last and int(last) < start:       # синтаксически невалидный диапазон
        return None
    if start >= size:
        raise RangeNotSatisfiable
    end = min(int(last), size - 1) if last else size - 1
    return start, end


# ---------------------------------------------------------------- conditional

def _etag_in(header: str, etag: str) -> bool:
    tags = [t.strip().removeprefix("W/") for t in header.split(",")]
    return "*" in tags or etag in tags


def _not_modified(request: Request, track: Track) -> bool:
    inm = request.headers.get("if-none-match")
    if inm is not None:
        return _etag_in(inm, track.etag)
    ims = request.headers.get("if-modified-since")
    if ims:
        try:
            dt = parsedate_to_datetime(ims)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(track.mtime_ns // 1_000_000_000) <= int(dt.timestamp())
        except (TypeError, ValueError):
            return False
    return False


def _if_range_ok(value: str | None, track: Track) -> bool:
    if value is None:
        return True
    return value.strip() in (track.etag, track.last_modified)


# ---------------------------------------------------------------- response

async def _iter_file(path: Path, start: int, length: int, chunk: int) -> AsyncIterator[bytes]:
    async with await anyio.open_file(path, "rb") as f:
        await f.seek(start)
        remaining = length
        while remaining > 0:
            data = await f.read(min(chunk, remaining))
            if not data:
                break
            remaining -= len(data)
            yield data


def build_audio_response(request: Request, track: Track, chunk_size: int) -> Response:
    headers = {
        "Accept-Ranges": "bytes",
        "ETag": track.etag,
        "Last-Modified": track.last_modified,
        # private: ответ привязан к авторизации; no-cache: всегда ревалидировать по ETag
        "Cache-Control": "private, no-cache",
        "X-Content-Type-Options": "nosniff",
    }

    if _not_modified(request, track):
        return Response(status_code=304, headers=headers)

    headers["Content-Type"] = track.media_type
    range_header = request.headers.get("range")
    if range_header and not _if_range_ok(request.headers.get("if-range"), track):
        range_header = None

    status, start, length = 200, 0, track.size
    if range_header:
        try:
            rng = parse_range(range_header, track.size)
        except RangeNotSatisfiable:
            return Response(status_code=416, headers={
                "Content-Range": f"bytes */{track.size}", "Accept-Ranges": "bytes"})
        if rng:
            start, end = rng
            length = end - start + 1
            status = 206
            headers["Content-Range"] = f"bytes {start}-{end}/{track.size}"

    headers["Content-Length"] = str(length)

    if request.method == "HEAD":
        return Response(status_code=status, headers=headers)
    return StreamingResponse(
        _iter_file(track.path, start, length, chunk_size),
        status_code=status,
        headers=headers,
    )