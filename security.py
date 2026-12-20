"""OAuth2 Resource Server: валидация JWT access token'ов (RFC 9068 / RFC 6750).

Токен приходит в `Authorization: Bearer ...` — его подставляет BFF (token relay).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import jwt
from fastapi import HTTPException
from jwt import PyJWKClient, PyJWTError
from starlette.concurrency import run_in_threadpool

from config import Settings

log = logging.getLogger("audio.security")


@dataclass(frozen=True)
class Principal:
    subject: str
    scopes: frozenset[str]
    roles: frozenset[str]
    claims: dict[str, Any] = field(repr=False)


class AuthError(HTTPException):
    """401/403 с корректным WWW-Authenticate (RFC 6750 §3)."""

    def __init__(self, status: int, error: str | None = None, description: str | None = None,
                 scope: str | None = None):
        params: list[str] = []
        if error:
            params.append(f'error="{error}"')
        if description:
            params.append(f'error_description="{description}"')
        if scope:
            params.append(f'scope="{scope}"')
        super().__init__(
            status_code=status,
            detail=error or "unauthorized",
            headers={"WWW-Authenticate": " ".join(filter(None, ["Bearer", ", ".join(params)]))},
        )


def _extract_scopes(claims: dict[str, Any]) -> frozenset[str]:
    scopes: set[str] = set()
    raw = claims.get("scope")          # RFC 9068: строка через пробел
    if isinstance(raw, str):
        scopes.update(raw.split())
    scp = claims.get("scp")            # Okta/Azure AD: список или строка
    if isinstance(scp, str):
        scopes.update(scp.split())
    elif isinstance(scp, list):
        scopes.update(str(s) for s in scp)
    return frozenset(scopes)


def _extract_roles(claims: dict[str, Any], client_id: str) -> frozenset[str]:
    """Keycloak: realm_access.roles + resource_access.<client_id>.roles."""
    roles: set[str] = set()
    realm = claims.get("realm_access")
    if isinstance(realm, dict) and isinstance(realm.get("roles"), list):
        roles.update(str(r) for r in realm["roles"])
    res = claims.get("resource_access")
    client = res.get(client_id) if isinstance(res, dict) else None
    if isinstance(client, dict) and isinstance(client.get("roles"), list):
        roles.update(str(r) for r in client["roles"])
    return frozenset(roles)


class TokenVerifier:
    def __init__(self, settings: Settings, jwks_client: Any | None = None):
        self._s = settings
        # PyJWKClient кеширует ключи и сам перечитывает JWKS при неизвестном kid
        self._jwks = jwks_client or PyJWKClient(
            settings.jwks_uri, cache_keys=True, lifespan=600, timeout=5
        )

    def _decode(self, token: str) -> dict[str, Any]:
        # блокирующий I/O при промахе кеша JWKS -> вызывается в threadpool
        signing_key = self._jwks.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=list(self._s.algorithms),
            audience=self._s.audience,
            issuer=self._s.issuer,
            leeway=self._s.leeway_seconds,
            options={"require": ["exp", "iss", "sub", "aud"]},
        )

    async def authenticate(self, authorization: str | None) -> Principal:
        if not authorization:
            raise AuthError(401)  # без error-кода: клиент просто не аутентифицирован
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthError(401, "invalid_request", "Bearer token expected")
        token = token.strip()

        try:
            claims = await run_in_threadpool(self._decode, token)
        except jwt.ExpiredSignatureError:
            raise AuthError(401, "invalid_token", "The access token expired")
        except (PyJWTError, ValueError) as exc:
            # причину пишем в лог, клиенту отдаём обобщённый ответ
            log.warning("JWT rejected: %s: %s", type(exc).__name__, exc)
            raise AuthError(401, "invalid_token")

        # отсекаем ID/refresh токены, подписанные тем же ключом
        if self._s.expected_typ and claims.get("typ") != self._s.expected_typ:
            log.warning("JWT rejected: typ=%r, expected %r", claims.get("typ"), self._s.expected_typ)
            raise AuthError(401, "invalid_token")

        principal = Principal(
            subject=str(claims["sub"]),
            scopes=_extract_scopes(claims),
            roles=_extract_roles(claims, self._s.audience),
            claims=claims,
        )
        if self._s.required_scope and self._s.required_scope not in principal.scopes:
            raise AuthError(403, "insufficient_scope", scope=self._s.required_scope)
        if self._s.required_role and self._s.required_role not in principal.roles:
            raise AuthError(403, "insufficient_scope")
        return principal