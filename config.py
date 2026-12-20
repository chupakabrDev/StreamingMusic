from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable {name} is required")
    return value

@dataclass(frozen=True)
class Settings:
    issuer: str                 # Keycloak: https://<host>/realms/<realm>, должен совпадать с `iss` в токене
    jwks_uri: str               # по умолчанию выводится из issuer, см. from_env
    audience: str               # ожидаемый `aud` = client id этого resource server
    persist_folder: Path
    workspaces_folder: Path
    required_scope: str = "audio:read"   # пустая строка отключает проверку scope
    required_role: str = ""              # realm-роль или роль клиента `audience`; пусто = не проверять
    expected_typ: str = "Bearer"         # Keycloak кладёт typ=Bearer в access token (у ID token typ=ID)
    algorithms: tuple[str, ...] = ("RS256", "ES256", "PS256")  # никаких HS* и none
    leeway_seconds: int = 30    # допуск на рассинхрон часов
    chunk_size: int = 128 * 1024

    @classmethod
    def from_env(cls) -> "Settings":
        issuer = _required("OAUTH_ISSUER")
        return cls(
            issuer=issuer,
            jwks_uri=os.environ.get("OAUTH_JWKS_URI")
                     or f"{issuer.rstrip('/')}/protocol/openid-connect/certs",
            audience=_required("OAUTH_AUDIENCE"),
            workspaces_folder=Path(_required("WORKSPACES_FOLDER")).resolve(),
            persist_folder=Path(_required("PERSIST_FOLDER")).resolve(),
            required_scope=os.environ.get("OAUTH_REQUIRED_SCOPE", "audio:read"),
            required_role=os.environ.get("OAUTH_REQUIRED_ROLE", ""),
            expected_typ=os.environ.get("OAUTH_EXPECTED_TYP", "Bearer"),
            leeway_seconds=int(os.environ.get("OAUTH_LEEWAY_SECONDS", "30")),
        )
