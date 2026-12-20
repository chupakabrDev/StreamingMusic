import asyncio
import logging
import os

from hypercorn.asyncio import serve
from hypercorn.config import Config

from app import create_app


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    host = os.getenv("HOST", "0.0.0.0")

    cfg = Config()
    cfg.include_server_header = False
    cfg.accesslog = "-"

    port = int(os.getenv("PORT", "8000"))
    cfg.bind = [f"{host}:{port}"]

    asyncio.run(serve(create_app(), cfg))


if __name__ == "__main__":
    main()
