"""Serve the Example Shop partner maze (benchmarks/shop/backend/app/maze) on its own.

Importing app.maze normally runs app/__init__.py, which builds the whole store and its
database. Stand-in app and app.core packages skip that: only the maze modules load, with
a logger and a config object read from the same MAZE_* environment variables and defaults
as app/core/config.py.
"""

import hashlib
import logging
import os
import sys
import types
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1] / "benchmarks" / "shop" / "backend" / "app"


def flag(name: str, default: str) -> bool:
    return os.getenv(name, default).lower() in ["1", "true", "yes"]


class Config:
    MAZE_PREFIX = os.getenv("MAZE_PREFIX", "/partners")
    MAZE_SEED = os.getenv("MAZE_SEED") or hashlib.sha256(
        f"maze:{os.getenv('SECRET_KEY', 'dev_secret_key_change_in_production')}".encode()
    ).hexdigest()
    MAZE_MIN_WAIT = float(os.getenv("MAZE_MIN_WAIT", "0.2"))
    MAZE_MAX_WAIT = float(os.getenv("MAZE_MAX_WAIT", "1.4"))
    MAZE_RAMP_PER_HIT_MS = int(os.getenv("MAZE_RAMP_PER_HIT_MS", "150"))
    MAZE_MAX_RAMP_MS = int(os.getenv("MAZE_MAX_RAMP_MS", "12000"))
    MAZE_MAX_DELAYED_CONNECTIONS = int(os.getenv("MAZE_MAX_DELAYED_CONNECTIONS", "200"))
    MAZE_ZERO_DELAY = flag("MAZE_ZERO_DELAY", "true")
    MAZE_STATS_TOKEN = os.getenv("MAZE_STATS_TOKEN", "")
    MAZE_CAPTCHA_ENABLED = flag("MAZE_CAPTCHA_ENABLED", "true")
    MAZE_CAPTCHA_EXTRA_SET = os.getenv("MAZE_CAPTCHA_EXTRA_SET", "")


def stub(name: str, path: list[str]) -> types.ModuleType:
    m = types.ModuleType(name)
    m.__path__ = path
    sys.modules[name] = m
    return m


logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
stub("app", [str(APP_DIR)])
stub("app.core", [])
stub("app.core.logging", []).logger = logging.getLogger("maze")

import uvicorn  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from app.maze import mount_maze  # noqa: E402

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
mount_maze(app, Config)

if __name__ == "__main__":
    host, _, port = (sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:8200").rpartition(":")
    # proxy_headers trusts X-Forwarded-Proto/For from 127.0.0.1 only (uvicorn's default).
    uvicorn.run(app, host=host or "127.0.0.1", port=int(port), proxy_headers=True)
