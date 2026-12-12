import os
from pathlib import Path

import aiofiles

ROOT = Path(__file__).resolve().parent.parent


_initialized = False


def _refresh() -> None:
    global DATA_DIR, VAULT_PATH, OUTBOX_DIR, AUDIT_PATH, PROVIDER
    global OLLAMA_MODEL, OLLAMA_BASE_URL
    global INPUT_RATE, OUTPUT_RATE, FREE_TIER

    def configured_path(variable: str, default: str) -> Path:
        value = Path(os.getenv(variable, default))
        return value if value.is_absolute() else ROOT / value

    DATA_DIR = configured_path("MINI_FORGE_DATA_DIR", "mini_forge_data_pack 1")
    VAULT_PATH = configured_path("MINI_FORGE_VAULT_PATH", "data/vault.sqlite3")
    OUTBOX_DIR = configured_path("MINI_FORGE_OUTBOX_DIR", "outbox")
    AUDIT_PATH = configured_path("MINI_FORGE_AUDIT_PATH", "logs/audit.jsonl")
    PROVIDER = os.getenv("LLM_PROVIDER", "ollama").strip().lower()
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3:8b")
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    INPUT_RATE = float(os.getenv("LLM_INPUT_USD_PER_1M_TOKENS", "0"))
    OUTPUT_RATE = float(os.getenv("LLM_OUTPUT_USD_PER_1M_TOKENS", "0"))
    FREE_TIER = os.getenv("LLM_FREE_TIER", "false").strip().lower() in {"1", "true", "yes"}


async def initialize() -> None:
    global _initialized
    if _initialized:
        return
    env_file = ROOT / ".env"
    try:
        async with aiofiles.open(env_file, encoding="utf-8") as stream:
            lines = await stream.readlines()
    except FileNotFoundError:
        lines = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
    _refresh()
    _initialized = True


_refresh()
