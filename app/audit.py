import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiofiles


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        self._lock = asyncio.Lock()

    @classmethod
    async def create(cls, path: Path) -> "AuditLog":
        await asyncio.to_thread(path.parent.mkdir, parents=True, exist_ok=True)
        return cls(path)

    async def write(self, correlation_id: str, event: str, **fields: Any) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "correlation_id": correlation_id,
            "event": event,
            **fields,
        }
        async with self._lock:
            async with aiofiles.open(self.path, "a", encoding="utf-8") as stream:
                await stream.write(json.dumps(record, ensure_ascii=True, sort_keys=True) + "\n")
