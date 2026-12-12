import asyncio
from pathlib import Path

import aiosqlite


class TokenVault:
    def __init__(self, path: Path):
        self.path = path
        self._lock = asyncio.Lock()

    @classmethod
    async def create(cls, path: Path) -> "TokenVault":
        await asyncio.to_thread(path.parent.mkdir, parents=True, exist_ok=True)
        vault = cls(path)
        async with aiosqlite.connect(path) as connection:
            await connection.execute(
                """CREATE TABLE IF NOT EXISTS phi_tokens (
                    correlation_id TEXT NOT NULL,
                    token TEXT NOT NULL,
                    field TEXT NOT NULL,
                    value TEXT NOT NULL,
                    PRIMARY KEY (correlation_id, token)
                )"""
            )
            await connection.commit()
        return vault

    async def store(self, correlation_id: str, token: str, field: str, value: str) -> None:
        async with self._lock:
            async with aiosqlite.connect(self.path) as connection:
                await connection.execute(
                    "INSERT OR REPLACE INTO phi_tokens VALUES (?, ?, ?, ?)",
                    (correlation_id, token, field, value),
                )
                await connection.commit()

    async def resolve(self, correlation_id: str, token: str) -> tuple[str, str] | None:
        async with self._lock:
            async with aiosqlite.connect(self.path) as connection:
                async with connection.execute(
                    "SELECT field, value FROM phi_tokens WHERE correlation_id = ? AND token = ?",
                    (correlation_id, token),
                ) as cursor:
                    row = await cursor.fetchone()
        return (row[0], row[1]) if row else None

    async def entries(self, correlation_id: str) -> list[tuple[str, str, str]]:
        async with self._lock:
            async with aiosqlite.connect(self.path) as connection:
                async with connection.execute(
                    "SELECT token, field, value FROM phi_tokens WHERE correlation_id = ?",
                    (correlation_id,),
                ) as cursor:
                    rows = await cursor.fetchall()
        return rows

    async def revoke(self, correlation_id: str) -> int:
        async with self._lock:
            async with aiosqlite.connect(self.path) as connection:
                cursor = await connection.execute(
                    "DELETE FROM phi_tokens WHERE correlation_id = ?", (correlation_id,)
                )
                await connection.commit()
                return cursor.rowcount
