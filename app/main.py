from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from app.service import MiniForge


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    service = await MiniForge.create()
    app.state.service = service
    try:
        yield
    finally:
        await service.close()


app = FastAPI(
    title="Mini-Forge Denial Triage",
    version="1.0.0",
    description="Local-first PHI-safe denial triage API and batch runner.",
    lifespan=lifespan,
)


class LetterRequest(BaseModel):
    document_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    text: str = Field(min_length=1, max_length=2_000_000)


@app.get("/health")
async def health(request: Request) -> dict[str, str]:
    service: MiniForge = request.app.state.service
    return {"status": "ready", "agent": "denial_triage", "provider": service.gateway.provider}


@app.post("/process")
async def process_letter(payload: LetterRequest, request: Request) -> dict:
    service: MiniForge = request.app.state.service
    return await service.process(payload.document_id, payload.text)


@app.post("/batch")
async def process_batch(request: Request) -> dict:
    service: MiniForge = request.app.state.service
    try:
        results = await service.batch()
        return {"processed": len(results), "results": results}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=400, detail="Configured documents directory is missing") from exc
