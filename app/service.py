import asyncio
import hashlib
import json
import re
from pathlib import Path
from typing import Any, AsyncIterator

import aiofiles
import httpx
import yaml

from app import settings
from app.agent import DenialTriageAgent
from app.audit import AuditLog
from app.gateway import LLMGateway, ModelRequestLog
from app.phi import PHIProtection
from app.policy import PolicyEngine
from app.sop import SOPLibrary
from app.vault import TokenVault


class MiniForge:
    def __init__(
        self,
        *,
        data_dir: Path,
        labels_path: Path,
        vault: TokenVault,
        audit: AuditLog,
        request_log: ModelRequestLog,
        outbox: Path,
        gateway: LLMGateway,
        agent: DenialTriageAgent,
        client: httpx.AsyncClient,
    ):
        self.data_dir = data_dir
        self.labels_path = labels_path
        self.vault = vault
        self.audit = audit
        self.request_log = request_log
        self.outbox = outbox
        self.gateway = gateway
        self.agent = agent
        self.client = client
        self._processing_lock = asyncio.Lock()

    @classmethod
    async def create(
        cls,
        data_dir: Path | None = None,
        vault_path: Path | None = None,
        outbox_dir: Path | None = None,
        audit_path: Path | None = None,
        provider: str | None = None,
    ) -> "MiniForge":
        await settings.initialize()
        resolved_data_dir = data_dir or settings.DATA_DIR
        resolved_vault_path = vault_path or settings.VAULT_PATH
        resolved_outbox = outbox_dir or settings.OUTBOX_DIR
        resolved_audit_path = audit_path or settings.AUDIT_PATH
        labels_path = resolved_data_dir / "labels.json"

        vault = await TokenVault.create(resolved_vault_path)
        audit = await AuditLog.create(resolved_audit_path)
        request_log = await ModelRequestLog.create(
            audit.path.parent / "model_requests.jsonl"
        )
        agent_config = await cls._read_yaml(
            resolved_data_dir / "config" / "agents.yaml"
        )
        policy_config = await cls._read_yaml(
            resolved_data_dir / "config" / "policies.yaml"
        )
        library = await SOPLibrary.from_directory(resolved_data_dir / "sops")
        phi = await PHIProtection.create(vault, labels_path)
        await asyncio.to_thread(resolved_outbox.mkdir, parents=True, exist_ok=True)

        client = httpx.AsyncClient(timeout=45)
        gateway = LLMGateway(
            agent_config["agents"]["denial_triage"],
            phi,
            audit,
            request_log,
            client,
            provider,
        )
        policy = PolicyEngine(policy_config)
        agent = DenialTriageAgent(
            "denial_triage",
            agent_config,
            library,
            policy,
            gateway,
            phi,
            vault,
            audit,
            resolved_outbox,
        )
        return cls(
            data_dir=resolved_data_dir,
            labels_path=labels_path,
            vault=vault,
            audit=audit,
            request_log=request_log,
            outbox=resolved_outbox,
            gateway=gateway,
            agent=agent,
            client=client,
        )

    @staticmethod
    async def _read_yaml(path: Path) -> dict[str, Any]:
        async with aiofiles.open(path, encoding="utf-8") as stream:
            return yaml.safe_load(await stream.read())

    async def process(
        self, document_id: str, text: str, correlation_id: str | None = None
    ) -> dict[str, Any]:
        async with self._processing_lock:
            self.gateway.reset_budget()
            return await self.agent.process(
                self._safe_document_id(document_id), text, correlation_id
            )

    async def process_file(self, path: Path) -> dict[str, Any]:
        async with aiofiles.open(path, encoding="utf-8") as stream:
            text = await stream.read()
        return await self.process(path.stem, text)

    async def list_documents(self, input_dir: Path | None = None) -> list[Path]:
        source = input_dir or (self.data_dir / "documents")

        def find_files() -> list[Path]:
            if not source.is_dir():
                raise FileNotFoundError(f"Input directory does not exist: {source}")
            return sorted(source.glob("*.txt"))

        return await asyncio.to_thread(find_files)

    async def batch_stream(
        self, input_dir: Path | None = None
    ) -> AsyncIterator[dict[str, Any]]:
        async with self._processing_lock:
            files = await self.list_documents(input_dir)
            total = len(files)
            self.gateway.reset_budget()
            yield {"event": "batch_started", "total": total}
            for index, path in enumerate(files, start=1):
                yield {
                    "event": "document_started",
                    "document_id": self._safe_document_id(path.stem),
                    "index": index,
                    "total": total,
                }
                async with aiofiles.open(path, encoding="utf-8") as stream:
                    text = await stream.read()
                result = await self.agent.process(
                    self._safe_document_id(path.stem), text
                )
                yield {
                    "event": "document_completed",
                    "index": index,
                    "total": total,
                    "result": result,
                }
            yield {"event": "batch_completed", "processed": total}

    async def batch(self, input_dir: Path | None = None) -> list[dict[str, Any]]:
        results = []
        async for event in self.batch_stream(input_dir):
            if event["event"] == "document_completed":
                results.append(event["result"])
        return results

    @staticmethod
    def _safe_document_id(document_id: str) -> str:
        if re.fullmatch(r"DOC-\d{3}", document_id, flags=re.I):
            return document_id.upper()
        digest = hashlib.sha256(document_id.encode("utf-8")).hexdigest()[:12]
        return f"DOC-{digest}"

    async def revoke(self, correlation_id: str) -> tuple[int, bool]:
        async with self._processing_lock:
            existing = await self.vault.entries(correlation_id)
            deleted = await self.vault.revoke(correlation_id)
            tokens_resolve = False
            for token, _, _ in existing:
                if await self.vault.resolve(correlation_id, token) is not None:
                    tokens_resolve = True
                    break
            await self.audit.write(
                correlation_id,
                "vault_revoked",
                deleted_entries=deleted,
                verified_token_count=len(existing),
                tokens_resolve=tokens_resolve,
            )
            return deleted, tokens_resolve

    async def close(self) -> None:
        await self.client.aclose()


async def load_labels(data_dir: Path | None = None) -> list[dict[str, Any]]:
    root = data_dir or settings.DATA_DIR
    async with aiofiles.open(root / "labels.json", encoding="utf-8") as stream:
        content = json.loads(await stream.read())
    return content["labels"]
