import asyncio
import argparse
import json
from pathlib import Path
from typing import Any

import aiofiles

from app import settings


def _accuracy(results: dict[str, dict[str, Any]], labels: list[dict[str, Any]], field: str, expected: str) -> float:
    compared = [
        results.get(item["document_id"], {}).get(field) == item[expected]
        for item in labels
    ]
    return sum(compared) / len(compared) if compared else 0.0


async def _read_json(path: Path) -> Any:
    async with aiofiles.open(path, encoding="utf-8") as stream:
        return json.loads(await stream.read())


async def evaluate(
    outbox: Path, audit_path: Path, request_log_path: Path, labels_path: Path
) -> dict[str, Any]:
    labels_data = (await _read_json(labels_path))["labels"]
    latest: dict[str, dict[str, Any]] = {}
    paths = await asyncio.to_thread(lambda: list(outbox.glob("*-result.json")))
    for path in paths:
        result = await _read_json(path)
        document_id = result.get("document_id")
        if document_id:
            mtime = (await asyncio.to_thread(path.stat)).st_mtime
            if document_id not in latest or mtime >= latest[document_id]["_mtime"]:
                result["_mtime"] = mtime
                latest[document_id] = result

    audit_events = []
    if await asyncio.to_thread(audit_path.is_file):
        async with aiofiles.open(audit_path, encoding="utf-8") as stream:
            audit_text = await stream.read()
        audit_events = [
            json.loads(line)
            for line in audit_text.splitlines()
            if line.strip()
        ]
    requests = []
    if await asyncio.to_thread(request_log_path.is_file):
        async with aiofiles.open(request_log_path, encoding="utf-8") as stream:
            request_text = await stream.read()
        requests = [
            json.loads(line)
            for line in request_text.splitlines()
            if line.strip()
        ]
    known_phi = [
        value
        for label in labels_data
        for value in label.get("phi", {}).values()
        if isinstance(value, str) and value
    ]
    leak_count = sum(
        value.casefold() in json.dumps(entry.get("request", {}), ensure_ascii=False).casefold()
        for entry in requests
        for value in known_phi
    )
    label_ids = {item["document_id"] for item in labels_data}
    label_results = {key: value for key, value in latest.items() if key in label_ids}
    current_correlations = {
        result.get("correlation_id") for result in label_results.values()
    }
    denial_count = sum(
        event.get("event") == "policy_decision" and event.get("decision") == "deny"
        and event.get("correlation_id") in current_correlations
        for event in audit_events
    )
    total_cost = sum(float(result.get("cost_usd", 0)) for result in label_results.values())
    return {
        "documents_labeled": len(labels_data),
        "documents_processed": len(label_results),
        "category_accuracy": _accuracy(latest, labels_data, "category", "expected_category"),
        "action_accuracy": _accuracy(latest, labels_data, "action", "expected_action"),
        "human_review_accuracy": _accuracy(
            latest, labels_data, "human_review", "expected_human_review"
        ),
        "policy_denials": denial_count,
        "total_llm_cost_usd": round(total_cost, 8),
        "model_requests_scanned": len(requests),
        "phi_leak_count": leak_count,
        "phi_leak_target_met": leak_count == 0,
    }


async def main() -> None:
    await settings.initialize()
    parser = argparse.ArgumentParser(description="Evaluate Mini-Forge outputs against labels.json.")
    parser.add_argument("--outbox", type=Path, default=settings.OUTBOX_DIR)
    parser.add_argument("--audit", type=Path, default=settings.AUDIT_PATH)
    parser.add_argument(
        "--requests", type=Path, default=settings.AUDIT_PATH.parent / "model_requests.jsonl"
    )
    parser.add_argument("--labels", type=Path, default=settings.DATA_DIR / "labels.json")
    args = parser.parse_args()
    result = await evaluate(args.outbox, args.audit, args.requests, args.labels)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
