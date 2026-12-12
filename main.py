import argparse
import asyncio
import json
from pathlib import Path

from app.service import MiniForge


async def run_batch(input_dir: Path | None) -> int:
    service = await MiniForge.create()
    try:
        async for event in service.batch_stream(input_dir):
            print(json.dumps(event, ensure_ascii=True), flush=True)
        return 0
    finally:
        await service.close()


async def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run unattended denial triage on plain-text letters."
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="Directory containing .txt letters (defaults to the configured documents folder)",
    )
    args = parser.parse_args()
    await run_batch(args.input)


if __name__ == "__main__":
    asyncio.run(main())
