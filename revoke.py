import argparse
import asyncio

from app.service import MiniForge


async def main() -> None:
    parser = argparse.ArgumentParser(description="Revoke one letter's local PHI token mappings.")
    parser.add_argument("correlation_id", help="Correlation ID returned by processing")
    args = parser.parse_args()
    service = await MiniForge.create()
    try:
        deleted, tokens_resolve = await service.revoke(args.correlation_id)
        print(
            f"Deleted {deleted} vault entries for {args.correlation_id}; "
            f"revoked tokens no longer resolve: {not tokens_resolve}."
        )
    finally:
        await service.close()


if __name__ == "__main__":
    asyncio.run(main())
