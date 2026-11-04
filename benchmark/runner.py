"""Offline benchmark entrypoint: python -m benchmark.runner [--patched] [--json]."""
from __future__ import annotations
import argparse
import json
from .oracle import evaluate, load_fixture


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a safe in-process, synthetic authorization benchmark")
    parser.add_argument("--patched", action="store_true", help="Disable intentional fixture defects")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable results")
    args = parser.parse_args(argv)
    result = evaluate(load_fixture(), patched=args.patched)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for c in result["cases"]:
            print(f"{c['case_id']:<31} {c['status']:<3} {c['outcome']:<13} {c['reason']}")
        print("\nMetrics:", json.dumps(result["metrics"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
