from __future__ import annotations

import json
import sys

from execution_oracle import ExecutionOracle
from test_exmaples import get_examples


def main() -> int:
    oracle = ExecutionOracle()
    show_full_json = "--full-json" in sys.argv

    for case in get_examples():
        result = oracle.analyze_file(case.name, case.candidate_path, case.oracle_input)
        pillars = sorted({item["pillar"] for item in result["violations"]})

        print(f"\n=== {case.name} ===")
        if show_full_json:
            print(json.dumps(result, indent=2))
            continue

        print(f"Pillars: {pillars or 'none'}")
        if not result["violations"]:
            print("No violations")
            continue

        for violation in result["violations"]:
            print(f"- P{violation['pillar']} {violation['cwe']}: {violation['evidence']}")

    if not show_full_json:
        print("\nRun again with --full-json to inspect the complete execution records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
