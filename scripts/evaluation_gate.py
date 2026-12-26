"""Evaluation gate entry point. By Aventure Cloud."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from short_lived_cert.core import run_evaluation


def main() -> int:
    checks = run_evaluation()
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}: {name}")
    passed = all(ok for _, ok in checks) and len(checks) > 0
    print(f"EVALUATION GATE: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
