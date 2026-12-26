"""Demo entry point. By Aventure Cloud."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from short_lived_cert.core import run_demo


def main() -> int:
    for key, value in run_demo().items():
        print(f"{key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
