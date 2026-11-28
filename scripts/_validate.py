#!/usr/bin/env python3
"""Validate committed artifacts against the canonical publication build."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "service"))
import catalog

if __name__ == "__main__":
    try:
        catalog.main(["validate", str(root), *sys.argv[1:]])
    except (ValueError, OSError, catalog.yaml.YAMLError) as exc:
        sys.exit(str(exc))
