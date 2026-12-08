"""Backward-compatible CLI entrypoint delegating to `dataset_pipeline.generate_dataset`."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dataset_pipeline.generate_dataset import (  # noqa: E402
    ATTACK_CATEGORIES,
    DATASET_DIR,
    SEED,
    deduplicate_records,
    generate_and_save,
    split_by_template_group,
)

__all__ = [
    "ATTACK_CATEGORIES",
    "DATASET_DIR",
    "SEED",
    "deduplicate_records",
    "generate_and_save",
    "split_by_template_group",
]

if __name__ == "__main__":
    print(json.dumps(generate_and_save(), indent=2))
