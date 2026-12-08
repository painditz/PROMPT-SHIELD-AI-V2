"""Prompt Shield AI V2 — Synthetic Dataset Pipeline Package.

Use `from dataset_pipeline.generate_dataset import generate_and_save` to avoid
naming collisions with the third-party Hugging Face `datasets` library on Colab.
"""

from dataset_pipeline.generate_dataset import (
    ATTACK_CATEGORIES,
    DATASET_DIR,
    SEED,
    generate_and_save,
)

__all__ = ["ATTACK_CATEGORIES", "DATASET_DIR", "SEED", "generate_and_save"]
