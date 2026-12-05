"""The embedding model: turns text into a list of numbers that stands for its meaning.

Texts that mean similar things get similar numbers, so "how close are these two
lists?" answers "how similar are these two texts?".

We run a small model locally (fastembed + BAAI/bge-small-en-v1.5, ONNX, no PyTorch):
  - about 130 MB, downloaded once into data/models (not the temp folder, which macOS clears)
  - loaded only on first use, so a run with nothing new to embed never loads it
  - limited to MEMORY_THREADS CPU threads (default 2), to stay light on a busy Mac

Anything with `name`, `dim` and `embed(texts)` works as an embedder, so swapping in an
API model (e.g. Voyage) later means one new class here plus a re-embed.
"""

from __future__ import annotations

import logging
import os
from functools import lru_cache
from typing import Protocol

import numpy as np

from fragility_index.config import DATA_DIR, get_setting

log = logging.getLogger("fragility_index.memory")

DEFAULT_MODEL = "BAAI/bge-small-en-v1.5"
MODEL_DIMS = {"BAAI/bge-small-en-v1.5": 384}
MODEL_DIR = DATA_DIR / "models"


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> np.ndarray:
        """One row per text, each row scaled to length 1 (so a dot product = cosine similarity)."""
        ...


def normalize(vectors: np.ndarray) -> np.ndarray:
    vectors = np.asarray(vectors, dtype=np.float32)
    norms = np.linalg.norm(vectors, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return vectors / norms


class FastEmbedder:
    """The local model. Loads lazily, on the first embed() call."""

    def __init__(self, name: str = DEFAULT_MODEL, threads: int | None = None):
        if name not in MODEL_DIMS:
            raise ValueError(f"unknown embedding model {name!r}; known: {sorted(MODEL_DIMS)}")
        self.name = name
        self.dim = MODEL_DIMS[name]
        self.threads = threads or int(get_setting("MEMORY_THREADS", "2"))
        self._model = None

    def _load(self):
        if self._model is None:
            from fastembed import TextEmbedding  # imported here: slow import, only when needed

            MODEL_DIR.mkdir(parents=True, exist_ok=True)
            # Lower our CPU priority before the heavy part, so design work on this
            # Mac comes first. Applies to the rest of this scheduler run (network-bound).
            try:
                os.nice(10)
            except OSError:
                pass
            log.info("memory: loading embedding model %s (%d threads)", self.name, self.threads)
            self._model = TextEmbedding(model_name=self.name, cache_dir=str(MODEL_DIR), threads=self.threads)
        return self._model

    def embed(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        model = self._load()
        return normalize(np.array(list(model.embed(texts, batch_size=32)), dtype=np.float32))


@lru_cache(maxsize=1)
def default_embedder() -> FastEmbedder:
    """One shared instance per process, so the indexer and the scorers load the model once."""
    return FastEmbedder(get_setting("MEMORY_MODEL", DEFAULT_MODEL))
