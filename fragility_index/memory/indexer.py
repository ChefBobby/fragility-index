"""The memory_index job: keep memory in step with the database, every 15 minutes.

Each run rebuilds the memory items from the source tables in plain code (cheap: a few
thousand rows), compares them with what memory already holds, and:
  - new item, or its embedded text changed   -> embed it (the model loads only now)
  - only the snippet or keys changed         -> update the row, no embedding
  - nothing changed                          -> nothing; the model is never loaded

The first run is the backfill (the full KEV catalog, ICS, contracts, FAA history,
flags, alerts and past assessments). It commits in batches, so if it is interrupted
the next run carries on where it stopped.
"""

from __future__ import annotations

import logging
import sqlite3
from collections import Counter
from datetime import timedelta

from fragility_index.collectors.base import CollectResult, Collector, SkipRun
from fragility_index.memory.documents import all_documents
from fragility_index.memory.embedder import Embedder, default_embedder
from fragility_index.memory.store import (
    doc_hash,
    ensure_vec_table,
    existing_docs,
    load_vec,
    save_vectors,
    text_hash,
    upsert_doc,
)

log = logging.getLogger("fragility_index.memory")

BATCH = 64


def index_memory(conn: sqlite3.Connection, embedder: Embedder | None = None) -> CollectResult:
    embedder = embedder or default_embedder()
    if not load_vec(conn):
        raise SkipRun("sqlite-vec extension unavailable; memory not indexed")
    ensure_vec_table(conn, embedder.name, embedder.dim)

    docs = all_documents(conn)
    have = existing_docs(conn)
    to_embed: list[tuple[int, str, str]] = []  # (id, text, kind)
    updated = 0
    with conn:
        for doc in docs:
            old = have.get(doc.doc_id)
            same_text = old is not None and old["text_hash"] == text_hash(doc)
            if old is None or old["doc_hash"] != doc_hash(doc):
                doc_id = upsert_doc(conn, doc, keep_model=same_text)
                updated += old is not None
            else:
                doc_id = old["id"]
            if not same_text or old["model"] != embedder.name:
                to_embed.append((doc_id, doc.text, doc.kind))

    for start in range(0, len(to_embed), BATCH):
        batch = to_embed[start:start + BATCH]
        vectors = embedder.embed([text for _, text, _ in batch])
        save_vectors(conn, [doc_id for doc_id, _, _ in batch], vectors, embedder.name)
        if len(to_embed) > BATCH:
            log.info("memory: embedded %d of %d", min(start + BATCH, len(to_embed)), len(to_embed))

    kinds = Counter(kind for _, _, kind in to_embed)
    note = (f"{len(docs)} items; embedded {len(to_embed)}"
            + (f" ({', '.join(f'{k} {n}' for k, n in sorted(kinds.items()))})" if kinds else "")
            + f"; {updated} updated without re-embedding")
    return CollectResult(records=len(docs), new=len(to_embed), note=note,
                         not_modified=not to_embed and not updated)


MEMORY_JOB = Collector(
    name="memory_index",
    description="Memory: embed new and changed items (local model; idle when nothing is new)",
    interval=timedelta(minutes=15),
    collect=index_memory,
)
