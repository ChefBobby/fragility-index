"""Memory storage inside the main SQLite database.

memory_docs and memory_keys are ordinary tables (created with the rest of the schema).
memory_vec is a sqlite-vec virtual table: it stores each item's embedding and answers
"which stored embeddings are closest to this one?". It exists only once the sqlite-vec
extension is loaded, so it is created here, not in the main schema. A tool that opens
the database without the extension can still read every other table.

Distances are cosine: 0 = same meaning, 1 = unrelated. similarity = 1 - distance.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from collections.abc import Iterable

import numpy as np

from fragility_index.memory.documents import MemoryDoc
from fragility_index.storage.database import get_state, save_state, utc_now

log = logging.getLogger("fragility_index.memory")

STATE_NAME = "memory"  # job_state row: which model and dimension memory_vec holds


def load_vec(conn: sqlite3.Connection) -> bool:
    """Load the sqlite-vec extension into this connection. False if it can't be loaded
    (memory is then skipped; nothing else depends on it)."""
    try:
        conn.execute("SELECT vec_version()")
        return True
    except sqlite3.OperationalError:
        pass
    try:
        import sqlite_vec

        conn.enable_load_extension(True)
        try:
            sqlite_vec.load(conn)
        finally:
            conn.enable_load_extension(False)
        return True
    except (ImportError, AttributeError, sqlite3.Error) as exc:
        log.warning("memory: sqlite-vec unavailable (%s); memory skipped", exc)
        return False


def ensure_vec_table(conn: sqlite3.Connection, model: str, dim: int) -> bool:
    """Create memory_vec for this model. If the model (or its size) changed, start the
    vectors over: numbers from different models can't be compared. Returns True on a reset."""
    state = get_state(conn, STATE_NAME) or {}
    reset = bool(state) and (state.get("model") != model or state.get("dim") != dim)
    with conn:
        if reset:
            log.warning("memory: embedding model changed (%s -> %s); re-embedding everything",
                        state.get("model"), model)
            conn.execute("DROP TABLE IF EXISTS memory_vec")
            conn.execute("UPDATE memory_docs SET model = NULL")
        conn.execute(
            f"CREATE VIRTUAL TABLE IF NOT EXISTS memory_vec USING vec0(embedding float[{int(dim)}] "
            "distance_metric=cosine)"
        )
    if reset or not state:
        save_state(conn, STATE_NAME, {"model": model, "dim": dim})
    return reset


def _hash(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]


def text_hash(doc: MemoryDoc) -> str:
    return _hash(doc.text)


def doc_hash(doc: MemoryDoc) -> str:
    return _hash(doc.kind, doc.sector, doc.occurred_at, doc.text, doc.snippet, sorted(doc.keys))


def existing_docs(conn: sqlite3.Connection) -> dict[str, sqlite3.Row]:
    return {r["doc_id"]: r for r in conn.execute("SELECT id, doc_id, text_hash, doc_hash, model FROM memory_docs")}


def upsert_doc(conn: sqlite3.Connection, doc: MemoryDoc, keep_model: bool) -> int:
    """Insert or update one item and replace its keys (caller commits). Returns its id.
    keep_model=False clears the model column: the text changed, so it needs re-embedding."""
    th, dh = text_hash(doc), doc_hash(doc)
    conn.execute(
        """
        INSERT INTO memory_docs (doc_id, kind, sector, occurred_at, text, snippet, text_hash, doc_hash, model,
                                 indexed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
        ON CONFLICT (doc_id) DO UPDATE SET kind = excluded.kind, sector = excluded.sector,
            occurred_at = excluded.occurred_at, text = excluded.text, snippet = excluded.snippet,
            text_hash = excluded.text_hash, doc_hash = excluded.doc_hash, indexed_at = excluded.indexed_at,
            model = CASE WHEN ? THEN memory_docs.model ELSE NULL END
        """,
        (doc.doc_id, doc.kind, doc.sector, doc.occurred_at, doc.text, doc.snippet, th, dh, utc_now(),
         int(keep_model)),
    )
    conn.execute("DELETE FROM memory_keys WHERE doc_id = ?", (doc.doc_id,))
    conn.executemany("INSERT OR IGNORE INTO memory_keys (doc_id, key_type, key_value) VALUES (?, ?, ?)",
                     [(doc.doc_id, t, v) for t, v in sorted(doc.keys)])
    return conn.execute("SELECT id FROM memory_docs WHERE doc_id = ?", (doc.doc_id,)).fetchone()[0]


def save_vectors(conn: sqlite3.Connection, ids: list[int], vectors: np.ndarray, model: str) -> None:
    """Store embeddings for these items (one transaction, so a half-done batch never counts)."""
    with conn:
        for doc_id, vector in zip(ids, vectors, strict=True):
            blob = np.asarray(vector, dtype=np.float32).tobytes()
            conn.execute("DELETE FROM memory_vec WHERE rowid = ?", (doc_id,))
            conn.execute("INSERT INTO memory_vec (rowid, embedding) VALUES (?, ?)", (doc_id, blob))
            conn.execute("UPDATE memory_docs SET model = ? WHERE id = ?", (model, doc_id))


def vectors_for(conn: sqlite3.Connection, ids: Iterable[int]) -> dict[int, np.ndarray]:
    ids = list(dict.fromkeys(ids))
    out: dict[int, np.ndarray] = {}
    for start in range(0, len(ids), 500):  # stay well under SQLite's variable limit
        chunk = ids[start:start + 500]
        rows = conn.execute(
            f"SELECT rowid, embedding FROM memory_vec WHERE rowid IN ({', '.join('?' for _ in chunk)})", chunk)
        out.update({r[0]: np.frombuffer(r[1], dtype=np.float32) for r in rows})
    return out


def nearest(conn: sqlite3.Connection, vector: np.ndarray, k: int) -> list[tuple[int, float]]:
    """The k closest stored items: (id, similarity), most similar first."""
    rows = conn.execute(
        "SELECT rowid, distance FROM memory_vec WHERE embedding MATCH ? AND k = ?",
        (np.asarray(vector, dtype=np.float32).tobytes(), int(k)),
    ).fetchall()
    return [(r[0], 1.0 - r[1]) for r in rows]


def embedded_count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM memory_docs WHERE model IS NOT NULL").fetchone()[0]


def memory_ready(conn: sqlite3.Connection, model: str) -> bool:
    """True if at least one item is embedded with this model and the extension loads.
    Checked cheaply first, so a database without memory never loads the extension."""
    row = conn.execute("SELECT 1 FROM memory_docs WHERE model = ? LIMIT 1", (model,)).fetchone()
    return row is not None and load_vec(conn)
