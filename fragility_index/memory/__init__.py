"""Memory (spec section 9.3): past items and assessments, searchable by exact keys and by meaning.

  documents.py  turn database rows into memory items (text, snippet, keys)
  embedder.py   the local embedding model (text -> list of numbers)
  store.py      the tables, including the sqlite-vec vector table
  indexer.py    the scheduled job that embeds new items (does nothing when nothing is new)
  retrieve.py   find the most relevant past items for each new item (shadow mode for now)
"""
