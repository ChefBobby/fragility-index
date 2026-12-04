"""Shared pieces every collector uses: what a collector is, and polite HTTP helpers."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import requests

from fragility_index.storage.database import get_http_cache, save_http_cache

# Identify ourselves honestly to every server we contact.
USER_AGENT = "fragility-index/0.1 (public-data research project)"
DEFAULT_TIMEOUT = 30  # seconds to wait before giving up on a server


@dataclass(frozen=True)
class CollectResult:
    """What one collector run produced."""

    records: int  # how many records the source returned
    new: int  # how many of those were new to our database
    note: str = ""  # anything worth recording, e.g. "results truncated"
    not_modified: bool = False  # True when the source said "nothing changed"


class SkipRun(Exception):
    """Raise inside a collector to skip a run on purpose (e.g. no API key yet)."""


@dataclass(frozen=True)
class Collector:
    """A data source the scheduler can run.

    name:     short unique id, used in logs and the collector_runs table
    interval: how often to check the source for new data
    collect:  function that fetches, parses and saves; returns a CollectResult
    """

    name: str
    description: str
    interval: timedelta
    collect: Callable[[sqlite3.Connection], CollectResult]


def http_get(
    url: str,
    *,
    params: Any = None,
    conn: sqlite3.Connection | None = None,
    conditional: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
) -> requests.Response | None:
    """GET a URL. With conditional=True, ask the server "changed since last time?"

    Returns None when the server answers 304 Not Modified (nothing new to download).
    After saving the data, call remember_version(conn, url, response) so the next run
    can ask the same question. We wait until the data is safely saved, because if
    we remembered the version first and then the save failed, the next run would
    hear "not modified" and the data would never be saved.
    """
    headers = {"User-Agent": USER_AGENT}
    if conditional and conn is not None:
        etag, last_modified = get_http_cache(conn, url)
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified

    response = requests.get(url, params=params, headers=headers, timeout=timeout)
    if response.status_code == 304:
        return None
    response.raise_for_status()  # turn HTTP errors (404, 500...) into exceptions
    return response


def remember_version(conn: sqlite3.Connection, url: str, response: requests.Response) -> None:
    """Store the server's version markers (ETag / Last-Modified) for next time.

    Saved under the URL we requested (not response.url, which changes after a
    redirect), so http_get finds it again next run.
    """
    save_http_cache(
        conn, url, response.headers.get("ETag"), response.headers.get("Last-Modified")
    )


def http_post_json(url: str, payload: dict[str, Any], timeout: float = DEFAULT_TIMEOUT) -> Any:
    """POST a JSON body and return the JSON response (used by search-style APIs)."""
    response = requests.post(
        url, json=payload, headers={"User-Agent": USER_AGENT}, timeout=timeout
    )
    response.raise_for_status()
    return response.json()
