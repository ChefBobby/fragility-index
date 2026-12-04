"""The list of every collector. Adding one here is all it takes to schedule it."""

from fragility_index.collectors import cisa_ics, cisa_kev, eia_grid, faa_status, usaspending
from fragility_index.collectors.base import Collector

ALL_COLLECTORS: list[Collector] = [
    cisa_kev.COLLECTOR,
    cisa_ics.COLLECTOR,
    faa_status.COLLECTOR,
    usaspending.COLLECTOR,
    eia_grid.COLLECTOR,
]


def get_collector(name: str) -> Collector:
    for collector in ALL_COLLECTORS:
        if collector.name == name:
            return collector
    known = ", ".join(c.name for c in ALL_COLLECTORS)
    raise KeyError(f"No collector named {name!r}. Known collectors: {known}")
