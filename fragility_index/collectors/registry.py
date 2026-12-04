"""The list of every scheduled job. Adding one here is all it takes to schedule it."""

from fragility_index.collectors import cisa_ics, cisa_kev, eia_grid, faa_status, usaspending
from fragility_index.collectors.base import Collector

ALL_COLLECTORS: list[Collector] = [
    cisa_kev.COLLECTOR,
    cisa_ics.COLLECTOR,
    faa_status.COLLECTOR,
    usaspending.COLLECTOR,
    eia_grid.COLLECTOR,
]


def all_jobs() -> list[Collector]:
    """Collectors first, then the rule-based alerts and provisional flags, then the
    scoring agents, so each tick flags and scores the freshest data."""
    from fragility_index.agents.alerts import ALERTS_JOB  # imported here to avoid a cycle
    from fragility_index.agents.provisional import PROVISIONAL_JOB
    from fragility_index.agents.scoring import ALL_SCORERS

    return ALL_COLLECTORS + [ALERTS_JOB, PROVISIONAL_JOB] + ALL_SCORERS


def get_collector(name: str) -> Collector:
    jobs = all_jobs()
    for job in jobs:
        if job.name == name:
            return job
    known = ", ".join(j.name for j in jobs)
    raise KeyError(f"No job named {name!r}. Known jobs: {known}")
