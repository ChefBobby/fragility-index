# Fragility Index

A live monitor of US critical infrastructure. It collects public data on cyber
incidents, federal contracts, energy and transportation, then uses AI agents to
score that data into a set of "fragility meters."

> Status: early development. Five collectors run automatically; agents and dashboard are not built yet.

## How it works

The project is a four-stage pipeline. Each stage has its own folder:

```
collect  ──►  store  ──►  score  ──►  display
collectors/   storage/    agents/     dashboard/
```

| Stage | Folder | What it does |
|-------|--------|--------------|
| Collect | `fragility_index/collectors/` | Fetches raw public data from government and open sources |
| Store | `fragility_index/storage/` | Saves the data and scores so every stage reads from one place |
| Score | `fragility_index/agents/` | AI agents read the data and turn it into meter readings, with explanations |
| Display | `fragility_index/dashboard/` | A web page that shows the meters and the evidence behind them |

## Data sources

All sources are public. Each collector runs automatically on its own schedule.

| Sector | Source | Collector | Checks every | Key needed |
|--------|--------|-----------|--------------|------------|
| Cyber | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | `cisa_kev` | 1 hour (skips download if unchanged) | No |
| Cyber | [CISA ICS Advisories](https://www.cisa.gov/news-events/cybersecurity-advisories/ics-advisories) | `cisa_ics` | 1 hour | No |
| Transportation | [FAA NAS Airport Status](https://nasstatus.faa.gov/) | `faa_status` | 15 minutes | No |
| Federal contracts | [USAspending.gov](https://www.usaspending.gov/) (DHS, Energy, Transportation) | `usaspending` | 6 hours | No |
| Energy | [EIA hourly grid demand](https://www.eia.gov/opendata/) | `eia_grid` | 1 hour | Yes, free: `EIA_API_KEY` in `.env` |

### Data quirks to remember when scoring

- **FAA "closures"** are often partial (e.g. closed only to private planes) and can last months. Read the reason text.
- **USAspending `award_amount`** is a contract's lifetime value. Old contracts reappear when modified; use `base_obligation_date` to find new awards.
- **EIA's newest hour** is often incomplete. Unreported demand is stored as empty (not 0), and figures a few hours old are more reliable.

## Setup

Requires Python 3.12 or newer.

```bash
# 1. Create a virtual environment (a private Python just for this project)
python3 -m venv .venv

# 2. Turn it on (do this every time you open a new terminal)
source .venv/bin/activate

# 3. Install the project in editable mode, with test tools
pip install -e ".[dev]"

# 4. Create your local secrets file from the template
cp .env.example .env
```

## Running

### Automatic schedule (macOS)

A macOS launchd job starts the scheduler every 15 minutes; the scheduler runs
whichever collectors are due. Every run is recorded in the `collector_runs` table
and logged to `data/logs/scheduler.log`.

```bash
python -m fragility_index.launchd install     # turn the schedule on
python -m fragility_index.launchd status      # check it's loaded and healthy
python -m fragility_index.launchd uninstall   # turn it off
```

The schedule runs while your Mac is on and you're logged in; checks missed
during sleep run on wake.

### By hand

```bash
python -m fragility_index.scheduler --status            # when each collector last ran
python -m fragility_index.scheduler                     # run whatever is due
python -m fragility_index.scheduler --all               # run everything now
python -m fragility_index.scheduler --only faa_status   # run one collector

pytest                                                  # run the tests (no internet needed)
```

Collectors are safe to re-run: records are updated in place, never duplicated.

### Adding a collector

Create a module in `fragility_index/collectors/` that defines a `COLLECTOR`
(name, interval, collect function), then add it to `collectors/registry.py`.
That's all it takes for the scheduler to start running it.

## Project layout

```
fragility-index/
├── fragility_index/   # application code
│   ├── collectors/
│   ├── storage/
│   ├── agents/
│   └── dashboard/
├── tests/             # automated tests
├── data/              # local data (not committed)
├── pyproject.toml     # project metadata and dependencies
└── .env.example       # template for API keys
```
