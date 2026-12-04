# Fragility Index

A live monitor of US critical infrastructure. It collects public data on cyber
incidents, federal contracts, energy and transportation, then uses AI agents to
score that data into a set of "fragility meters."

> Status: early development. First collector (CISA KEV) is working; agents and dashboard are not built yet.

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

## Planned data areas

- **Cyber incidents:** public advisories and known exploited vulnerabilities
  - ✅ [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (`collectors/cisa_kev.py`)
- **Federal contracts:** infrastructure-related federal spending
- **Energy:** grid and supply data
- **Transportation:** disruptions and safety data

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

```bash
# Collect CISA's Known Exploited Vulnerabilities into data/fragility.db
python -m fragility_index.collectors.cisa_kev

# Run the tests (no internet needed)
pytest
```

Collectors are safe to re-run: records are updated in place, never duplicated.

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
