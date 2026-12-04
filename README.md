# Fragility Index

A live monitor of US critical infrastructure. It collects public data on cyber
incidents, federal contracts, energy and transportation, then uses AI agents to
score that data into a set of "fragility meters."

> Status: early development. Five collectors run automatically, and AI scoring agents are built (they activate once Anthropic credentials are added). The dashboard is not built yet.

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

## AI scoring

Each sector meter is scored by Claude on a schedule. **Code gathers the evidence;
Claude judges it.**

1. `agents/evidence.py` summarizes the latest data with baselines, freshness and
   reference ids (`kev:CVE-…`, `faa:…`), handling the data quirks above.
2. Claude reads it with a fixed scoring guide (`agents/prompts.py`) and returns a
   structured answer: score 0-100, headline, explanation, drivers citing evidence
   refs, confidence, and data gaps.
3. The answer is checked (score in range, every cited ref exists) and saved to
   `meter_scores` together with the exact evidence, model, tokens and estimated cost.

| Meter | Built from |
|-------|------------|
| `cyber` | KEV + ICS advisories, incl. ICS flaws that are also actively exploited |
| `transportation` | FAA snapshots and 24-hour history |
| `energy` | EIA actual demand vs. forecast (newest, incomplete hours excluded) |
| `federal_response` | Newly signed DHS / Energy / Transportation contracts |

Score bands: 0-19 normal, 20-39 guarded, 40-59 elevated, 60-79 high, 80-100 severe.
The band label is computed from the number in code, so they can't disagree.

**Fragility Index** (`agents/index.py`): half the average of fresh sector scores plus
half the worst one. Scores older than 12 hours are reported as stale, not counted.

**Safeguards**
- Runs only when the evidence changed since the last score.
- Daily spending cap; scoring pauses for the day once it is reached.
- Server-side refusal fallback: if a safety filter declines (cyber data can trip one),
  the request is re-run on a fallback model instead of failing. Fallback scores count
  at full weight in the meters and the Fragility Index, and are labeled: every score
  records `scored_by` (`primary` or `fallback`), and fallback scores also record the
  model that took over and the refusal's stop reason and category. (The API does not
  send the primary model's explanation text when a fallback succeeds, so
  `refusal_message` stays empty.) Each fallback is logged, and
  `scheduler --status` shows a per-meter fallback count.
- Feed text is passed as data inside `<evidence>` tags and the model is told not to
  follow instructions found there (prompt-injection guard).

**Turning it on.** Add credentials, either `ANTHROPIC_API_KEY=...` in `.env`
(recommended for the unattended schedule) or `ant auth login`. Then run
`python -m fragility_index.scheduler --all` once to score immediately. Without
credentials, scoring jobs are recorded as skipped and spend nothing.

**Settings** (optional, in `.env`):

| Setting | Default | Meaning |
|---------|---------|---------|
| `SCORING_MODEL` | `claude-opus-5-5` | e.g. `claude-sonnet-5-5` costs about half |
| `SCORING_EFFORT` | `medium` | `low` / `medium` / `high` / `xhigh` / `max` |
| `SCORING_INTERVAL_HOURS` | `3` | how often each meter is re-scored |
| `SCORING_DAILY_BUDGET_USD` | `3.00` | daily cap on estimated scoring spend |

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
python -m fragility_index.scheduler --status            # when each job last ran
python -m fragility_index.scheduler                     # run whatever is due
python -m fragility_index.scheduler --all               # run everything now
python -m fragility_index.scheduler --only faa_status   # run one job (e.g. score_cyber)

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
