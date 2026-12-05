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
- **EIA's newest hours** are often incomplete and later revised. A reported 0 is kept (it usually means "not reported yet" but could be a real collapse); the energy meter treats the newest hours as provisional and flags drops in them rather than scoring them.

## AI scoring

Each sector meter is scored by Claude on a schedule. **Code gathers the evidence;
Claude judges it.**

The steps run as a [LangGraph](https://langchain-ai.github.io/langgraph/) graph
(`agents/graph.py`, spec section 9.4). Each step is a node: a small function that
reads a shared state and fills in its part. Edges decide what runs next.

```
START → tagger ─(nothing new)→ decay → END
          └─(something new)→ context ─(credentials and budget ok)→ analyst → guardrail → save → END
```

1. **Tagger** (code): builds the sector snapshot (`agents/evidence.py`), compares it
   with the meter's bookmark, and labels each new item with sector, severity and
   location (`agents/tagger.py`). Items the rules can't place are listed as
   untagged, ready for a cheap model later. Labels are not sent to Claude.
2. **Decay** (code, $0): runs only when nothing changed. Quiet-day decay or stop.
3. **Context** (code): the new items with baselines, freshness and reference ids
   (`kev:CVE-…`, `faa:…`; ended items and summary lines have refs too, so every
   fact the model sees can be cited), the previous score, and the other meters' current state
   (collected for the coming cluster watcher, not sent to Claude yet). The memory
   store (RAG) plugs in here later.
4. **Analyst**: Claude reads the evidence with a fixed scoring guide
   (`agents/prompts.py`) and returns a structured answer: score 0-100, headline,
   explanation, drivers citing evidence refs, confidence, and data gaps.
5. **Guardrail** (code): checks the answer (below) and writes the change line.
6. **Save** (code): stores the score in `meter_scores` with the exact evidence,
   model, tokens and estimated cost, then moves the bookmark.

Print the graph as a Mermaid diagram: `python -m fragility_index.agents.graph`.

| Meter | Built from |
|-------|------------|
| `cyber` | KEV + ICS advisories, incl. ICS flaws that are also actively exploited |
| `transportation` | FAA snapshots and 24-hour history |
| `energy` | EIA actual demand vs. forecast (confirmed hours scored; newest hours shown and flagged as provisional) |
| `federal_response` | Newly signed DHS / Energy / Transportation contracts |

Score bands: 0-19 normal, 20-39 guarded, 40-59 elevated, 60-79 high, 80-100 severe.
The band label is computed from the number in code, so they can't disagree.

**Fragility Index** (`agents/index.py`): half the average of the sector scores plus
half the worst one. A meter whose data sources have stopped updating (no successful
check in 3 of their intervals) is reported as stale and not counted. A quiet meter
with an old score still counts: scores only change when evidence does.

**How scoring keeps costs down** (`agents/evidence.py`, `agents/scoring.py`)
- *Event-driven.* Every 15 minutes each meter does a free check in plain code: it
  compares what it sees now with its bookmark (what it saw at its last score). Claude
  is called only when something meaningful changed:
  - cyber: a new known exploited vulnerability or ICS advisory
  - federal response: a new contract that passes the filters below
  - transportation: an airport's disruption starts or ends, or a delay crosses
    30 / 60 / 120 minutes (restricted closures are ignored)
  - energy: national demand vs. forecast (confirmed hours) moves into a new 2.5-point
    band, the number of operators 15%+ off forecast crosses 12 / 16 / 20 (6-11 is
    normal noise), or a provisional drop is confirmed
- *Only what's new.* Each call sends just the new items, the previous score, and a
  two-line recent-activity summary written by code.
- *Pre-filters* (`filters.py`). Contracts must be worth $1M+, except: emergency
  awards (emergency/disaster funding code, urgency justification or a national
  interest action) and awards to Palantir, Constellis or Amentum (also matched
  through the parent company) pass at any value; sole-source/no-bid awards pass
  from $250K (small purchases are routinely not competed). Homeland Security is limited to CISA,
  FEMA, Coast Guard and TSA; CISA is found through the *funding* office, because
  DHS's procurement office signs its contracts. ICS advisories are sent as title,
  sectors, severity and CVE numbers only.
- *Ranking when more than 20 items are new.* Cyber: most severe first (exploited
  industrial flaws, then ransomware-linked KEVs, then CVSS 9+ advisories, then other
  KEVs, then the rest). Federal: emergency, no-bid and watched-recipient awards first,
  then newest. The total count is always sent.
- *Prompt caching.* The fixed instructions (~1,100 tokens, all four sector guides)
  are one cached system prompt shared by every meter. Cache tokens are logged, so
  the savings are visible.
- *Quiet-day decay, no model.* After 24 hours with no new evidence, a meter eases
  25% of the way back toward 10 (at least one point), saved with `scored_by = decay`
  and $0 cost. It does not decay while a condition is ongoing: an active ground stop,
  ground delay program, full closure or 30+ minute delay; national demand 2.5%+ off
  forecast or 12+ operators off, or a provisional drop flag open; an actively exploited ICS flaw published in the last
  7 days; or an emergency contract signed in the last 7 days.
- *Cost tracking.* Every call logs its cost and token counts (input, output, cache
  read, cache write); `scheduler --status` shows spend per meter today and over 7
  days, calls, average cost per call, decays, budget left and cache savings.

**Provisional energy hours** (`agents/provisional.py`). EIA's newest 2 hours are often
revised. They are included, sent to Claude labeled *provisional*, and shown, but they
never move the energy meter on their own; the meter is judged on the confirmed hours
before them. A drop in a provisional hour is flagged immediately (logged as
`PROVISIONAL FLAG`, stored in `provisional_flags`, shown on the dashboard as
*flagged, not scored*): national demand 2.5%+ below forecast and below the confirmed
hours; one operator 20%+ below forecast that wasn't already that far off; or an
operator reporting zero. Open flags pause decay. Each flag is then checked against the
confirmation layer (outage trackers, Cloudflare Radar; `CONFIRMERS`, empty until those
sources are built): if confirmed, it counts in the meter right away. Otherwise, once
EIA has revised the hour, the flag is marked *revised away* or *persisted* (now
ordinary confirmed data); a zero that stays zero expires after 24 hours. `--status`
counts how often each flag type fires and how it ends, for tuning the thresholds.

**Critical alerts, no AI** (`agents/alerts.py`). Every 15 minutes, fixed rules check for:
an ICS advisory with severity 9.0+; an explicit national ground stop, or ground stops
at 10+ airports across 3+ FAA regions (regions come from a map of ~100 major airports in
`agents/faa_regions.py`; an unmapped airport counts toward the 10 but not toward the 3
regions, and is logged so it can be added); and a new KEV entry from an energy or water
vendor (the list in `config/energy_water_vendors.txt`, which you can edit, plus any
vendor named in an Energy or Water ICS advisory). Alerts are stored once in the
`alerts` table, logged as `CRITICAL ALERT`, and flagged for the dashboard. On its first
run the job records existing matches as a starting point instead of alerting on them.

**Safeguards**
- Daily spending cap; scoring pauses for the day once it is reached.
- Server-side refusal fallback: if a safety filter declines (cyber data can trip one),
  the request is re-run on a fallback model instead of failing. Fallback scores count
  at full weight in the meters and the Fragility Index, and are labeled: every score
  records `scored_by` (`primary` or `fallback`), and fallback scores also record the
  model that took over and the refusal's stop reason and category. (The API does not
  send the primary model's explanation text when a fallback succeeds, so
  `refusal_message` stays empty.) Each fallback is logged, and
  `scheduler --status` shows a per-meter fallback count.
- Weather calibration: routine weather (thunderstorm ground stops, delays at a few
  airports, local snow) keeps a meter at about 15 or below ("a few airports" means up to about 5); only major weather
  (multi-state outages, a hurricane damaging far inland, a storm disrupting several
  regions or transport modes) moves it, scored on impact whatever the cause. Live
  checks of this run only on request, since they cost money:
  `RUN_LIVE_EVALS=1 pytest tests/test_weather_calibration.py` (about 4 cents).
- The change from the previous score ("down 14 from 32") is written by code and
  saved as `change_text`; the model is told not to describe it, and any answer that
  mentions the previous score anyway (headline, explanation, drivers or data gaps)
  is flagged in `warnings_json` and logged.
- Claim guardrails (`agents/guardrails.py`, warnings only): "confirmed" attached to
  a provisional item (government sources are primary for their own facts, so "CISA
  confirms active exploitation" is fine); events called linked when the cited
  items share no CVE, vendor or threat actor; and events called coordinated, which
  always warns for now because no source can show intent. Negations ("not yet
  confirmed", "no sign of coordination") don't count. Any warning marks the score
  for review; the review queue will collect them.
- After changing the instructions, re-judge a meter from scratch with
  `python -m fragility_index.scheduler --rescore transportation` (otherwise a meter
  is only re-scored when its data changes).
- Feed text is passed as data inside `<evidence>` tags and the model is told not to
  follow instructions found there (prompt-injection guard).

**Turning it on.** Add credentials, either `ANTHROPIC_API_KEY=...` in `.env`
(recommended for the unattended schedule) or `ant auth login`. Then run
`python -m fragility_index.scheduler --all` once to score immediately. Without
credentials, scoring jobs are recorded as skipped and spend nothing.

**Settings** (optional, in `.env`):

| Setting | Default | Meaning |
|---------|---------|---------|
| `SCORING_MODEL` | `claude-sonnet-5-5` | e.g. `claude-opus-5-5` costs about twice as much |
| `SCORING_EFFORT` | `medium` | `low` / `medium` / `high` / `xhigh` / `max` |
| `SCORING_DAILY_BUDGET_USD` | `3.00` | daily cap on estimated scoring spend |
| `CONTRACT_MIN_USD` | `1000000` | contracts below this reach the model only if flagged |
| `CONTRACT_NOBID_MIN_USD` | `250000` | sole-source/no-bid contracts pass from this value |
| `CONTRACT_WATCHED_RECIPIENTS` | `PALANTIR,CONSTELLIS,AMENTUM` | pass at any value |
| `FAA_DELAY_BANDS_MIN` | `30,60,120` | delay bands that count as a change |
| `ENERGY_NATIONAL_BAND_PCT` | `2.5` | national demand band width, in percent |
| `ENERGY_OPERATOR_BANDS` | `12,16,20` | operator-count bands that count as a change |
| `EIA_PROVISIONAL_HOURS` | `2` | newest EIA hours treated as provisional |
| `PROVISIONAL_NATIONAL_DROP_PCT` | `2.5` | provisional national drop that raises a flag |
| `PROVISIONAL_OPERATOR_DROP_PCT` | `20` | provisional single-operator drop that raises a flag |
| `DECAY_QUIET_HOURS` | `24` | quiet time before a meter decays |
| `DECAY_FRACTION` | `0.25` | share of the distance to the resting level per decay |
| `DECAY_RESTING_SCORE` | `10` | where decay heads |

## Memory (RAG)

Memory answers "has something like this happened before?" for each new item a meter
sees (spec section 9.3).

**The idea, in plain words.** An *embedding* is a list of numbers that stands for
what a piece of text means. Texts with similar meanings get similar numbers, even
when they share no words. A *vector store* keeps those lists and finds the nearest
ones to a new item. Here the vector store is a table inside the same SQLite database
([sqlite-vec](https://github.com/asg017/sqlite-vec)), so there's no extra server.

**What's remembered** (`fragility_index/memory/documents.py`):
- the full KEV catalog
- ICS advisories
- contracts that pass the filters
- FAA episodes (an airport's ground stop or delay from start to end, grouped from
  the 15-minute snapshots)
- provisional flags and alerts
- each saved score's headline and explanation

Past score explanations are **prior assessments, not evidence**, and are marked that
way everywhere. EIA hourly numbers aren't embedded; the flags mark the notable hours.

**How retrieval works** (`memory/retrieve.py`). For each new item:
1. **Exact matches first**, plain SQL: same CVE, then same threat actor, same
   vendor + product, same vendor, contract recipient, airport or grid operator.
   Vendor and recipient names are normalized, so "QNAP Systems, Inc." matches "QNAP".
   Same CVE and same vendor + product always count. Same vendor *alone* also needs
   similarity 0.82 or higher, because Microsoft alone has ~400 KEV entries.
2. **Similar text second**: the nearest embeddings that score at least 0.86. The
   small model scores everything high: unrelated items average 0.62.

It never offers:
- anything already in the run's evidence
- alerts about the new items
- the meter's latest score
- a prior assessment written after the item began (that assessment judged the same item)

Caps: 3 matches per item, 12 per run, 240 characters per snippet.

**Logging.** Every retrieval is logged (the `memory_retrievals` and `retrieval_log`
tables and the log file), whether or not it's sent. In shadow mode
(`MEMORY_IN_PROMPT=0`), a test proves the request to the model is unchanged.

**Memory in the prompt** (on since 2026-12-05; `MEMORY_IN_PROMPT=0` returns to shadow
mode). If memory isn't indexed or retrieval fails, a meter is scored exactly as before
memory existed. The model gets two blocks:
- **Past records**, inside the evidence as `memory_past_items`. Each has a citable
  `memory:` ref, the new item it relates to, why it matched, and when. History can
  make a current item more or less concerning, but it **never raises the score on
  its own**: a "raises" driver citing only memory refs gets a warning.
- **Prior assessments**, in their own `<prior_assessments>` block *after* the evidence,
  labeled as this system's own earlier judgments, not evidence. They carry no refs.
  Citing one, or leaning on one in words ("as previously assessed"), gets a warning
  and marks the score for review.

The system prompt gains a short memory section, so scores with memory use a second
cached prompt. The saved `evidence_json`, its hash and the bookmarks never include
memory. What was sent is stored in `meter_scores.memory_json`.

**Comparison** (paid, by hand): `--compare-memory` scores each meter twice without
memory and twice with it, on identical evidence. It writes to `memory_comparisons`
only, never to the live meters, and counts toward the daily budget.
`--compare-report` shows the latest one again.

**The embedding model** is local: fastembed with `BAAI/bge-small-en-v1.5` (ONNX, no
PyTorch, no API key, $0).
- **Model files:** a 64 MB download on first use, stored in `data/models`.
- **Quiet runs:** the `memory_index` job runs every 15 minutes, just before the
  scorers, and embeds only new or changed items. With nothing new it takes about
  0.3 s and never loads the model.
- **When it embeds:** 2 CPU threads at lowered priority, about 550 MB of RAM while
  running, released when the run ends.
- **The first run (backfill):** 2,156 items in 74 s on an M1 Max.

```bash
python -m fragility_index.scheduler --memory cyber          # what shadow retrieval logged
python -m fragility_index.scheduler --memory-preview cyber  # try it now on recent items (writes nothing)
python -m fragility_index.scheduler --only memory_index     # index now
```

`--status` shows memory size and how often matches were prior assessments.

| Setting | Default | Meaning |
|---------|---------|---------|
| `MEMORY_ENABLED` | `1` | `0` turns shadow retrieval off |
| `MEMORY_IN_PROMPT` | `1` | `0` goes back to shadow mode (retrieval logged, nothing sent) |
| `MEMORY_PER_ITEM` | `3` | matches per new item |
| `MEMORY_PER_RUN` | `12` | matches per scoring run |
| `MEMORY_SNIPPET_CHARS` | `240` | snippet length |
| `MEMORY_MIN_SIMILARITY` | `0.86` | floor for similar-text matches (measured, see engineering notes) |
| `MEMORY_VENDOR_MIN_SIMILARITY` | `0.82` | floor for same-vendor, different-product matches |
| `MEMORY_THREADS` | `2` | CPU threads for the embedding model |

## Engineering notes

Problems that real data or testing caught, how they were found and fixed, and why
they mattered: see [`docs/engineering-notes.md`](docs/engineering-notes.md).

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
python -m fragility_index.scheduler --status            # last runs, fallbacks and scoring cost
python -m fragility_index.scheduler                     # run whatever is due
python -m fragility_index.scheduler --all               # run everything now
python -m fragility_index.scheduler --only faa_status   # run one job (e.g. score_cyber)
python -m fragility_index.scheduler --memory-preview cyber  # memory matches for recent items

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
│   ├── memory/        # RAG: memory items, local embeddings, retrieval
│   └── dashboard/
├── tests/             # automated tests
├── data/              # local data (not committed)
├── pyproject.toml     # project metadata and dependencies
└── .env.example       # template for API keys
```
