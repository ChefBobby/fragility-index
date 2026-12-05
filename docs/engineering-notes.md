# Engineering notes

A running log of problems that real data or testing caught: what went wrong, how
we found it, how we fixed it, and why it mattered. Newest entries go at the bottom.
Each entry is committed together with its fix.

---

## 2026-12-03 · A critical advisory recorded without a severity

**What went wrong.** An industrial control system advisory from CISA, a flaw in
Subnet Solutions' PowerSYSTEM Center, which is used to manage power substations,
was rated 9.4 out of 10 (critical). We stored it with no severity at all.

**How we found it.** After the first real collection, we compared what we had
stored against the advisories themselves. This one stood out: a critical
power-grid advisory with an empty severity. CISA had written one of its scores as
a whole number ("v3 9") instead of with a decimal ("9.0"), and our parser only
recognized the decimal form. A second layout in the advisory tables also slipped
through.

**The fix.** The parser now accepts whole-number scores and both table layouts. A
test feeds it each format.

**Why it matters.** Severity is how the cyber meter and the alerts decide what
matters most. A parser that quietly drops a value is worse than one that crashes,
because nothing tells you it happened. The lesson: check what you actually stored,
not just whether the run reported success.

*Fix: commit `98be81b` (CISA ICS collector).*

---

## 2026-12-03 · EIA zeros showing as false blackouts

**What went wrong.** The Energy Information Administration (EIA) reports demand of
0 when a grid operator hasn't reported an hour yet. Stored as-is, that looked like
whole regions losing all power, Colorado for example.

**How we found it.** In the first real data, some operators showed a sudden drop
to exactly zero in the newest hour. Real demand never falls to zero, and the
"outage" disappeared when the hour was filled in later.

**The fix (first version).** Zero and negative values were stored as "unknown"
instead of 0. A test covers it. *(This turned out to go too far; see "Zeros stored
as missing" below.)*

**Why it matters.** A monitor that cries wolf on day one loses trust. Telling a
missing number apart from a real zero is one of the most common data-quality
problems.

*Fix: commit `27d4d89` (EIA collector).*

---

## 2026-12-03 · The EIA key appearing in error messages

**What went wrong.** EIA's API takes the access key as part of the web address. When
a request fails, the error message includes the full address, so the key would have
been written into our run log and log files.

**How we found it.** By reviewing what an error would look like before the
collector ran on a schedule, not after a leak.

**The fix.** The collector removes the key from any error before it is recorded,
and re-raises the error without the original attached, which would otherwise still
contain the address. A test forces a failure and checks the key is absent. Keys
live only in `.env`, which git ignores and only the owner can read.

**Why it matters.** Logs get shared, pasted into tickets and kept for a long time.
Secrets leak most often through side doors like error messages, not through the
code that uses them on purpose.

*Fix: commit `27d4d89` (EIA collector).*

---

## 2026-12-03 · Calm FAA hours missing from history

**What went wrong.** The transportation meter's hour-by-hour history only showed
hours that had at least one delay or closure. Calm hours, with FAA reporting
nothing wrong, silently disappeared, so the history looked busier than it was.

**How we found it.** Reviewing the history query while building the evidence for
the scoring agent. The query joined snapshots to their events, and a snapshot with
no events had nothing to join to, so it was dropped without any error.

**The fix.** The query now keeps every snapshot and counts calm ones as zero
disruptions (a "left join" instead of a plain join). A test includes an all-clear
snapshot and checks that its hour appears.

**Why it matters.** "Nothing happened" is data. Dropping the quiet hours makes
every period look worse than it was, and the model would have judged against a
distorted baseline.

*Fix: commit `2a4c668` (scoring agents).*

---

## 2026-12-04 · CISA contracts missed by the agency filter

**What went wrong.** The federal response meter was supposed to narrow Homeland
Security contracts to CISA, FEMA, the Coast Guard and TSA. Filtering on the agency
that *awarded* each contract would have found zero CISA contracts.

**How we found it.** Before writing the filter, we listed which Homeland Security
offices actually appear in the contract data. CISA wasn't there at all. Its
contracts are signed by DHS's central Office of Procurement Operations (37
contracts in our data). A test request to USAspending showed it also reports which
office *pays* for each contract.

**The fix.** The collector now stores each contract's funding office, and the filter
accepts a Homeland Security contract if CISA, FEMA, the Coast Guard or TSA either
awarded or funded it. On the next run, 7 CISA-funded contracts appeared that the
original filter would have missed. A test covers a CISA contract signed by the
procurement office.

**Why it matters.** The obvious field isn't always the right one. Checking what the
data really contains before writing a filter avoids building something that looks
right and quietly returns nothing.

*Fix: commit `e3d02d2` (cost-cutting changes).*

---

## 2026-12-04 · Energy thresholds that would have blocked decay forever

**What went wrong.** The energy meter treats "many grid operators far off forecast"
as an ongoing condition, which stops it from easing back down on quiet days. The
first threshold was 3 operators. In real data, 6 to 11 of about 64 operators are
*always* 15% or more off forecast, from reporting quirks rather than grid stress.
The meter would never have decayed.

**How we found it.** After building the feature but before it scored anything, we
measured the count across two days of real data, checking every few hours. It never
went below 6 and peaked at 11.

**The fix.** The thresholds now start above that normal background: 12, 16 and 20
operators. A test checks that 8 operators off forecast doesn't count as a condition.
The thresholds are settings, so they can be retuned as more data comes in.

**Why it matters.** A threshold has to be calibrated against what "normal" actually
looks like. A number picked by intuition can disable a feature without any error.

*Fix: commit `e3d02d2`.*

---

## 2026-12-04 · One shared flaw that would have frozen the cyber meter for a month

**What went wrong.** The cyber meter treated "an industrial advisory whose flaw is
also being actively exploited, in the last 30 days" as an ongoing condition that
blocks decay. In the real data, 7 advisories qualified. Six were Siemens advisories
from mid-November that all share one software component flaw (CVE-2026-111497).
The cyber meter couldn't have decayed until mid-December.

**How we found it.** The same check as the energy thresholds: before going live, we
asked which real items made each meter "ongoing", then listed the advisories behind
the cyber count.

**The fix.** Only advisories published in the last 7 days count as ongoing. The
30-day count stays in the meter's two-line summary as context. A test checks that a
20-day-old advisory no longer blocks decay but a new one does.

**Why it matters.** Real data repeats itself: one vendor publishes the same
underlying flaw across many products. A rule that counts items can be dominated by
a single event.

*Fix: commit `e3d02d2`.*

---

## 2026-12-04 · Decay that rounding would have left stuck

**What went wrong.** On quiet days a meter eases 25% of the way back toward 10. For
a score of 12 that means 11.5, and Python rounds 11.5 to 12 (it rounds halves to the
nearest even number). So a score of 12 would never actually decay.

**How we found it.** A unit test listing expected decay steps failed on the case
12 → 11. The same round of tests caught a second bug: the decay entry was dated with
the computer's clock instead of the run's own time, so tests simulating "25 hours
later" decayed twice.

**The fix.** Each decay now moves at least one point, and decay entries use the
run's time. Tests cover 12 → 11, 11 → 10, and one decay per quiet day.

**Why it matters.** Small numeric details like rounding cause bugs that only show up
at the edges. Writing out expected values for edge cases, not just typical ones,
catches them before real data does.

*Fix: commit `e3d02d2`.*

---

## 2026-12-04 · Zeros stored as missing, which would have hidden a real blackout

**What went wrong.** The fix for false blackouts (above) stored every 0 as
"unknown". That stopped the false alarms, but it also meant a real collapse to zero
would have vanished from the data as "missing" instead of showing up as a drop.

**How we found it.** An audit we ran when redesigning how the energy meter treats
EIA's newest hours. We asked whether any meter excluded data just for being recent
or incomplete, and this one did.

**The fix.** Reported zeros are kept. In EIA's newest, still-provisional hours, a
zero raises a flag (logged, shown as "flagged, not scored") so it can be checked.
In confirmed hours, the scoring math treats a zero as a reporting gap. Tests cover
both.

**Why it matters.** A fix for false positives can quietly create false negatives,
and for a monitor, missing a real blackout is the worse failure. Hiding a symptom
is not the same as handling it.

*Fix: commit `f4b5a89` (provisional energy hours).*

---

## 2026-12-04 · Tiny no-bid contracts flooding the federal meter

**What went wrong.** Sole-source and no-bid contracts were set to reach the model at
any value. In the real data, 40 of the 57 contracts the federal meter tracked were
small no-bid purchases, with a median value of about $46,000. Small purchases are
routinely not competed, so these were mostly routine. And since new ones arrive
constantly, the meter would have paid for a model call after almost every
contracts check.

**How we found it.** After building the filters, we broke down *why* each tracked
contract had passed. The no-bid exception accounted for nearly three-quarters.

**The fix.** No-bid contracts now need to be worth $250,000 or more (a setting).
Emergency contracts and awards to watched recipients still pass at any value. The
meter went from 57 tracked contracts to 21. Tests cover the floor, the boundary, and
a small contract that is both emergency and no-bid.

**Why it matters.** A rule that sounds sensible ("flag every no-bid contract") can
drown the signal in routine noise and drive up cost. Looking at what a filter
actually lets through is the only way to know.

*Fix: commit `4f6d9a6`.*

---

## 2026-12-04 · The transportation meter scoring routine weather too high

**What went wrong.** A thunderstorm ground stop at Atlanta plus delays at Houston, an
ordinary summer-afternoon event, scored 32 ("guarded"). Routine weather should keep
the meter in the normal band.

**How we found it.** Reading the first real scores after the AI scoring went live.
The explanation itself called the event "routine weather", yet the number put it
above normal.

**The fix.** The instructions now spell out the calibration:
- Routine weather keeps a meter at about 15 or below. That includes thunderstorm
  ground stops, delays at up to about 5 airports (even at a major hub) and local snow.
- Only major weather moves it: multi-state power outages, a hurricane damaging far
  inland, or a storm disrupting several regions at once.
- A natural cause doesn't make it less real. It is scored on impact.

Paid live tests (run on request) check that a routine Atlanta thunderstorm stays
normal (scored 10) and that a multi-state winter storm moves both transportation
(68) and energy (55). A new `--rescore` command re-judged the live meter: 32 → 18 →
14. The first live energy test failed because the test data was dated 2099 and the
model rightly called it "bad data"; realistic dates fixed the test.

**Why it matters.** A meter that overreacts to everyday events becomes noise, and
people stop reading it. Calibration has to be written down and tested, not left to
the model's instincts.

*Fix: commits `e012269` and `82edf63`.*

---

## 2026-12-04 · The model misdescribing the change from the previous score

**What went wrong.** After the rescore, the explanation said the new score of 18 was
"a little above the guarded previous score of 32". It was 14 points *below*.

**How we found it.** Reading the rescored explanation. Our existing checks only
verified that every item the model cited was real, so a wrong comparison passed.

**The fix.** The change line ("down 14 from 32", "unchanged at 18", "first score")
is now written by code and saved with each score. The model is told not to describe
the comparison at all. A new check flags any headline, explanation, driver or data
gap that mentions the previous score anyway, while ignoring the same number in
other contexts like "32 airports". Run over the earlier answers, it flagged all
five, including this slip. The next rescores came back clean.

**Why it matters.** Language models are good at judgment and wording but unreliable
at simple arithmetic and comparisons. Anything that can be computed exactly should
be computed in code, and the model's prose should be checked against it.

*Fix: commit `82edf63`.*

---

## 2026-12-04 · Moving the scoring code into a graph silently renamed its log lines

**What went wrong.** When the scoring steps moved from `agents/scoring.py` into the
new LangGraph graph in `agents/graph.py`, the cost and warning log lines moved with
them and started coming from a different logger (`agents.graph` instead of
`agents.scoring`). Nothing broke loudly. Anything that reads or filters the logs
by name would just have stopped seeing the cost lines.

**How we found it.** An existing test,
`test_cache_tokens_are_saved_logged_and_priced`, listens to the scoring logger for
the cost line, and it failed after the move. The same test run caught a second
slip, this one in a new guardrail: "awaits confirmation" was read as a claim of
confirmation, because the negation list had "awaiting" but not "awaits".

**The fix.** The graph logs under the old logger name, so log output is identical.
"await", "awaits" and "awaited" now count as negations, with a test case. Installing
LangGraph also brought in `langsmith`, whose code triggers a Python 3.14
deprecation warning. Its unused pytest plugin is now turned off and the warning
is filtered in tests. Tracing stays off because no `LANGSMITH_*` settings exist.

**Why it matters.** A restructure is only safe if behavior stays exactly the same,
including side effects like logs. The full existing test suite ran unchanged against
the new graph as the proof.

*Fix: the commit that adds `agents/graph.py`.*

---

## 2026-12-04 · Evidence the model could read but not cite

**What went wrong.** The first live score from the new scoring graph (transportation,
score 11) came back with two warnings. One finding, "the ground stop at Atlanta has
ended", cited a made-up ref, "ATL". Another, "ground stops at 2 airports in the last
24 hours, within routine levels", cited nothing at all.

**How we found it.** The existing citation check flagged both, and the evidence
saved with the score showed why. Items that had *ended* and the two-line
`recent_activity` summary were sent to the model without `ref` ids. The model is
told to cite only exact refs, so it had nothing proper to point to. The old code
had the same gap; it showed up now because the Atlanta ground stop cleared.

**The fix.** Everything the model can cite now has a ref:
- Summary lines are sent as `{"ref": "activity:transportation:1", "text": ...}`.
- Ended items carry a ref built from their bookmark key, e.g.
  `ended:faa:ATL:ground_stop_programs:active`.

The prompt is unchanged, so the weather calibration still holds. Bookmark keys are
unchanged too, so the live meters didn't treat the fix as new evidence. A new test
builds evidence for all four meters and asserts that every item and summary line has
a unique ref. The transportation rescore came back with no warnings, and its
"routine levels" finding now cites `activity:transportation:1` and `:2`.

**Why it matters.** "Evidence over authority" only works if every fact the model
sees can be traced. If a fact has no id, a correct answer still looks unsupported,
and the model is pushed toward inventing ids.

*Fix: the commit that adds `tests/test_evidence_refs.py`.*


---

## 2026-12-04 · One company under several names breaks exact matching

**What went wrong.** Memory matches past items by exact keys such as "same vendor".
The real data spells one company several ways. In the KEV catalog: "QNAP" and
"QNAP Systems", "Meta" and "Meta Platforms", "PHP" and "PHP Group", and one entry
naming two companies at once ("D-Link and TRENDnet"). ICS advisories have no vendor
field at all. The vendor is just the start of the title ("Siemens SIMATIC WinCC",
"Hitachi Energy CoreTec Product"). Matching names as written would have missed most
of the "same vendor" history.

**How we found it.** Before writing the memory builder, we grouped all 305 KEV
vendor names by their first word and read the ICS titles.

**The fix.** Names are normalized before they become keys: lowercase, parentheses
and punctuation removed, trailing company-form words dropped ("Inc", "Systems",
"Group", "Platforms" ...). A field naming two companies gives two keys. An ICS
title's vendor is the longest known vendor it starts with (every KEV vendor plus the
energy/water watch list), or else its first word. So "Hitachi Energy" isn't cut down
to "Hitachi". Contract recipients use the same normalization ("AMENTUM SERVICES,
INC." becomes "amentum services"). Tests cover each case.

**Why it matters.** An exact match that silently fails looks the same as "nothing
like this has happened before". That's the most misleading answer memory could give.

*Fix: the commit that adds `fragility_index/memory/` (store, embedder, indexer).*

---

## 2026-12-04 · Memory echoing the assessment that judged the same item

**What went wrong.** The first retrieval preview on real data matched six of ten
cyber items to the same past score: the Dec 4 cyber assessment, as a "same CVE"
match. That assessment had cited those very KEV entries. Transportation did the same
thing: the SNA closure matched three assessments that had been written *while that
closure was going on*. That isn't history. It's the system's own opinion of the same
item, and it would crowd out real past events.

**How we found it.** We ran `--memory-preview` on every meter after the backfill and
read every match.

**The fix.** A prior assessment counts only if it was written before the new item
began (before the KEV entry's date added, or before the FAA episode started). In live
use a truly new item can't have been assessed yet, but a rescore, or a long FAA
episode, would hit this every time. A test checks that the earlier assessment is
still found and the echo is not. After the fix the cyber preview showed real
same-vendor history instead (older Rejetto, Drupal and GeoServer flaws).

**Why it matters.** It's the "evidence over authority" rule seen from the memory
side. A meter that reads its own past opinion of an item as support for that item is
just agreeing with itself. The user's rule for the next step, that prior assessments
are labeled and can never be cited, rests on this.

*Fix: the commit that adds shadow retrieval (`memory/retrieve.py`).*

---

## 2026-12-04 · A similarity floor that let in unrelated items

**What went wrong.** Similar-text matching had a floor of 0.80 (on a scale where 1
means the same meaning). In the first preview, "WAGO OS Linux" matched "Subnet
Solutions PowerSYSTEM Center" at 0.83. They're two different industrial products
with nothing in common.

**How we found it.** We measured the scores across the real memory (2,156 items, 20,000
random pairs). The small local model gives everything high scores. Unrelated items
average 0.62, and the top 1% of random pairs already reach 0.79. So 0.80 let about
20 weak matches through for every item looked up. Reading sample pairs by band:
0.80–0.84 is "same big vendor, different product", 0.84–0.88 "same product family"
(Chromium V8 vs. WebGL, Cisco IOS vs. IOS XE), and above 0.88 near-duplicates.

**The fix.** The default floor is now 0.86 (`MEMORY_MIN_SIMILARITY`), above about
99.5% of random pairs. Exact-key matches (same CVE, vendor, airport ...) don't use
the floor. Their similarity score only orders them.

**Why it matters.** A similarity score only means something relative to its own
model. A number borrowed from another model, or from intuition, gives you noise that
looks like insight. If the embedding model changes, measure again.

*Fix: the commit that adds shadow retrieval (`memory/retrieve.py`).*

---

## 2026-12-04 · Memory repeating what the model can already see

**What went wrong.** The energy preview's top memory match was the open AZPS drop
flag. That flag is already in the same run's evidence, under the provisional hours.
Memory was showing the model the same fact twice, once as "the past".

**How we found it.** The same preview read-through. The flag's period was *later*
than the hours being judged, which gave it away.

**The fix.** Nothing whose ref appears anywhere in the run's evidence is offered as
memory. Before, only the new items themselves were excluded. With the fix, energy
memory shows the *past* AZPS drops instead, all revised away. That's the base-rate
context memory is for: this operator's provisional drops are usually reporting
glitches. A test checks it.

**Why it matters.** Saying the same fact twice makes it look more important, which
quietly inflates a score. Memory should add only what the model doesn't already have.

*Fix: the commit that adds shadow retrieval (`memory/retrieve.py`).*

---

## 2026-12-04 · "Same vendor" matching unrelated products from big vendors

**What went wrong.** Exact-key matches skipped the similarity floor. So a new
Microsoft Azure API Management flaw pulled in Microsoft Configuration Manager and
Open Management Infrastructure entries (similarity 0.78) just for sharing a vendor.
Microsoft has about 400 KEV entries, Cisco 104, Apple 96. For vendors that size,
"same vendor" says almost nothing.

**How we found it.** Reading the shadow retrieval preview. The user then set the
rule: same CVE always counts, same vendor + same product counts, and same vendor
alone needs a similarity floor picked from the data.

**How the floor was chosen.** We compared similarity across all same-vendor KEV pairs
(about 100,000):
- **Same product:** median 0.78.
- **Different product:** median 0.72. 0.78–0.80 is unrelated products (Office vs.
  Windows OLE, Word vs. Internet Explorer). 0.80–0.82 is mixed (two Windows privilege
  escalations, but also FortiSandbox vs. FortiOS). From 0.82 it's the same product
  family (Chromium vs. Chromium V8, IOS vs. IOS XE).

**The fix.** A new `product` key (vendor + normalized product, e.g.
`siemens|simatic wincc`). It ranks just below same CVE and same actor, and counts at
any similarity. ICS advisories get their product from the title minus the vendor, so
"Siemens SIMATIC WinCC" matches a KEV entry for Siemens "SIMATIC WinCC". Same vendor
alone needs similarity 0.82 or higher (`MEMORY_VENDOR_MIN_SIMILARITY`), which keeps
7.7% of same-vendor, different-product pairs. Name variants of one product family
("Chromium" vs. "Chromium V8") miss the product key but usually pass the vendor
floor. Tests cover each rule. On live data the Azure item now gets no match, and
Drupal Core and GeoServer items match their own earlier flaws as `same_product`.

**Why it matters.** Matching on a key is only as strong as the key is specific.
The same check applies whenever a new key type is added.

*Fix: the commit that adds the `product` key.*

---

## 2026-12-04 · One product written with and without its vendor's name

**What went wrong.** The same-product match missed a real pair. Two Acronis KEV entries
name the same product differently: "Acronis Backup" in one and "Backup" in the other
(vendor "Acronis" both times). Their product keys differed (`acronis|acronis backup`
vs. `acronis|backup`), so the pair was labeled only `same_vendor`. It still matched,
because it cleared the 0.82 vendor floor, but two differently worded flaws in one
product could have scored under 0.82 and been dropped.

**How we found it.** Reading the cyber `--memory-preview` after the vendor rule was
added: an obviously same-product pair labeled `same_vendor`.

**The fix.** Product names drop a leading vendor name before becoming keys
("TYPO3 CMS" becomes `typo3|cms`, "WordPress Core" becomes `wordpress|core`). A
product that is only the vendor's name ("UnrealIRCd" by UnrealIRCd) keeps it.
- **In the catalog:** 141 of 1,814 KEV entries repeat the vendor in the product. 53
  had more words after the vendor and were re-keyed (no re-embedding). The other 88
  use just the vendor's name and didn't change.
- **Checks:** a check of the whole database finds no stored key that differs from a
  fresh rebuild. Tests cover both spellings.

**Why it matters.** An exact key is only exact if the source spells it one way.
CISA doesn't, so normalization has to absorb that.

*Fix: the commit that adds `product_name` in `memory/documents.py`.*

---

## 2026-12-05 · The memory preview judged a different day from the scorer

**What went wrong.** `--memory-preview` picked "recent items" by the Mac's local date,
while the scorers use the UTC date. Every evening (US Central), from 6 pm local, UTC
is already the next day, so the two disagree. The preview then showed a 7-day window
starting one day earlier than a real rescore would use. On Dec 4 at 11:55 pm local,
the preview listed 10 cyber items with 11 matches. A rescore at the same moment saw 7
items with 3 matches, because the Drupal and GeoServer entries had already aged out
of its window.

**How we found it.** The with/without-memory comparison sent cyber 3 memory items,
not the 11 the preview had shown an hour earlier, and we traced the difference.

**The fix.** The preview uses the UTC date, like the scorers.

**Why it matters.** A preview is only useful if it shows exactly what the real run
will do. Use one clock everywhere: UTC.

*Fix: the commit that adds memory to the prompt (`MEMORY_IN_PROMPT`).*

---

## 2026-12-05 · The energy meter shifts when the prompt changes, even with no new facts

**What we saw.** In the memory comparison, energy scored 6 / 6 without memory and
8 / 8 with it, even though its memory driver *lowered* concern (past AZPS drops were
revised away). In the live weather evals, the winter-storm grid scenario scored 62
with the old prompt and 72 with the memory prompt. That scenario's database holds no
past energy records, so memory matched nothing.

**How we found it.** Comparing runs, then a diagnostic (4 energy calls, $0.058). Two
runs with the memory section added to the system prompt but **no memory items**
scored 8 and 8, the same as with full memory. So the shift comes from changing the
prompt, not from the memory content.
- The memory section says nothing about energy or about raising scores.
- Transportation moved the other way under the same change (10 / 8 to 8 / 8), and
  its routine and storm scenarios didn't move at all (10 and 68 both times).
- Every run gave the same reasoning. Even the raises/lowers labels on identical
  findings flip between runs.

**What we did.** Nothing to fix in the instructions: calibration holds on both prompts
(routine weather 10, storms 62–72, well past the 40 threshold). Memory was switched on
as planned.

**Why it matters.** Energy is the meter most sensitive to wording. Any prompt change
can move it by a few points in the normal band, and by about 10 in a storm, without
any change in the facts. When we tune energy, or swap models later (DeepSeek), compare
several runs, not one. A single run can't tell a real effect from this sensitivity.

*Commit: the one that switches `MEMORY_IN_PROMPT` on by default.*
