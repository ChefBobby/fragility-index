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
