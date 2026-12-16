# BEAR inherited-risk pilot

**Does a low OpenSSF Scorecard score come *before* more vulnerability advisories?**
A small, reproducible pilot for the OpenSSF BEAR mentorship *"Measuring Inherited Supply Chain Risk Across Open Source Ecosystems"* (Winter–Spring 2027).

## Why this question

The mentorship's second question is how often well-scored projects depend on *weak* packages. The word "risk" in "inherited risk" assumes that a weak Scorecard score means a package is more likely to have security problems.

Applicants in [ossf/wg-bear](https://github.com/ossf/wg-bear/issues) have compared Scorecard scores and OSV advisories **at the same moment** (for example [#95](https://github.com/ossf/wg-bear/issues/95), [#77](https://github.com/ossf/wg-bear/issues/77)) and found that most weak dependencies have no known advisories. A snapshot can't tell you what happens *next*. This pilot checks the time order: score first, advisories after.

## The trick: a natural "before" date

deps.dev serves Scorecard results that all date from **2026-08-24**. This was first reported in [ossf/wg-bear#94](https://github.com/ossf/wg-bear/issues/94); in this sample, all 240 results carry that date, while the Scorecard API has a newer result for 217 of 218 repos. That's a problem for freshness, but it is exactly what a time-ordered test needs: every repo has a score taken on one known day, so any advisory **published after 2026-08-24** came after the score.

## What the pilot does

```
top 300 PyPI packages (by downloads, list of 2026-12-01)
  -> deps.dev: default version -> GitHub source repo -> Scorecard (overall, per check, date)
  -> Scorecard API: newest result for the same repo (only to compare dates)
  -> OSV: every advisory for the package (id, aliases, published, withdrawn)
  -> drop withdrawn advisories, merge aliases (GHSA / PYSEC / CVE of one issue)
  -> outcome: did the package get >= 1 advisory published after 2026-08-24?
```

240 of the 300 packages have a deps.dev Scorecard (13 have no GitHub source repo, 47 have no Scorecard). Data was pulled on 2026-12-16; the newest advisory in it is from 2026-12-10.

## Results

Full tables: [results/report.md](results/report.md). Machine-readable: [results/summary.json](results/summary.json).

### 1. Low scorers got *fewer* new advisories, not more

| Score on 2026-08-24 | Packages | With ≥ 1 advisory published after | Share (95% CI) |
|---|---|---|---|
| < 5 | 83 | 3 | 3.6% (1.2–10.1%) |
| 5 to < 7 | 91 | 14 | 15.4% (9.4–24.2%) |
| ≥ 7 | 66 | 9 | 13.6% (7.3–23.9%) |

Weak (< 5) vs the rest: 3/83 vs 23/157, one-sided Fisher exact p = 0.0055.

### 2. It isn't popularity

Splitting by download rank (1–100, 101–200, 201–300), weak packages get fewer new advisories in every band. Cochran–Mantel–Haenszel p = 0.028, common odds ratio 0.24.

### 3. It looks like disclosure

| Group | Packages | With ≥ 1 later advisory |
|---|---|---|
| Has a security policy (Scorecard `Security-Policy` = 10) | 123 | 21 (17.1%) |
| No security policy | 117 | 5 (4.3%) |

Projects with a security policy get later advisories four times as often. After controlling for it, the effect of a weak score shrinks (odds ratio 0.35) and is no longer significant (CMH p = 0.20).

### 4. Per check

Low `Maintained`, `Security-Policy`, `Fuzzing` and `SAST` scores all go with *fewer* later advisories. **`Code-Review` is the one check that points the "expected" way:** low 17/120 (14.2%) vs high 9/117 (7.7%).

## What this means for the BEAR project

- **An OSV advisory measures disclosure as well as insecurity.** Projects that publish security policies and GitHub advisories show up as "more vulnerable". Projects that don't, look clean.
- So "weak dependency → inherited **risk**" can't be supported by advisory counts alone. The final report should either use a better outcome (for example, time from advisory to fix, or advisories reported by third parties) or describe low-score dependencies as inherited weak **practices**.
- Individual checks behave differently. Code-Review deserves a closer look as a check that may track real risk.

## Limits

- One ecosystem (PyPI) and only the 300 most downloaded packages.
- One window: 2026-08-24 to 2026-12-16 (about 16 weeks).
- Package-level advisories: an advisory may affect versions other than the default one.
- Security-policy presence is itself a Scorecard check, so it's a proxy for "has a disclosure process", not a measurement of it.
- 26 packages with a later advisory is a small number. These are pilot findings to design the full study, not conclusions.

## Run it

Python 3.10+ and the standard library only.

```bash
python -m bear_pilot.fetch --top 300     # downloads and caches every response in data/raw/ (about 5 minutes)
python -m bear_pilot.analyze             # writes results/report.md and results/summary.json
python -m unittest discover -s tests -t .
```

`data/packages.jsonl` is the collected dataset (one line per package, including every advisory id and date), so `analyze` can be rerun without the network. The raw API cache in `data/raw/` is not committed.

## Files

```
bear_pilot/fetch.py      collect the dataset from deps.dev, the Scorecard API and OSV (cached)
bear_pilot/analyze.py    advisory clean-up, bands, popularity and security-policy controls, per-check table
bear_pilot/stats.py      Wilson interval, Fisher exact test, Cochran–Mantel–Haenszel (no dependencies)
tests/test_stats.py      unit tests for the statistics and advisory merging
data/packages.jsonl      the dataset
results/                 report.md and summary.json
```

## Data sources

- [deps.dev API v3](https://docs.deps.dev/api/v3/)
- [OpenSSF Scorecard API](https://api.securityscorecards.dev)
- [OSV API](https://google.github.io/osv.dev/api/)
- [top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) by Hugo van Kemenade

License: Apache-2.0
