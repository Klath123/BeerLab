"""Analyse data/packages.jsonl and write results/report.md + results/summary.json.

Question: is a repo's Scorecard score at time T followed by more OSV advisories after T?
T is the date deps.dev's Scorecard result was produced for that repo.

Advisory handling:
  * withdrawn advisories are dropped;
  * advisories that are aliases of each other (GHSA / PYSEC / CVE ids for the
    same issue) are merged into one, dated by the earliest `published` in the group;
  * the outcome per package is "at least one advisory published after T",
    which is robust to how many ids one issue gets.

Usage:  python -m bear_pilot.analyze
"""
import collections, datetime as dt, json, os
from bear_pilot.stats import wilson, fisher_less, cmh

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IN = os.path.join(ROOT, "data", "packages.jsonl")
OUT = os.path.join(ROOT, "results")
CHECKS = ["Maintained", "Code-Review", "Security-Policy", "Vulnerabilities", "Branch-Protection", "Signed-Releases", "Fuzzing", "SAST"]


def ts(s):
    """Parse an ISO date or timestamp; dates without a zone (the Scorecard API sends some) are UTC."""
    d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def merge_advisories(advs):
    """Group advisories that share an id or alias; return list of earliest-published datetimes."""
    parent = {}
    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    live = [a for a in advs if a.get("published") and not a.get("withdrawn")]
    for a in live:
        for alias in a.get("aliases", []):
            parent[find(alias)] = find(a["id"])
        find(a["id"])
    first = {}
    for a in live:
        root, pub = find(a["id"]), ts(a["published"])
        first[root] = min(first.get(root, pub), pub)
    return list(first.values())


def load():
    rows, meta = [], {}
    with open(IN, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if "_meta" in r:
                meta = r["_meta"]
                continue
            if r["dd_score"] is not None:
                t = ts(r["dd_date"])
                pubs = merge_advisories(r["advisories"])
                r["n_before"] = sum(p <= t for p in pubs)
                r["n_after"] = sum(p > t for p in pubs)
                r["any_after"] = r["n_after"] > 0
            rows.append(r)
    return meta, rows


def rate_row(label, grp):
    k, n = sum(r["any_after"] for r in grp), len(grp)
    lo, hi = wilson(k, n)
    return {"group": label, "packages": n, "with_advisory_after": k,
            "share_pct": round(100 * k / n, 1) if n else None, "ci95": [round(lo, 1), round(hi, 1)]}


def two_by_two(grp, exposed):
    """(a, b, c, d) with exposed = weak score, event = any advisory after."""
    a = sum(1 for r in grp if exposed(r) and r["any_after"])
    b = sum(1 for r in grp if exposed(r) and not r["any_after"])
    c = sum(1 for r in grp if not exposed(r) and r["any_after"])
    d = sum(1 for r in grp if not exposed(r) and not r["any_after"])
    return a, b, c, d


def md_table(rows, cols):
    head = "| " + " | ".join(c for c, _ in cols) + " |\n| " + " | ".join("---" for _ in cols) + " |\n"
    return head + "".join("| " + " | ".join(str(f(r)) for _, f in cols) + " |\n" for r in rows)


def main():
    meta, rows = load()
    scored = [r for r in rows if r["dd_score"] is not None]
    weak = lambda r: r["dd_score"] < 5
    S = {"meta": meta, "packages": len(rows), "scored": len(scored),
         "dropped": dict(collections.Counter(r["dropped"] for r in rows if r["dropped"]))}

    # 1. dates: how old is deps.dev's Scorecard, and how does it compare with the API?
    dd_dates = collections.Counter(r["dd_date"][:10] for r in scored)
    with_api = [r for r in scored if r["api_date"]]
    newer = [r for r in with_api if ts(r["api_date"]) > ts(r["dd_date"])]
    crossed = [r for r in with_api if r["api_score"] is not None and (r["dd_score"] < 5) != (r["api_score"] < 5)]
    S["dates"] = {"deps_dev_dates": dict(dd_dates), "with_api_result": len(with_api),
                  "api_newer_than_deps_dev": len(newer), "cross_5_threshold_between_sources": len(crossed)}
    window_end = max(ts(a["published"]) for r in scored for a in r["advisories"] if a.get("published"))

    # 2. main bands
    bands = [("< 5", lambda r: r["dd_score"] < 5), ("5 to < 7", lambda r: 5 <= r["dd_score"] < 7), (">= 7", lambda r: r["dd_score"] >= 7)]
    S["bands"] = [rate_row(b, [r for r in scored if f(r)]) for b, f in bands]
    a, b, c, d = two_by_two(scored, weak)
    S["weak_vs_rest"] = {"weak": [a, a + b], "rest": [c, c + d], "fisher_one_sided_p_fewer": round(fisher_less(a, b, c, d), 4)}
    S["history_bands"] = [{"group": bl, "with_advisory_before": sum(r["n_before"] > 0 for r in scored if f(r)),
                           "packages": sum(1 for r in scored if f(r))} for bl, f in bands]

    # 3. control for popularity: strata by download rank
    strata = [("rank 1-100", lambda r: r["rank"] <= 100), ("rank 101-200", lambda r: 100 < r["rank"] <= 200), ("rank 201-300", lambda r: r["rank"] > 200)]
    tabs, S["by_popularity"] = [], []
    for name, f in strata:
        grp = [r for r in scored if f(r)]
        t = two_by_two(grp, weak)
        tabs.append(t)
        S["by_popularity"].append({"stratum": name, "weak": f"{t[0]}/{t[0]+t[1]}", "rest": f"{t[2]}/{t[2]+t[3]}"})
    chi2, p, odds = cmh(tabs)
    S["cmh_popularity"] = {"chi2": round(chi2, 2), "p_two_sided": round(p, 4), "mh_odds_ratio_weak": round(odds, 2)}

    # 4. control for having a security policy (Scorecard Security-Policy check = 10)
    sp_known = [r for r in scored if r["dd_checks"].get("Security-Policy", -1) >= 0]
    has_sp = lambda r: r["dd_checks"].get("Security-Policy") == 10
    S["security_policy"] = [rate_row("has security policy", [r for r in sp_known if has_sp(r)]),
                            rate_row("no security policy", [r for r in sp_known if not has_sp(r)])]
    tabs = [two_by_two([r for r in sp_known if has_sp(r) == v], weak) for v in (True, False)]
    chi2, p, odds = cmh(tabs)
    S["cmh_security_policy"] = {"chi2": round(chi2, 2), "p_two_sided": round(p, 4), "mh_odds_ratio_weak": round(odds, 2),
                                "strata": [f"weak {t[0]}/{t[0]+t[1]} vs rest {t[2]}/{t[2]+t[3]}" for t in tabs]}

    # 5. per check: low (< 5) vs high (>= 5), inconclusive (-1) left out
    S["per_check"] = []
    for chk in CHECKS:
        known = [r for r in scored if r["dd_checks"].get(chk, -1) is not None and r["dd_checks"].get(chk, -1) >= 0]
        lo = [r for r in known if r["dd_checks"][chk] < 5]
        hi = [r for r in known if r["dd_checks"][chk] >= 5]
        if lo and hi:
            S["per_check"].append({"check": chk, "low": rate_row("low", lo), "high": rate_row("high", hi)})

    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(S, f, indent=2, default=str)

    T0 = min(dd_dates)
    md = [f"# Pilot results\n\nGenerated by `python -m bear_pilot.analyze` from `data/packages.jsonl`.\n",
          f"- Sample: top {meta.get('top')} PyPI packages (list updated {meta.get('top_pypi_last_update')}); {S['scored']} have a deps.dev Scorecard. Dropped: {S['dropped']}.",
          f"- deps.dev Scorecard dates: {dict(dd_dates)}. The Scorecard API has a newer result for {len(newer)} of {len(with_api)} repos; {len(crossed)} repos are on different sides of 5 depending on the source.",
          f"- Window: advisories published after {T0} up to the newest advisory seen ({window_end.date()}). Withdrawn advisories dropped, aliases merged.\n",
          "## Share of packages with at least one advisory published after the score date\n",
          md_table(S["bands"], [("Score on the deps.dev date", lambda r: r["group"]), ("Packages", lambda r: r["packages"]),
                                ("With >= 1 later advisory", lambda r: r["with_advisory_after"]), ("Share", lambda r: f"{r['share_pct']}%"),
                                ("95% CI", lambda r: f"{r['ci95'][0]}-{r['ci95'][1]}%")]),
          f"\nWeak (< 5) vs the rest: {S['weak_vs_rest']['weak'][0]}/{S['weak_vs_rest']['weak'][1]} vs {S['weak_vs_rest']['rest'][0]}/{S['weak_vs_rest']['rest'][1]}; one-sided Fisher exact p (weak has fewer) = {S['weak_vs_rest']['fisher_one_sided_p_fewer']}.\n",
          "## Controlling for popularity (download rank)\n",
          md_table(S["by_popularity"], [("Stratum", lambda r: r["stratum"]), ("Weak with later advisory", lambda r: r["weak"]), ("Rest with later advisory", lambda r: r["rest"])]),
          f"\nCochran-Mantel-Haenszel: chi2 = {S['cmh_popularity']['chi2']}, p = {S['cmh_popularity']['p_two_sided']}, common odds ratio for weak = {S['cmh_popularity']['mh_odds_ratio_weak']}.\n",
          "## Controlling for a published security policy\n",
          md_table(S["security_policy"], [("Group", lambda r: r["group"]), ("Packages", lambda r: r["packages"]), ("With >= 1 later advisory", lambda r: r["with_advisory_after"]), ("Share", lambda r: f"{r['share_pct']}%")]),
          f"\nWeak vs rest within each group: {'; '.join(S['cmh_security_policy']['strata'])}. CMH p = {S['cmh_security_policy']['p_two_sided']}, common odds ratio for weak = {S['cmh_security_policy']['mh_odds_ratio_weak']}.\n",
          "## Per check: low (< 5) vs high (>= 5), inconclusive results left out\n",
          md_table(S["per_check"], [("Check", lambda r: r["check"]), ("Low: later advisory", lambda r: f"{r['low']['with_advisory_after']}/{r['low']['packages']} ({r['low']['share_pct']}%)"),
                                    ("High: later advisory", lambda r: f"{r['high']['with_advisory_after']}/{r['high']['packages']} ({r['high']['share_pct']}%)")])]
    with open(os.path.join(OUT, "report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md))
    print("\n".join(md))


if __name__ == "__main__":
    main()
