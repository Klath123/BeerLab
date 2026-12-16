"""Collect the pilot dataset from public APIs (standard library only).

For each of the top-N PyPI packages:
  * deps.dev  -> default version, its GitHub SOURCE_REPO, that repo's Scorecard
                 (overall score, per-check scores, and the date it was produced)
  * Scorecard API -> the newest published result for the same repo (for comparison)
  * OSV       -> every advisory for the package: id, aliases, published, withdrawn

Every HTTP response is cached under data/raw/ so a rerun never re-downloads,
and the analysis can be repeated offline.

Usage:  python -m bear_pilot.fetch --top 300
Writes: data/packages.jsonl  (one JSON object per package)
"""
import argparse, hashlib, json, os, time, urllib.error, urllib.parse, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, "data", "raw")
UA = {"User-Agent": "bear-pilot/0.2 (research script)"}
TOP_PYPI = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"


def fetch_json(url, body=None, tries=4):
    """GET (or POST when body is given) a JSON URL, with an on-disk cache."""
    key = hashlib.sha256((url + "\n" + (body or "")).encode()).hexdigest()[:32]
    path = os.path.join(RAW, key + ".json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)["response"]
    resp = None
    for attempt in range(tries):
        try:
            headers = dict(UA)
            if body:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(url, data=body.encode() if body else None, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as r:
                resp = json.load(r)
            break
        except urllib.error.HTTPError as e:
            if e.code == 404:
                resp = None
                break
            time.sleep(2 * (attempt + 1))
        except Exception:
            time.sleep(2 * (attempt + 1))
    else:
        raise RuntimeError(f"giving up on {url}")
    os.makedirs(RAW, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"url": url, "body": body, "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "response": resp}, f)
    return resp


def q(s):
    return urllib.parse.quote(s, safe="")


def collect(name, rank, downloads):
    rec = {"rank": rank, "package": name, "downloads_30d": downloads, "version": None, "repo": None,
           "dd_score": None, "dd_date": None, "dd_checks": {}, "api_score": None, "api_date": None,
           "advisories": [], "dropped": None}
    pkg = fetch_json(f"https://api.deps.dev/v3/systems/pypi/packages/{q(name)}")
    if not pkg or not pkg.get("versions"):
        rec["dropped"] = "not on deps.dev"
        return rec
    default = [v for v in pkg["versions"] if v.get("isDefault")] or pkg["versions"][-1:]
    rec["version"] = default[0]["versionKey"]["version"]
    ver = fetch_json(f"https://api.deps.dev/v3/systems/pypi/packages/{q(name)}/versions/{q(rec['version'])}") or {}
    for rp in ver.get("relatedProjects", []):
        pid = rp["projectKey"]["id"]
        if rp.get("relationType") == "SOURCE_REPO" and pid.startswith("github.com/"):
            rec["repo"] = pid
            break
    if not rec["repo"]:
        rec["dropped"] = "no GitHub source repo"
        return rec
    proj = fetch_json(f"https://api.deps.dev/v3/projects/{q(rec['repo'])}") or {}
    sc = proj.get("scorecard")
    if not sc:
        rec["dropped"] = "no Scorecard on deps.dev"
        return rec
    rec["dd_score"] = sc.get("overallScore")
    rec["dd_date"] = sc.get("date")
    rec["dd_checks"] = {c["name"]: c.get("score") for c in sc.get("checks", [])}
    api = fetch_json(f"https://api.securityscorecards.dev/projects/{rec['repo']}")
    if api:
        rec["api_score"], rec["api_date"] = api.get("score"), api.get("date")
    osv = fetch_json("https://api.osv.dev/v1/query", json.dumps({"package": {"name": name, "ecosystem": "PyPI"}})) or {}
    for v in osv.get("vulns", []):
        rec["advisories"].append({"id": v.get("id"), "aliases": v.get("aliases", []),
                                  "published": v.get("published"), "withdrawn": v.get("withdrawn")})
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=300)
    ap.add_argument("--out", default=os.path.join(ROOT, "data", "packages.jsonl"))
    args = ap.parse_args()
    top = fetch_json(TOP_PYPI)
    rows = top["rows"][: args.top]
    with open(args.out, "w", encoding="utf-8") as out:
        out.write(json.dumps({"_meta": {"top_pypi_last_update": top.get("last_update"), "top": args.top}}) + "\n")
        for i, r in enumerate(rows, 1):
            out.write(json.dumps(collect(r["project"], i, r.get("download_count"))) + "\n")
            if i % 50 == 0:
                print(f"{i}/{len(rows)}", flush=True)
    print("wrote", args.out)


if __name__ == "__main__":
    main()
