#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Small inherited-risk sample analysis.

For each root package version:
1. Get a resolved dependency graph from deps.dev.
2. Map each dependency to a source repository.
3. Get the OpenSSF Scorecard aggregate for that repository.
4. Query OSV for public advisories for the exact package version.
5. Report counts and limitations.

This is a learning sample, not an ecosystem study. It uses only the Python
standard library. Responses are cached in ./cache so reruns are cheap.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / "cache"
CACHE.mkdir(exist_ok=True)
USER_AGENT = "bear-inherited-risk-sample/0.1"
LOW_SCORE = 5.0

SAMPLE = [
    ("PYPI", "flask", "3.1.3"),
    ("PYPI", "requests", "2.34.2"),
    ("NPM", "express", "5.3.0"),
]


def now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_name(system: str, name: str) -> str:
    if system == "PYPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def purl(system: str, name: str, version: str) -> str:
    kind = "pypi" if system == "PYPI" else "npm"
    return (
        f"pkg:{kind}/{quote(canonical_name(system, name), safe='/')}"
        f"@{quote(version, safe='')}"
    )


def version_url(system: str, name: str, version: str) -> str:
    return (
        f"https://api.deps.dev/v3/systems/{system}/packages/"
        f"{quote(canonical_name(system, name), safe='')}/versions/"
        f"{quote(version, safe='')}"
    )


def get_json(url: str, payload: dict | None = None, retries: int = 3) -> dict:
    """Fetch JSON with a small on-disk cache and basic retries."""
    body = None if payload is None else json.dumps(payload, sort_keys=True).encode()
    key = hashlib.sha256(url.encode() + b"\0" + (body or b"")).hexdigest()
    cache_file = CACHE / f"{key}.json"
    if cache_file.exists():
        return json.loads(cache_file.read_text())

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"

    last_error: Exception | None = None
    for attempt in range(retries):
        try:
            with urlopen(Request(url, data=body, headers=headers), timeout=30) as response:
                parsed = json.load(response)
            cache_file.write_text(json.dumps(parsed, sort_keys=True))
            time.sleep(0.05)
            return parsed
        except HTTPError as exc:
            if exc.code == 404:
                return {"_http_status": 404}
            last_error = exc
            if exc.code != 429 and exc.code < 500:
                break
        except (URLError, TimeoutError, OSError) as exc:
            last_error = exc
        if attempt < retries - 1:
            time.sleep(2**attempt)
    return {"_error": str(last_error)}


def get_graph(system: str, name: str, version: str) -> dict:
    data = get_json(version_url(system, name, version) + ":dependencies")
    if "_error" in data or "_http_status" in data:
        return {"status": "error", "error": data.get("_error", "HTTP 404")}

    nodes = data.get("nodes", [])
    if not nodes:
        return {"status": "error", "error": "no nodes in dependency graph"}

    identifiers = [
        purl(node["versionKey"]["system"], node["versionKey"]["name"], node["versionKey"]["version"])
        for node in nodes
    ]
    adjacency: list[list[int]] = [[] for _ in nodes]
    for edge in data.get("edges", []):
        a, b = edge.get("fromNode"), edge.get("toNode")
        if isinstance(a, int) and isinstance(b, int) and 0 <= a < len(nodes) and 0 <= b < len(nodes):
            adjacency[a].append(b)

    self_index = next((i for i, node in enumerate(nodes) if node.get("relation") == "SELF"), None)
    if self_index is None:
        return {"status": "error", "error": "dependency graph has no SELF node"}

    depths = {self_index: 0}
    queue = deque([self_index])
    while queue:
        index = queue.popleft()
        for child in adjacency[index]:
            if child not in depths:
                depths[child] = depths[index] + 1
                queue.append(child)

    out_nodes = []
    for index, node in enumerate(nodes):
        key = node["versionKey"]
        out_nodes.append(
            {
                "purl": identifiers[index],
                "system": key["system"],
                "name": key["name"],
                "version": key["version"],
                "depth": depths.get(index),
                "relation": node.get("relation"),
            }
        )

    return {
        "status": "ok",
        "nodes": out_nodes,
        "error": data.get("error", ""),
    }


def get_repo(system: str, name: str, version: str) -> dict:
    data = get_json(version_url(system, name, version))
    if "_error" in data or "_http_status" in data:
        return {"status": "unknown", "repo": None}

    candidates = []
    for related in data.get("relatedProjects", []):
        if related.get("relationType") != "SOURCE_REPO":
            continue
        repo = related.get("projectKey", {}).get("id", "")
        repo = repo.removeprefix("https://").rstrip("/")
        if re.fullmatch(r"github\.com/[^/]+/[^/]+", repo):
            candidates.append(repo.removesuffix(".git").lower())

    unique = sorted(set(candidates))
    if len(unique) == 1:
        return {"status": "mapped", "repo": unique[0]}
    if len(unique) > 1:
        return {"status": "ambiguous", "repo": None, "candidates": unique}
    return {"status": "unknown", "repo": None}


def get_scorecard(repo: str) -> dict:
    """Return the aggregate score and per-check scores for a repository."""
    data = get_json(f"https://api.securityscorecards.dev/projects/{repo}")
    if "_error" in data or "_http_status" in data:
        return {"score": None, "checks": {}}

    score = data.get("score")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        score = None

    checks = {}
    for check in data.get("checks", []):
        name = check.get("name")
        value = check.get("score")
        if (
            isinstance(name, str)
            and not isinstance(value, bool)
            and isinstance(value, (int, float))
            and math.isfinite(value)
            and 0 <= value <= 10
        ):
            checks[name] = float(value)

    return {"score": None if score is None else float(score), "checks": checks}


def query_osv(system: str, name: str, version: str) -> dict:
    ecosystem = "PyPI" if system == "PYPI" else "npm"
    payload = {
        "package": {"name": canonical_name(system, name), "ecosystem": ecosystem},
        "version": version,
    }
    data = get_json("https://api.osv.dev/v1/query", payload=payload)
    if "_error" in data or "_http_status" in data:
        return {"status": "unknown", "ids": [], "error": data.get("_error", "HTTP 404")}
    if data.get("next_page_token"):
        return {"status": "unknown", "ids": [], "error": "pagination not handled"}

    ids = sorted(
        {
            vuln.get("id")
            for vuln in data.get("vulns", [])
            if isinstance(vuln, dict) and vuln.get("id")
        }
    )
    return {"status": "ok", "ids": ids}


def analyze_root(system: str, name: str, version: str) -> dict:
    graph = get_graph(system, name, version)
    if graph["status"] != "ok":
        return {
            "root": purl(system, name, version),
            "status": "error",
            "error": graph["error"],
        }

    dependencies = [node for node in graph["nodes"] if (node["depth"] or 0) > 0]

    with ThreadPoolExecutor(max_workers=8) as pool:
        repo_results = list(
            pool.map(lambda node: get_repo(node["system"], node["name"], node["version"]), dependencies)
        )
    for node, repo in zip(dependencies, repo_results):
        node["repo"] = repo

    unique_repos = sorted({node["repo"]["repo"] for node in dependencies if node["repo"]["repo"]})
    with ThreadPoolExecutor(max_workers=8) as pool:
        score_results = list(pool.map(get_scorecard, unique_repos))
    cards = dict(zip(unique_repos, score_results))
    for node in dependencies:
        repo = node["repo"]["repo"]
        card = cards.get(repo) if repo else None
        node["score"] = card["score"] if card else None
        node["checks"] = card["checks"] if card else {}

    with ThreadPoolExecutor(max_workers=8) as pool:
        osv_results = list(
            pool.map(lambda node: query_osv(node["system"], node["name"], node["version"]), dependencies)
        )
    for node, osv in zip(dependencies, osv_results):
        node["osv"] = osv

    root_repo = get_repo(system, name, version)
    root_card = get_scorecard(root_repo["repo"]) if root_repo["repo"] else {"score": None, "checks": {}}
    root_score = root_card["score"]

    low = [node for node in dependencies if node["score"] is not None and node["score"] < LOW_SCORE]
    vulnerable = [node for node in dependencies if node["osv"]["status"] == "ok" and node["osv"]["ids"]]
    weak = {
        node["purl"]
        for node in dependencies
        if (node["score"] is not None and node["score"] < LOW_SCORE)
        or (node["osv"]["status"] == "ok" and node["osv"]["ids"])
    }

    return {
        "root": purl(system, name, version),
        "status": "ok",
        "root_repo": root_repo,
        "root_score": root_score,
        "stats": {
            "dependencies": len(dependencies),
            "direct": sum(1 for node in dependencies if node["depth"] == 1),
            "transitive": sum(1 for node in dependencies if (node["depth"] or 0) > 1),
            "unknown_scores": sum(1 for node in dependencies if node["score"] is None),
            "low_scores": len(low),
            "osv_matches": len(vulnerable),
            "unknown_osv": sum(1 for node in dependencies if node["osv"]["status"] != "ok"),
            "graph_error": graph["error"],
        },
        "low_score_dependencies": [
            {
                "purl": node["purl"],
                "score": node["score"],
                "repo": node["repo"]["repo"],
            }
            for node in sorted(low, key=lambda item: (item["score"] or 99, item["purl"]))
        ],
        "osv_dependencies": [
            {
                "purl": node["purl"],
                "ids": node["osv"]["ids"],
                "score": node["score"],
            }
            for node in sorted(vulnerable, key=lambda item: item["purl"])
        ],
        "weak": sorted(weak),
        "dependencies": dependencies,
    }


def write_report(results: list[dict], output: Path) -> None:
    lines = [
        "Inherited supply chain risk - small sample",
        "",
        f"Collected: {now()}",
        "Sample: Flask 3.1.3 (PyPI), Requests 2.34.2 (PyPI), Express 5.3.0 (npm)",
        "",
        "This is a convenience sample, not an ecosystem prevalence estimate.",
        "Scorecard scores describe current repository practices, not release-time practices.",
        "OSV matches are public advisory matches, not proof of exploitability.",
        "A missing score is unknown, never zero.",
        "",
        "Root | Root score | Deps (direct/transitive) | Unknown scores | Low scores (<5) | OSV matches | Unknown OSV",
        "--- | ---: | ---: | ---: | ---: | ---: | ---:",
    ]

    for result in results:
        if result["status"] != "ok":
            lines.append(f"{result['root']} | error: {result.get('error', 'unknown')}")
            continue
        stats = result["stats"]
        root_score = "unknown" if result["root_score"] is None else f"{result['root_score']:.1f}"
        lines.append(
            f"{result['root']} | {root_score} | "
            f"{stats['dependencies']} ({stats['direct']}/{stats['transitive']}) | "
            f"{stats['unknown_scores']} | {stats['low_scores']} | "
            f"{stats['osv_matches']} | {stats['unknown_osv']}"
        )

    lines.extend(["", "Low-score dependencies:", ""])
    any_low = False
    for result in results:
        if result["status"] != "ok" or not result["low_score_dependencies"]:
            continue
        any_low = True
        lines.append(f"{result['root']}")
        for item in result["low_score_dependencies"]:
            lines.append(f"  - {item['purl']}  score={item['score']:.1f}  repo={item['repo']}")
    if not any_low:
        lines.append("  None in this sample.")

    lines.extend(["", "OSV matches:", ""])
    any_osv = False
    for result in results:
        if result["status"] != "ok" or not result["osv_dependencies"]:
            continue
        any_osv = True
        lines.append(f"{result['root']}")
        for item in result["osv_dependencies"]:
            lines.append(f"  - {item['purl']}  ids={', '.join(item['ids'])}")
    if not any_osv:
        lines.append("  None in this sample.")

    counts = Counter()
    for result in results:
        if result["status"] == "ok":
            for package in result["weak"]:
                counts[package] += 1
    shared = {package: count for package, count in counts.items() if count >= 2}

    lines.extend(["", "Weak packages shared by at least two roots:", ""])
    if shared:
        for package, count in sorted(shared.items(), key=lambda item: (-item[1], item[0])):
            lines.append(f"  - {package}  roots={count}")
    else:
        lines.append("  None in this sample.")

    # Count each repository once, even if it appears under several roots.
    seen_repos = set()
    check_low = Counter()
    check_assessed = Counter()
    for result in results:
        if result["status"] != "ok":
            continue
        for node in result["dependencies"]:
            repo = node["repo"]["repo"]
            if not repo or repo in seen_repos:
                continue
            seen_repos.add(repo)
            for check, value in node.get("checks", {}).items():
                check_assessed[check] += 1
                if value < LOW_SCORE:
                    check_low[check] += 1

    lines.extend(["", "Scorecard checks most often below 5 (unique repositories):", ""])
    if check_assessed:
        rows = sorted(
            check_assessed,
            key=lambda check: (-check_low[check], -check_assessed[check], check),
        )[:10]
        lines.append("Check | Below 5 | Assessed")
        lines.append("--- | ---: | ---:")
        for check in rows:
            lines.append(f"{check} | {check_low[check]} | {check_assessed[check]}")
    else:
        lines.append("  No check-level data in this sample.")

    lines.extend(
        [
            "",
            "Limitations:",
            "- Dependency edges come from deps.dev, not an installed runtime.",
            "- Repository mappings can be missing or ambiguous; those scores stay unknown.",
            "- Scorecard does not score every repository, and its aggregate is not a probability of compromise.",
            "- OSV may return no advisory for a package that is still risky or unreachable code.",
            "",
        ]
    )
    output.write_text("\n".join(lines))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "results.json")
    parser.add_argument("--report", type=Path, default=ROOT / "report.txt")
    args = parser.parse_args()

    results = []
    for system, name, version in SAMPLE:
        print(f"Analyzing {system} {name} {version} ...", flush=True)
        results.append(analyze_root(system, name, version))

    args.output.write_text(json.dumps({"collected_at": now(), "sample": SAMPLE, "results": results}, indent=2) + "\n")
    write_report(results, args.report)
    print(f"Wrote {args.output} and {args.report}")


if __name__ == "__main__":
    main()
