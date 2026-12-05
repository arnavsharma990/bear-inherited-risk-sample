#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify that GUAC returns the package versions and edges from the Syft SBOM.

Start a fresh GUAC backend first, ingest sbom.cdx.json, then run this script.
It writes guac-verification.json and prints a short summary.
"""

import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENDPOINT = "http://127.0.0.1:18787/query"


def gql(query: str) -> dict:
    request = urllib.request.Request(
        ENDPOINT,
        data=json.dumps({"query": query}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        data = json.load(response)
    if data.get("errors"):
        raise ValueError(f"GUAC GraphQL error: {data['errors']}")
    return data["data"]


def package_purls(package: dict) -> list[str]:
    return [
        version["purl"]
        for namespace in package.get("namespaces", [])
        for name in namespace.get("names", [])
        for version in name.get("versions", [])
        if version.get("purl")
    ]


def clean_purl(purl: str) -> str:
    return purl.split("?", 1)[0]


sbom = json.loads((ROOT / "sbom-guac.cdx.json").read_text())
expected_purls = {
    clean_purl(component["purl"])
    for component in sbom.get("components", [])
    if component.get("purl")
}

expected_edges = set()
for dependency in sbom.get("dependencies", []):
    source = clean_purl(dependency["ref"])
    for target in dependency.get("dependsOn", []):
        expected_edges.add((source, clean_purl(target)))

data = gql(
    """
    {
      packages(pkgSpec: {}) {
        namespaces { names { versions { purl } } }
      }
      IsDependency(isDependencySpec: {}) {
        package { namespaces { names { versions { purl } } } }
        dependencyPackage { namespaces { names { versions { purl } } } }
      }
    }
    """
)

returned_purls = {
    clean_purl(purl)
    for package in data.get("packages", [])
    for purl in package_purls(package)
}

returned_edges = set()
for edge in data.get("IsDependency", []):
    for source in package_purls(edge["package"]):
        for target in package_purls(edge["dependencyPackage"]):
            returned_edges.add((clean_purl(source), clean_purl(target)))

missing_purls = sorted(expected_purls - returned_purls)
missing_edges = sorted(expected_edges - returned_edges)
extra_purls = sorted(returned_purls - expected_purls)

result = {
    "endpoint": ENDPOINT,
    "expected_package_versions": len(expected_purls),
    "returned_package_versions": len(returned_purls),
    "missing_package_versions": missing_purls,
    "expected_dependency_edges": len(expected_edges),
    "returned_dependency_edges": len(returned_edges),
    "missing_dependency_edges": missing_edges,
    "extra_package_versions": extra_purls,
    "verified": not missing_purls and not missing_edges,
}

(ROOT / "guac-verification.json").write_text(json.dumps(result, indent=2) + "\n")

print(json.dumps(result, indent=2))
if not result["verified"]:
    raise SystemExit("GUAC verification failed")
