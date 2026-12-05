#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the deps.dev dependency graph with a Syft CycloneDX SBOM.

The SBOM was produced from a virtual environment containing Flask 3.1.3 and
Requests 2.34.2. Syft observes installed artifacts; deps.dev gives a resolved
graph. This script checks whether the PyPI dependency versions from the graph
are actually present in the Syft inventory.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
results = json.loads((ROOT / "results.json").read_text())
sbom = json.loads((ROOT / "sbom.cdx.json").read_text())

syft_purls = {
    component["purl"]
    for component in sbom.get("components", [])
    if component.get("purl", "").startswith("pkg:pypi/")
}

print("Syft PyPI packages:", len(syft_purls))
for purl in sorted(syft_purls):
    print("  ", purl)

for result in results["results"]:
    root = result["root"]
    if not root.startswith("pkg:pypi/"):
        continue

    dependencies = {node["purl"] for node in result["dependencies"]}
    observed = dependencies & syft_purls
    missing = dependencies - syft_purls

    print()
    print(root)
    print("  deps.dev dependencies:", len(dependencies))
    print("  observed by Syft:", len(observed))
    print("  missing from Syft:", sorted(missing) if missing else "none")

    if missing:
        print("  Note: a missing package may be platform-specific, optional, or not installed.")
