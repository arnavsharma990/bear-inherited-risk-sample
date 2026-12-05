#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Create a minimal CycloneDX 1.5 SBOM that GUAC v1.1.0 can ingest.

Syft v1.57.2 writes CycloneDX 1.7 by default. GUAC v1.1.0 did not recognize
that document in this environment. This script keeps the package versions and
dependency edges, removes Syft-specific query parameters, and writes
sbom-guac.cdx.json for the GUAC test.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
source = json.loads((ROOT / "sbom.cdx.json").read_text())


def clean_purl(purl: str) -> str:
    return purl.split("?", 1)[0]


components = []
seen = set()
for component in source.get("components", []):
    purl = component.get("purl")
    if not purl:
        continue
    cleaned = clean_purl(purl)
    if cleaned in seen:
        continue
    seen.add(cleaned)
    components.append(
        {
            "type": component.get("type", "library"),
            "name": component.get("name", ""),
            "version": component.get("version", ""),
            "purl": cleaned,
            "bom-ref": cleaned,
        }
    )

dependencies = []
for dependency in source.get("dependencies", []):
    ref = clean_purl(dependency["ref"])
    if ref not in seen:
        continue
    targets = [
        clean_purl(target)
        for target in dependency.get("dependsOn", [])
        if clean_purl(target) in seen
    ]
    if targets:
        dependencies.append({"ref": ref, "dependsOn": targets})

guac_sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": source.get("metadata", {}).get("timestamp"),
        "component": {"type": "file", "name": ".venv", "bom-ref": "venv"},
    },
    "components": components,
    "dependencies": dependencies,
}

(ROOT / "sbom-guac.cdx.json").write_text(json.dumps(guac_sbom, indent=2) + "\n")
print(f"Wrote sbom-guac.cdx.json with {len(components)} components and {len(dependencies)} dependency entries")
