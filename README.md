# Inherited supply chain risk: small sample analysis

This is a small, reproducible analysis for the OpenSSF BEAR mentorship project
["Measuring Inherited Supply Chain Risk Across Open Source Ecosystems"](https://mentorship.linuxfoundation.org/programs/fa3d8ae0-1ee1-4589-9d9e-00a9b3edd61a).

It answers a narrow version of the project's first two questions for three root
packages:

1. Which Scorecard checks are most often low across the dependency repositories?
2. How often do well-scored roots depend on low-scoring or vulnerable packages?

It is a learning sample, not an ecosystem study. The sample is deliberately small
so the code and results are easy to check.

## Sample

| Root | Ecosystem | Root Scorecard |
| --- | --- | ---: |
| Flask 3.1.3 | PyPI | 7.1 |
| Requests 2.34.2 | PyPI | 7.7 |
| Express 5.3.0 | npm | 8.9 |

## What the script does

For each root package version:

1. Get a resolved dependency graph from the deps.dev API.
2. Compute direct and transitive depth with a breadth-first search.
3. Map each package version to a source repository using deps.dev
   `relatedProjects` with `relationType: SOURCE_REPO`.
4. Fetch the OpenSSF Scorecard aggregate and per-check scores for each unique
   repository.
5. Query the OSV API for public advisories for each exact package version.
6. Count unknown scores, low scores (`< 5`), OSV matches, and weak packages
   shared by more than one root.
7. Cross-check the PyPI graph against a Syft SBOM, then verify the SBOM's
   package versions and dependency edges in GUAC.

A missing Scorecard result is kept as unknown. It is never treated as zero.
An OSV request error is kept as unknown. It is never treated as clean.

## Run it

Requires Python 3.11 or newer. There are no third-party Python packages.

```sh
python3 analyze.py
```

Outputs:

- `results.json` - full per-root data, including every dependency and its score
- `report.txt` - short readable report
- `sbom.cdx.json` - Syft CycloneDX SBOM for the virtual environment
- `syft-comparison.txt` - graph-versus-SBOM comparison
- `guac-verification.json` - GUAC package and edge verification

Responses are cached in `cache/` so reruns are fast. Delete `cache/` to fetch
fresh data.

## Result from the sample run

```text
Root | Root score | Deps (direct/transitive) | Unknown scores | Low scores (<5) | OSV matches
pkg:pypi/flask@3.1.3 | 7.1 | 6 (6/0) | 3 | 0 | 0
pkg:pypi/requests@2.34.2 | 7.7 | 4 (4/0) | 1 | 0 | 0
pkg:npm/express@5.3.0 | 8.9 | 67 (28/39) | 17 | 20 | 0
```

The most common low checks across the 56 unique repositories with check data:

| Check | Repositories below 5 | Repositories assessed |
| --- | ---: | ---: |
| CII-Best-Practices | 53 | 56 |
| Fuzzing | 50 | 56 |
| Branch-Protection | 40 | 45 |
| Maintained | 39 | 56 |
| Code-Review | 35 | 56 |
| SAST | 27 | 55 |
| Pinned-Dependencies | 26 | 48 |
| Token-Permissions | 18 | 48 |

Express has a good root score (8.9) but 20 of its 67 observed dependencies have
a Scorecard aggregate below 5. That is the kind of inherited risk the project is
about. It does not mean Express is unsafe. It means the dependency graph contains
repositories with weak current practices, and those repositories are worth
looking at.

## Add a positive OSV control

The study sample has no OSV matches. That is a valid result, but it is useful to
show that the OSV path works. Run this separately and do not mix it into the
study sample:

```sh
python3 - <<'PY'
import json, urllib.request

payload = {
    "package": {"name": "requests", "ecosystem": "PyPI"},
    "version": "2.19.1",
}
request = urllib.request.Request(
    "https://api.osv.dev/v1/query",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
)
with urllib.request.urlopen(request, timeout=30) as response:
    data = json.load(response)

for vuln in data.get("vulns", []):
    print(vuln["id"])
PY
```

This should print several public advisory IDs. The old Requests release is a
control, not part of the sample. The checked-in `control.txt` shows the result:
10 public advisory IDs for `requests==2.19.1`, including GHSA and PYSEC entries.

## Syft cross-check

Syft produces a software bill of materials from an artifact. It is not a
dependency resolver. In this project, Syft is used to observe what is actually
in a published distribution or image, while deps.dev gives the resolved graph.

I created a virtual environment with Flask 3.1.3 and Requests 2.34.2, scanned it
with Syft v1.57.2, and compared the PyPI packages in `sbom.cdx.json` with the
deps.dev graphs:

```sh
python3 -m venv .venv
.venv/bin/pip install flask==3.1.3 requests==2.34.2

# Download Syft from https://github.com/anchore/syft/releases
.tools/syft .venv -o cyclonedx-json=sbom.cdx.json
python3 syft_compare.py
```

Result from `syft-comparison.txt`:

```text
pkg:pypi/flask@3.1.3
  deps.dev dependencies: 6
  observed by Syft: 6
  missing from Syft: none

pkg:pypi/requests@2.34.2
  deps.dev dependencies: 4
  observed by Syft: 1
  missing from Syft: ['pkg:pypi/certifi@2026.10.23',
                      'pkg:pypi/charset-normalizer@3.5.2',
                      'pkg:pypi/idna@3.20.0']
```

This is a useful difference, not a bug. pip installed newer versions of
`certifi`, `charset-normalizer` and `idna` than the versions in the deps.dev
graph. The graph and the installed environment are not the same thing. That is
why the pipeline needs to record which package versions were actually observed,
instead of assuming the graph is the runtime.

The important check is whether the package versions observed by Syft match the
versions in the dependency graph. Differences are evidence, not noise.

## GUAC verification

GUAC is the linking and query layer. It stores package versions, dependency
edges, repository associations, Scorecard results and OSV matches in one graph,
so you can ask questions across them.

A minimal local flow:

```sh
# macOS example for GUAC v1.1.0. Use the matching assets on other platforms.
mkdir -p .tools
curl -L -o .tools/guacone https://github.com/guacsec/guac/releases/download/v1.1.0/guacone-darwin-amd64
curl -L -o .tools/guacgql https://github.com/guacsec/guac/releases/download/v1.1.0/guacgql-darwin-amd64
chmod +x .tools/guacone .tools/guacgql

python3 make_guac_sbom.py
./run_guac.sh
```

Syft v1.57.2 writes CycloneDX 1.7, and GUAC v1.1.0 did not recognize that
document in this environment. `make_guac_sbom.py` creates a minimal CycloneDX
1.5 view with the same package versions and dependency edges. This is a real
integration detail: the SBOM format version matters.

`run_guac.sh` starts a disposable in-memory backend, ingests
`sbom-guac.cdx.json`, runs `guac_verify.py`, and stops the backend.

Result from `guac-verification.json`:

```json
{
  "expected_package_versions": 13,
  "returned_package_versions": 14,
  "missing_package_versions": [],
  "expected_dependency_edges": 12,
  "returned_dependency_edges": 25,
  "missing_dependency_edges": [],
  "extra_package_versions": ["pkg:guac/cdx/.venv"],
  "verified": true
}
```

The extra package is the SBOM file node. GUAC returned more dependency
attestations than the 12 distinct edges in the SBOM, but none of the expected
edges were missing. Use a fresh backend for each test; the demo backend is in
memory.

## What to say in the application

You can describe this as a small proof of work:

> I built a small Python analysis that combines deps.dev dependency graphs,
> OpenSSF Scorecard results and OSV queries for three root packages. It reports
> unknown scores separately, counts low-scoring dependencies, and lists the
> Scorecard checks that are most often below 5. In the sample, Express had a
> root score of 8.9 but 20 of its 67 observed dependencies scored below 5. I
> also scanned a virtual environment with Syft and compared the SBOM with the
> deps.dev graph. Flask matched exactly; Requests showed three version
> differences because pip had installed newer packages. I then loaded a
> CycloneDX SBOM into a local GUAC v1.1.0 backend and verified that GUAC
> returned all 13 expected package versions and all 12 expected dependency
> edges. I kept the sample small and documented the limits: this is not an
> ecosystem prevalence estimate, and an OSV match is not proof of
> exploitability.

Do not claim this is the mentorship's final pipeline. It is a starting point.

## Limits

- Dependency edges come from deps.dev, not an installed runtime.
- Repository mappings can be missing or ambiguous; those scores stay unknown.
- Scorecard measures current repository practices, not the practices at the
  dependency release date.
- Scorecard's aggregate is not a calibrated probability of compromise.
- An OSV match is not proof that the vulnerable code is reachable.
- An empty OSV response does not prove a package is safe.
- The sample is a convenience sample. It cannot support ecosystem-wide claims.
