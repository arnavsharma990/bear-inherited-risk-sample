# Inherited Supply Chain Risk — Dependency Analysis

> **Superseded for the application.** This proof of concept is kept for history.
> The expanded, reproducible pipeline with four ecosystems, depth analysis,
> committed outputs, Syft/GUAC integration and tests is at
> <https://github.com/arnavsharma990/bear-inherited-risk-pipeline>.

A small, reproducible proof of concept exploring how well-scored open-source projects can inherit security risks through their dependencies.

**Related project:** [OpenSSF BEAR Mentorship — Measuring Inherited Supply Chain Risk Across Open Source Ecosystems](https://mentorship.linuxfoundation.org/programs/fa3d8ae0-1ee1-4589-9d9e-00a9b3edd61a)

## Overview

OpenSSF Scorecard evaluates the security practices of a project's own repository. However, a project can have a good Scorecard score while depending on packages with weak security practices or known vulnerabilities.

This project explores that gap by combining dependency information, repository security scores, vulnerability data, software bills of materials (SBOMs), and supply-chain metadata.

The experiment is designed around the three research questions in the BEAR mentorship project:

1. **Common security gaps:** Which Scorecard checks fail most often, and how do these patterns differ across ecosystems?
2. **Hidden dependency risk:** How often do well-scored projects depend on low-scoring or vulnerable packages?
3. **Shared weak points:** Do multiple projects depend on the same small set of packages with weak security practices or known vulnerabilities?

In addition to these questions, the project includes a methodological experiment comparing resolved dependency graphs with packages observed in an installed environment.

This is a small learning experiment, not an ecosystem-wide security study or a production-ready pipeline. The sample is deliberately limited so the collection process, results, and technical decisions remain easy to inspect and reproduce.

## Architecture

The experiment combines the following tools and data sources:

| Component | Purpose |
|---|---|
| deps.dev | Retrieves resolved package dependency graphs and source repository associations |
| OpenSSF Scorecard | Evaluates repository-level security practices through aggregate scores and individual checks |
| OSV | Provides publicly disclosed vulnerability information |
| Syft | Generates SBOMs from installed environments and software artifacts |
| GUAC | Ingests and connects software supply-chain metadata through a graph |
| Python | Handles data collection, dependency analysis, processing, comparison, and verification |

### Workflow

```text
                    Root Packages
                          |
                          v
                       deps.dev
                          |
                  Dependency Graph
                          |
                 +--------+--------+
                 |                 |
                 v                 v
              Scorecard           OSV
                 |                 |
                 v                 v
           Security Scores    Vulnerability Data
                 |                 |
                 +--------+--------+
                          |
                          v
                  Python Analysis
                          |
                 +--------+--------+
                 |                 |
                 v                 v
              Results           Reports


              Installed Environment
                          |
                          v
                        Syft
                          |
                    CycloneDX SBOM
                          |
                          v
                        GUAC
                          |
                  Graph Verification
```

The current implementation performs dependency analysis using deps.dev, Scorecard, and OSV. Syft provides an independent view of installed packages, while GUAC is used to ingest and verify the generated SBOM.

The current GUAC experiment does not yet ingest Scorecard and OSV results into the graph.

## Sample Selection

Three root package versions were selected for the experiment.

| Root package | Ecosystem | Root Scorecard |
|---|---|---:|
| Flask 3.1.3 | PyPI | 7.1 |
| Requests 2.34.2 | PyPI | 7.7 |
| Express 5.3.0 | npm | 8.9 |

The sample is deliberately small and convenience-based. It is intended to demonstrate the methodology rather than produce representative estimates for the npm or PyPI ecosystems.

## How the Analysis Works

For each root package version, the Python analysis performs the following steps:

1. **Dependency collection:** Retrieves the resolved dependency graph from the deps.dev API.
2. **Dependency depth:** Uses breadth-first search (BFS) to calculate direct and transitive dependency depth.
3. **Repository mapping:** Maps package versions to their source repositories using deps.dev `relatedProjects` with `relationType: SOURCE_REPO`.
4. **Scorecard collection:** Retrieves aggregate Scorecard scores and individual security check results for each unique mapped repository.
5. **Vulnerability lookup:** Queries the OSV API for public advisories affecting each exact package version.
6. **Risk aggregation:** Counts unknown scores, low-scoring repositories, OSV matches, and weak packages shared by multiple roots.
7. **SBOM comparison:** Compares PyPI dependency graphs against a Syft-generated SBOM.
8. **GUAC verification:** Ingests the generated SBOM into a local GUAC backend and checks whether expected package versions and dependency relationships are present.

### Handling Missing Data

Missing information is treated explicitly rather than being interpreted as a positive or negative security result.

- A missing Scorecard result is recorded as unknown, not zero.
- A missing or ambiguous source repository mapping is not assigned an invented Scorecard score.
- An OSV request error is recorded as unknown, not clean.
- An empty OSV response means no matching public advisory was returned for that query. It does not prove that the package is safe.

This distinction is important because incomplete metadata should not create misleading security conclusions.

## Results

### 1. Dependency-Level Findings

Results from the sample run:

| Root package | Root Scorecard | Dependencies (direct/transitive) | Unknown scores | Low scores (<5) | OSV matches |
|---|---:|---:|---:|---:|---:|
| Flask 3.1.3 | 7.1 | 6 (6/0) | 3 | 0 | 0 |
| Requests 2.34.2 | 7.7 | 4 (4/0) | 1 | 0 | 0 |
| Express 5.3.0 | 8.9 | 67 (28/39) | 17 | 20 | 0 |

The main sample returned no OSV matches. This is a result of the selected packages and versions, not evidence that their dependency trees are free of vulnerabilities.

A separate positive control is included later in this README to verify that the OSV query implementation can identify known public advisories.

### 2. Most Common Low-Scoring Scorecard Checks

The analysis mapped 77 unique repositories across the dependency sample. Of these, 56 had available Scorecard check data.

The following table shows the checks most frequently scoring below 5 among repositories where those checks were assessed.

| Scorecard check | Repositories below 5 | Repositories assessed |
|---|---:|---:|
| CII-Best-Practices | 53 | 56 |
| Fuzzing | 50 | 56 |
| Branch-Protection | 40 | 45 |
| Maintained | 39 | 56 |
| Code-Review | 35 | 56 |
| SAST | 27 | 55 |
| Pinned-Dependencies | 26 | 48 |
| Token-Permissions | 18 | 48 |

#### Interpreting These Results

Some Scorecard checks are effectively binary for many small projects.

For example:

- `CII-Best-Practices` can score 0 when a repository does not have the relevant OpenSSF Best Practices badge.
- `Fuzzing` can score 0 when no fuzzing integration is detected.

These checks appear frequently among low scores partly because many small transitive dependency repositories do not adopt these practices.

Therefore, the results should not be interpreted as proof that maintainers are negligent or that their packages are vulnerable.

The table identifies patterns in the observed adoption of security practices. It is a starting point for further investigation, not a ranking of project quality or maintainer responsibility.

### 3. Key Observation: Express

Express has a root Scorecard score of 8.9, while 20 of its 67 observed dependencies have an aggregate Scorecard score below 5.

This illustrates the central problem behind inherited supply-chain risk: a project's own security practices do not necessarily reflect the practices of the repositories it depends on.

However, a low Scorecard score is not proof of a vulnerability or compromise. It indicates security practices that may deserve further investigation.

The sample demonstrates why repository-level security scores should be examined alongside dependency information rather than interpreted in isolation.

### 4. Shared Weak Dependencies

The analysis also tracks weak dependencies that appear in more than one root dependency tree.

This is relevant to the BEAR project's third research question: identifying shared weak points that could affect multiple projects.

The current sample is too small to draw broad conclusions about shared dependency risk. A larger and more diverse sample would be required to determine whether a small number of repositories account for a disproportionate amount of inherited risk.

## OSV Positive Control

The main three-root sample returned no OSV matches.

Although this is a valid result, it is useful to demonstrate that the vulnerability-query implementation works independently of the selected sample.

For this purpose, a separate positive control was run against an older Requests release:

```python
payload = {
    "package": {
        "name": "requests",
        "ecosystem": "PyPI"
    },
    "version": "2.19.1"
}
```

The request is sent to the public OSV API:

```text
https://api.osv.dev/v1/query
```

The checked-in `control.txt` contains 10 public advisory IDs, including GHSA and PYSEC entries.

The positive control is deliberately kept separate from the main dataset. It verifies the vulnerability-query path without introducing an intentionally vulnerable package into the research sample.

An OSV advisory match indicates that public vulnerability information exists for the queried package version. It does not establish that vulnerable code is reachable or exploitable in a particular application.

## Syft: Dependency Graph vs. Installed Environment

A resolved dependency graph and an installed-package inventory are not necessarily identical.

The distinction matters:

- **deps.dev** provides resolved dependency graph information.
- **Syft** generates an SBOM describing packages observed in an artifact or environment.

Syft is an SBOM generator, not a dependency resolver. It reports what it observes rather than independently deciding which package versions should be installed.

To investigate this difference, I created a Python virtual environment containing Flask 3.1.3 and Requests 2.34.2 and scanned it using Syft v1.57.2.

### Generate the SBOM

Create and populate the environment:

```bash
python3 -m venv .venv

.venv/bin/pip install flask==3.1.3 requests==2.34.2
```

Download the appropriate Syft release from the [official Syft releases page](https://github.com/anchore/syft/releases).

For macOS on Apple Silicon (ARM64), the example installation is:

```bash
mkdir -p .tools

curl -L -o .tools/syft.tar.gz \
  https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_darwin_arm64.tar.gz

tar -xzf .tools/syft.tar.gz -C .tools
```

Generate the CycloneDX SBOM:

```bash
.tools/syft .venv -o cyclonedx-json=sbom.cdx.json
```

Compare the SBOM with the deps.dev dependency graphs:

```bash
python3 syft_compare.py
```

### Results

**Flask 3.1.3**

- deps.dev dependencies: 6
- Exact version matches in the Syft SBOM: 6
- Missing: none

**Requests 2.34.2**

- deps.dev dependencies: 4
- Exact version matches in the Syft SBOM: 1
- Present at a different version: 3 (`certifi`, `charset-normalizer`, `idna`)

The installed environment contained newer versions of these three packages than the versions in the deps.dev graph.

They were not absent; their exact versions differed.

This is an important distinction because the comparison script uses exact package URLs (PURLs). A package installed at a different version will not match the exact PURL from the dependency graph.

The result demonstrates why a pipeline should distinguish between resolved dependency information and packages actually observed in an installed environment.

Version differences are evidence worth investigating, not automatically errors.

## GUAC: SBOM Ingestion and Verification

GUAC provides a graph-based approach to connecting software supply-chain metadata.

For this experiment, I set up GUAC v1.1.0 locally and used it to ingest and verify the generated CycloneDX SBOM.

### Integration Challenge: CycloneDX Compatibility

Syft v1.57.2 generated a CycloneDX 1.7 document. GUAC v1.1.0 did not recognize that document in my local environment.

To address this, I created `make_guac_sbom.py`, which generates a minimal CycloneDX 1.5 representation while preserving the package versions and dependency edges required for the experiment.

This highlighted a practical integration consideration: different supply-chain tools may support different SBOM format versions and representations.

The conversion is intended for this verification experiment. It is not a general-purpose CycloneDX format converter.

### Local GUAC Setup

The following commands use the macOS AMD64 release binaries for GUAC v1.1.0. Select matching release assets for your operating system and architecture.

```bash
mkdir -p .tools

curl -L -o .tools/guacone \
  https://github.com/guacsec/guac/releases/download/v1.1.0/guacone-darwin-amd64

curl -L -o .tools/guacgql \
  https://github.com/guacsec/guac/releases/download/v1.1.0/guacgql-darwin-amd64

chmod +x .tools/guacone .tools/guacgql
```

Generate the GUAC-compatible SBOM:

```bash
python3 make_guac_sbom.py
```

Run the ingestion and verification workflow:

```bash
./run_guac.sh
```

The script:

1. Starts a disposable in-memory GUAC backend.
2. Ingests `sbom-guac.cdx.json`.
3. Queries the graph.
4. Compares returned package versions and dependency relationships against the expected SBOM contents.
5. Stops the backend.

### Verification Results

Results from `guac-verification.json`:

| Metric | Value |
|---|---:|
| Expected package versions | 13 |
| Returned package versions | 14 |
| Missing package versions | 0 |
| Expected distinct dependency edges | 12 |
| Returned dependency attestations | 25 |
| Missing expected edges | 0 |
| Verified | Yes |

The additional package entry was `pkg:guac/cdx/.venv`, representing the SBOM file node.

GUAC returned more dependency attestations than the 12 distinct expected SBOM edges, but all expected package versions and dependency edges were present.

The verification completed successfully.

This experiment demonstrates SBOM ingestion and graph verification. It does not yet represent a complete integration of Scorecard and OSV results into GUAC.

A fresh in-memory backend is used for each verification run to avoid results from previous tests affecting the comparison.

## Repository Structure

```text
bear-analysis-sample/
│
├── analyze.py
├── results.json
├── report.txt
│
├── syft_compare.py
├── sbom.cdx.json
├── syft-comparison.txt
│
├── make_guac_sbom.py
├── sbom-guac.cdx.json
├── run_guac.sh
├── guac_verify.py
├── guac-verification.json
├── guac-query.graphql
│
├── control.txt
├── README.md
├── LICENSE
└── .gitignore
```

The repository contains the analysis scripts, generated results, SBOMs, verification outputs and documentation needed to understand the experiment.

Temporary files, local binaries, caches, virtual environments and GUAC runtime logs are excluded from version control.

## Requirements

- Python 3.11 or newer
- Git
- Internet access for public API requests
- Syft v1.57.2 for SBOM generation
- GUAC v1.1.0 for the local ingestion experiment
- A compatible operating-system and architecture-specific binary for Syft and GUAC

The main analysis uses Python's standard library and does not require third-party Python packages.

## Running the Project

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/bear-inherited-risk-sample.git

cd bear-inherited-risk-sample
```

### Run the main analysis

```bash
python3 analyze.py
```

This generates:

- `results.json` — detailed dependency-level data, including scores and vulnerability results.
- `report.txt` — a readable analysis summary.

### Run the Syft comparison

After creating the virtual environment and generating the SBOM as described in the Syft section:

```bash
python3 syft_compare.py
```

This generates:

- `syft-comparison.txt` — comparison of deps.dev dependency versions against packages observed in the Syft SBOM.

### Generate the GUAC-compatible SBOM

```bash
python3 make_guac_sbom.py
```

### Run GUAC ingestion and verification

After installing the required GUAC binaries:

```bash
./run_guac.sh
```

This generates:

- `guac-verification.json` — expected and returned package versions and dependency relationships.

The scripts use `cache/` for API responses where applicable. Remove the cache when a fresh collection is required.

For reproducibility, retain the generated outputs alongside the code and document the versions of the tools used.

## Interpretation and Limitations

This experiment has several limitations that would need to be addressed in a larger study.

### 1. Sample Size

Only three root packages are included. The results cannot support ecosystem-wide conclusions about npm, PyPI or open-source security practices.

### 2. Dependency Source Mapping

deps.dev repository mappings can be missing or ambiguous. A package may not have a reliable source repository association, and such packages should not automatically receive a Scorecard score.

### 3. Scorecard Timing

Scorecard measures current repository practices. These scores may not represent the practices that existed when a particular dependency version was released.

### 4. Score Interpretation

An aggregate Scorecard score is not a calibrated probability of compromise. A low score identifies practices that may deserve attention but does not independently establish that a package is vulnerable.

### 5. OSV Interpretation

An OSV match indicates a public advisory match for the queried package version. It does not prove that vulnerable code is reachable or exploitable in the application.

An empty OSV response also does not prove that a package is safe.

### 6. Missing Data

Unavailable Scorecard results, incomplete repository mappings and failed API requests must remain distinguishable from positive security results.

Treating missing data as zero or clean would introduce misleading conclusions.

### 7. Dependency Graph vs. Installed Environment

Resolved dependency graphs and installed environments may contain different package versions.

The Syft comparison demonstrates this difference. A larger implementation should explicitly record the source and observation context of every package version.

### 8. SBOM Compatibility

Different tools may support different CycloneDX versions and representations. Conversion between formats must preserve the package identifiers and dependency relationships required by downstream analysis.

### 9. Threshold Selection

A Scorecard score below 5 is an experimental classification threshold used in this sample. It is not a universal definition of an insecure package.

### 10. Scorecard Check Adoption

Some checks, particularly CII-Best-Practices and Fuzzing, can produce low scores when specific practices or integrations are not detected.

Their frequency should be interpreted in the context of project size, ecosystem, and adoption patterns rather than treated as direct evidence of negligence.

### 11. Sampling Bias

The sample uses convenience-based package selection. It does not provide a representative view of all projects or dependency ecosystems.

A larger study would need a fair and diverse sampling strategy, potentially incorporating project activity and Criticality Score.

## Future Directions

Potential extensions for a larger implementation include:

- Expanding the sample across npm, PyPI and other package ecosystems.
- Evaluating sampling strategies using project activity and Criticality Score.
- Comparing overall Scorecard scores with individual security checks.
- Improving package-to-source-repository mapping.
- Analysing shared weak dependencies across multiple root projects.
- Handling incomplete SBOMs and unavailable security metadata systematically.
- Integrating Scorecard and OSV results into GUAC alongside SBOM metadata.
- Investigating dependency depth and its effect on inherited-risk measurements.
- Developing reproducible datasets with clear uncertainty indicators.
- Producing reports that identify areas where ecosystem support is needed without unfairly ranking or shaming maintainers.

## Context

This repository is an independent proof of concept developed while preparing for the OpenSSF BEAR Winter 2027 mentorship project.

It explores selected parts of the proposed workflow using existing open-source tools. It is not the official BEAR implementation, a complete supply-chain risk assessment platform, or an ecosystem-wide research result.

The goal was to understand the practical challenges of dependency collection, repository security scoring, vulnerability matching, SBOM generation, format compatibility and graph verification before contributing to a larger collaborative implementation.

## License

Apache License 2.0. See [LICENSE](LICENSE).
