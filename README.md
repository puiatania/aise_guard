# AISE-Guard — Detection Framework for AI-Generated Social Engineering Attacks

Supporting source-control repository for the MSc Cybersecurity dissertation
*"Detection Framework for AI-Generated Social Engineering Attacks"*.

This repository hosts (a) the **UML design diagrams** for the framework and
(b) a **runnable, tested slice of the Tier-A detection package**, wired to a
**GitHub Actions CI workflow** that validates the diagrams and builds and tests
the detection code on every push.

[![AISE-Guard CI](https://github.com/<USER>/aise-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/<USER>/aise-guard/actions/workflows/ci.yml)

> Replace `<USER>` with your GitHub username/organisation after you push.

## Repository layout

```
aise-guard/
├── .github/workflows/ci.yml      # CI: render diagrams + lint/build/test
├── diagrams/                     # PlantUML sources for the 5 UML diagrams
│   ├── 01_component_architecture.puml
│   ├── 02_sequence_analyze_flow.puml
│   ├── 03_class_domain_model.puml
│   ├── 04_activity_fusion_logic.puml
│   ├── 05_er_database_schema.puml
│   └── rendered/                 # pre-rendered PNGs (CI regenerates these)
├── src/aise_guard/
│   ├── schemas.py                # domain dataclasses (Diagram 3)
│   ├── fusion.py                 # dual-axis fusion + risk scoring (Diagram 4)
│   ├── features/url_lexical.py   # lexical URL features, layer L3
│   └── rules/engine.py           # deterministic rule engine, layer L4
├── tests/                        # pytest suite (16 tests)
├── pyproject.toml
├── requirements.txt
└── README.md
```

## The five diagrams

| # | File | UML type | Dissertation figure | What it documents |
|---|------|----------|---------------------|-------------------|
| 1 | `01_component_architecture.puml` | Component / Deployment | Fig 9.1 / 10.2 | The eleven-layer framework as a Tier-B full-stack deployment |
| 2 | `02_sequence_analyze_flow.puml` | Sequence | Ch. 9–10 | Runtime flow of `POST /analyze/email` through layers L1–L11 |
| 3 | `03_class_domain_model.puml` | Class | `schemas.py` | Core domain model (Sample, Verdict, RiskBreakdown, …) |
| 4 | `04_activity_fusion_logic.puml` | Activity | Fig 9.2 | Dual-axis fusion → 2×2 verdict + risk band (the signature logic) |
| 5 | `05_er_database_schema.puml` | Entity-Relationship | Tab 10.2 | PostgreSQL persistence schema (core tables) |

## What the code segment implements

The CI-testable slice covers the framework's analytical core:

- **Layer L3 — feature extraction**: `features/url_lexical.py` computes lexical
  URL features (IP-literal, shortener, suspicious keyword, `@`-obfuscation,
  redirect pattern). These are the *AI-resilient* features: an LLM can rewrite
  the body fluently, but the malicious landing URL keeps its lexical anomalies.
- **Layer L4 — rule engine**: `rules/engine.py` applies high-precision
  deterministic rules over the feature dictionary.
- **Layers L7–L8 — fusion + risk scoring**: `fusion.py` combines the calibrated
  intent and provenance probabilities with rule firings into the 2×2 verdict
  and a 0–100 risk score, faithfully implementing Diagram 4. **Provenance does
  not add direct risk** — it only modulates the verdict label and the action.
  A **deterministic-evidence floor** guarantees that a high/critical rule
  imposes at least its severity band (HIGH/CRITICAL), so a reliable indicator
  cannot be buried by an uncertain model.

## Run locally

```bash
python -m pip install -e ".[dev]"
pytest -v            # 16 tests
ruff check src tests # lint
```

Render the diagrams locally (needs Java + Graphviz + PlantUML):

```bash
sudo apt-get install -y graphviz default-jre plantuml
plantuml -tpng -o rendered diagrams/*.puml
```

## Continuous integration

`.github/workflows/ci.yml` runs three jobs on every push and pull request:

1. **diagrams** — installs PlantUML, syntax-checks every `.puml` source, renders
   PNG + SVG, and uploads them as a build artifact.
2. **lint-test** — installs the package, runs `ruff`, byte-compiles the package,
   and runs the `pytest` suite on Python 3.10, 3.11 and 3.12.
3. **ci-status** — a gate job that fails unless both jobs above succeed
   (suitable as a required status check for branch protection).

## Ethics and scope

Defensive scope only. The repository contains **no real phishing content**;
all examples are sanitised placeholders. URLs are inspected lexically and
**never fetched** (SSRF avoidance). The access-controlled Class-D corpus
(`data/raw/self_generated/malicious_ai/`) is git-ignored and never committed.

## License

MIT.
