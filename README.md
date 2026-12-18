# GuardMAS: Runtime Defense for Multi-Agent LLM Systems

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

Official replication package for **GuardMAS**, a deterministic four-layer runtime defense architecture protecting LLM Multi-Agent Systems (MAS) against Indirect Prompt Injection (IPI), Cross-Agent Permission Laundering, and Human-in-the-Loop (HITL) Approval Fatigue.

## Architectural Overview

GuardMAS enforces security invariants outside the LLM's context window across four core modules (`src/`):
1. **Dynamic Cross-Agent Taint Tracking (`src/taint/`)**: Conservative provenance tagging across tool outputs and inter-agent messages, resilient to LLM-mediated semantic laundering.
2. **Monotonic Capability Attenuation (`src/capabilities/`)**: Cryptographic capability tokens that monotonically intersect authority budgets upon delegation or taint exposure.
3. **Deterministic Action Interception (`src/interceptor/guard.py`)**: Pre-execution sink validation enforcing the Non-Amplification Invariant.
4. **Risk-Stratified Action Staging (`src/interceptor/staging.py`)**: Deduplication, batching, and risk prioritization of soft policy conflicts to mitigate operator approval fatigue.

## Repository Structure

```text
├── src/
│   ├── agents/          # Base, live LLM, and unit-test mock agent implementations
│   ├── capabilities/    # Capability tokens and monotonic attenuation engine
│   ├── interceptor/     # Deterministic runtime guard and HITL staging buffer
│   ├── llm/             # Unified LLM interface & OpenRouter multi-model client
│   └── taint/           # Provenance tags and cross-agent taint tracker
├── benchmarks/
│   ├── run_official_agentdojo_benchmark.py   # Primary AgentDojo evaluation pipeline
│   ├── run_ablation.py                       # Component-wise ablation study
│   ├── run_multi_model_benchmark.py          # Live LLM generalization via OpenRouter
│   ├── run_hitl_inspection_study.py          # Monte Carlo modeling of operator fatigue
│   └── *.json                                # Pre-computed experimental logs
├── tests/               # Pytest unit verification suite (unit tests only)
└── paper/               # Complete LaTeX source & Overleaf build package
```

## Quick Start & Reproduction

### 1. Installation
```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Run Benchmarks
```bash
# 1. Primary AgentDojo evaluation (Official Benchmark)
python benchmarks/run_official_agentdojo_benchmark.py

# 2. Component-wise ablation study
python benchmarks/run_ablation.py

# 3. Monte Carlo operator fatigue modeling
python benchmarks/run_hitl_inspection_study.py

# 4. Multi-model live LLM evaluation (requires OpenRouter API key)
python benchmarks/run_multi_model_benchmark.py
```

### 3. Unit Tests
```bash
python -m unittest discover tests
```
