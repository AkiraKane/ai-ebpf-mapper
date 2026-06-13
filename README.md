# ai-ebpf-mapper

eBPF-Based Service Dependency Mapper with AI Analysis. Uses Hubble/Cilium flow data
to map service dependencies, detect anomalies, and generate network policies -- enhanced
with LLM-powered analysis.

## Quick Start

```bash
# Map dependencies from Hubble JSON
python -m src.main map --hubble-json flows.json

# AI-powered analysis
python -m src.main analyze --hubble-json flows.json

# Generate Cilium policies
python -m src.main policies --hubble-json flows.json --ai

# Run tests
python -m pytest tests/ -v
```

## Features

- Parse Hubble JSON flow exports into structured dependency data
- Build service dependency graphs with aggregation
- Detect anomalous / unexpected network connections
- Generate CiliumNetworkPolicy YAML for each dependency
- LLM-powered analysis and policy suggestions (Ollama primary, OpenAI fallback)
- JSON output mode for CI/CD integration

## Requirements

- Python 3.11+
- No external dependencies (stdlib only)
- Ollama (optional, for AI features) or OpenAI API key

## Interview Talking Points

- eBPF observability: demonstrating how to extract network flows from Hubble and build
  actionable dependency maps from kernel-level telemetry.
- Zero-trust networking: automated generation of least-privilege CiliumNetworkPolicies
  from observed traffic patterns, moving from implicit allow to explicit deny-all.
- Anomaly detection: comparing observed traffic against expected baselines to surface
  unauthorized lateral movement in Kubernetes clusters.
- LLM integration: using AI to interpret complex dependency graphs and suggest
  security-hardened network policies that a human operator can review.
