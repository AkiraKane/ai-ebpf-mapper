"""LLM integration for dependency analysis with Ollama primary and OpenAI fallback."""

from __future__ import annotations

import json
import os
import urllib.request
import urllib.error
from typing import Any

from .flow_parser import DependencyGraph, ServiceDependency


def _ollama_url() -> str:
    return os.environ.get("OLLAMA_URL", "http://localhost:11434")


def _openai_key() -> str | None:
    return os.environ.get("OPENAI_API_KEY")


def _call_ollama(prompt: str, model: str = "llama3") -> str:
    url = f"{_ollama_url()}/api/generate"
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        body = json.loads(resp.read().decode())
    return body.get("response", "")


def _call_openai(prompt: str, model: str = "gpt-4o-mini") -> str:
    key = _openai_key()
    if not key:
        return "[OpenAI API key not configured]"
    url = "https://api.openai.com/v1/chat/completions"
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        body = json.loads(resp.read().decode())
    return body["choices"][0]["message"]["content"]


def _ask(prompt: str) -> str:
    try:
        return _call_ollama(prompt)
    except (urllib.error.URLError, OSError, KeyError, json.JSONDecodeError):
        return _call_openai(prompt)


def analyze_dependencies(graph: DependencyGraph) -> str:
    """Use LLM to analyze service dependencies and suggest improvements."""
    summary_lines: list[str] = []
    for e in graph.edges:
        summary_lines.append(
            f"{e.source} -> {e.destination}:{e.port}/{e.protocol} "
            f"(flows={e.flow_count}, bytes={e.total_bytes}, expected={e.is_expected})"
        )
    prompt = (
        "You are a Kubernetes networking expert. Analyze the following service "
        "dependency graph and provide insights on potential issues, unnecessary "
        "connections, and optimization opportunities.\n\n"
        f"Nodes: {graph.nodes}\n\nEdges:\n" + "\n".join(summary_lines)
    )
    return _ask(prompt)


def suggest_policies(graph: DependencyGraph) -> str:
    """Use LLM to suggest Cilium network policies."""
    edges_text = "\n".join(
        f"- {e.source} -> {e.destination}:{e.port} ({e.protocol})"
        for e in graph.edges
    )
    prompt = (
        "You are a Cilium network policy expert. Based on these observed "
        f"service dependencies, suggest a minimal set of CiliumNetworkPolicies:\n\n{edges_text}"
    )
    return _ask(prompt)


def explain_anomaly(flow: ServiceDependency) -> str:
    """Use LLM to explain why a connection may be anomalous."""
    prompt = (
        "You are a Kubernetes security analyst. Explain why the following network "
        "connection might be anomalous and what action to take:\n\n"
        f"Source: {flow.source}\nDestination: {flow.destination}\n"
        f"Port: {flow.port}\nProtocol: {flow.protocol}\n"
        f"Flows: {flow.flow_count}, Bytes: {flow.total_bytes}"
    )
    return _ask(prompt)
