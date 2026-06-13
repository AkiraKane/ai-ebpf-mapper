"""CLI entry point for ai-ebpf-mapper."""

from __future__ import annotations

import argparse
import json
import sys

from .flow_parser import (
    DependencyGraph,
    build_dependency_graph,
    detect_anomalous_connections,
    generate_cilium_policy,
    parse_hubble_flows,
)
from .llm import analyze_dependencies, explain_anomaly, suggest_policies


def cmd_map(args: argparse.Namespace) -> None:
    with open(args.hubble_json) as fh:
        data = fh.read()
    flows = parse_hubble_flows(data)
    graph = build_dependency_graph(flows)

    expected: dict = {}
    if args.expected_file:
        with open(args.expected_file) as fh:
            expected = json.load(fh)

    anomalies = detect_anomalous_connections(graph, expected) if expected else []

    if args.json:
        result = {
            "nodes": graph.nodes,
            "edges": [
                {"source": e.source, "destination": e.destination, "port": e.port,
                 "protocol": e.protocol, "flow_count": e.flow_count,
                 "total_bytes": e.total_bytes, "is_expected": e.is_expected}
                for e in graph.edges
            ],
            "anomalies": len(anomalies),
        }
        out = json.dumps(result, indent=2)
    else:
        lines = [f"Service Dependency Map ({len(graph.nodes)} nodes, {len(graph.edges)} edges)"]
        for e in graph.edges:
            flag = " [ANOMALY]" if not e.is_expected else ""
            lines.append(
                f"  {e.source} -> {e.destination}:{e.port}/{e.protocol} "
                f"(flows={e.flow_count}, bytes={e.total_bytes}){flag}"
            )
        if anomalies:
            lines.append(f"\n{len(anomalies)} anomalous connection(s) detected.")
        out = "\n".join(lines)

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(out)
    else:
        print(out)


def cmd_analyze(args: argparse.Namespace) -> None:
    with open(args.hubble_json) as fh:
        data = fh.read()
    flows = parse_hubble_flows(data)
    graph = build_dependency_graph(flows)
    result = analyze_dependencies(graph)
    print(result)


def cmd_policies(args: argparse.Namespace) -> None:
    with open(args.hubble_json) as fh:
        data = fh.read()
    flows = parse_hubble_flows(data)
    graph = build_dependency_graph(flows)

    for dep in graph.edges:
        print(generate_cilium_policy(dep))
        print("---")

    if args.ai:
        print("\n# LLM Suggestions\n")
        print(suggest_policies(graph))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="eBPF Service Dependency Mapper with AI Analysis")
    sub = parser.add_subparsers(dest="command", required=True)

    p_map = sub.add_parser("map", help="Map service dependencies from Hubble flows")
    p_map.add_argument("--hubble-json", required=True, help="Path to Hubble JSON export")
    p_map.add_argument("--expected-file", help="JSON file with expected dependencies")
    p_map.add_argument("--output", help="Output file path")
    p_map.add_argument("--json", action="store_true", help="JSON output")

    p_analyze = sub.add_parser("analyze", help="AI-powered dependency analysis")
    p_analyze.add_argument("--hubble-json", required=True, help="Path to Hubble JSON export")

    p_policies = sub.add_parser("policies", help="Generate Cilium network policies")
    p_policies.add_argument("--hubble-json", required=True, help="Path to Hubble JSON export")
    p_policies.add_argument("--ai", action="store_true", help="Include LLM suggestions")

    args = parser.parse_args(argv)
    commands = {"map": cmd_map, "analyze": cmd_analyze, "policies": cmd_policies}
    commands[args.command](args)


if __name__ == "__main__":
    main()
