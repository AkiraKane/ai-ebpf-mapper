"""eBPF flow parsing, dependency graph building, and policy generation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class NetworkFlow:
    source_pod: str
    source_ns: str
    dest_pod: str
    dest_ns: str
    dest_port: int
    protocol: str
    bytes_sent: int
    bytes_received: int
    timestamp: str


@dataclass
class ServiceDependency:
    source: str
    destination: str
    port: int
    protocol: str
    flow_count: int = 0
    total_bytes: int = 0
    is_expected: bool = True


@dataclass
class DependencyGraph:
    nodes: list[str] = field(default_factory=list)
    edges: list[ServiceDependency] = field(default_factory=list)
    unknown_connections: list[ServiceDependency] = field(default_factory=list)


def parse_hubble_flows(json_data: str) -> list[NetworkFlow]:
    """Parse Hubble JSON flow data into NetworkFlow objects."""
    data = json.loads(json_data)
    flows_raw: list[dict[str, Any]] = data if isinstance(data, list) else data.get("flows", [])
    flows: list[NetworkFlow] = []
    for f in flows_raw:
        source = f.get("source", {})
        dest = f.get("destination", {})
        l4 = f.get("l4", {})
        tcp = l4.get("TCP", {})
        udp = l4.get("UDP", {})
        ip = f.get("IP", {})
        flows.append(
            NetworkFlow(
                source_pod=source.get("pod_name", source.get("identity", "unknown")),
                source_ns=source.get("namespace", "default"),
                dest_pod=dest.get("pod_name", dest.get("identity", "unknown")),
                dest_ns=dest.get("namespace", "default"),
                dest_port=tcp.get("destination_port", udp.get("destination_port", 0)),
                protocol=ip.get("ipVersion", "TCP"),
                bytes_sent=f.get("bytes_sent", 0),
                bytes_received=f.get("bytes_received", 0),
                timestamp=f.get("time", ""),
            )
        )
    return flows


def build_dependency_graph(flows: list[NetworkFlow]) -> DependencyGraph:
    """Build a dependency graph from parsed network flows."""
    dep_map: dict[tuple[str, str, int, str], ServiceDependency] = {}
    nodes_set: set[str] = set()

    for flow in flows:
        src = f"{flow.source_ns}/{flow.source_pod}"
        dst = f"{flow.dest_ns}/{flow.dest_pod}"
        nodes_set.add(src)
        nodes_set.add(dst)

        key = (src, dst, flow.dest_port, flow.protocol)
        if key not in dep_map:
            dep_map[key] = ServiceDependency(
                source=src,
                destination=dst,
                port=flow.dest_port,
                protocol=flow.protocol,
            )
        dep = dep_map[key]
        dep.flow_count += 1
        dep.total_bytes += flow.bytes_sent + flow.bytes_received

    graph = DependencyGraph(
        nodes=sorted(nodes_set),
        edges=list(dep_map.values()),
    )
    return graph


def detect_anomalous_connections(
    graph: DependencyGraph, expected: dict[str, Any]
) -> list[ServiceDependency]:
    """Flag edges not listed in expected dependencies."""
    expected_set: set[tuple[str, str, int]] = set()
    for src, destinations in expected.items():
        for rule in destinations:
            dst = rule.get("destination", "")
            port = rule.get("port", 0)
            expected_set.add((src, dst, port))

    anomalous: list[ServiceDependency] = []
    for edge in graph.edges:
        if (edge.source, edge.destination, edge.port) in expected_set:
            edge.is_expected = True
        else:
            edge.is_expected = False
            anomalous.append(edge)

    graph.unknown_connections = anomalous
    return anomalous


def generate_cilium_policy(dep: ServiceDependency) -> str:
    """Generate a CiliumNetworkPolicy YAML for a dependency."""
    src_ns, src_pod = dep.source.split("/", 1) if "/" in dep.source else ("default", dep.source)
    dst_ns, dst_pod = dep.destination.split("/", 1) if "/" in dep.destination else ("default", dep.destination)

    yaml = f"""\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: allow-{src_pod}-to-{dst_pod}
  namespace: {dst_ns}
spec:
  endpointSelector:
    matchLabels:
      k8s:io.kubernetes.pod.name: {dst_pod}
  ingress:
  - fromEndpoints:
    - matchLabels:
        k8s:io.kubernetes.pod.name: {src_pod}
        k8s:io.kubernetes.pod.namespace: {src_ns}
    toPorts:
    - ports:
      - port: "{dep.port}"
        protocol: {dep.protocol}
"""
    return yaml
