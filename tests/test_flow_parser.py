"""Tests for flow parsing, graph building, anomaly detection, and policy generation."""

from __future__ import annotations

import json
import pytest
from src.flow_parser import (
    DependencyGraph,
    NetworkFlow,
    ServiceDependency,
    build_dependency_graph,
    detect_anomalous_connections,
    generate_cilium_policy,
    parse_hubble_flows,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SAMPLE_HUBBLE_JSON = json.dumps({
    "flows": [
        {
            "source": {"pod_name": "frontend", "namespace": "web"},
            "destination": {"pod_name": "api", "namespace": "backend"},
            "l4": {"TCP": {"destination_port": 8080}},
            "IP": {"ipVersion": "TCP"},
            "bytes_sent": 1024,
            "bytes_received": 4096,
            "time": "2025-01-01T00:00:00Z",
        },
        {
            "source": {"pod_name": "frontend", "namespace": "web"},
            "destination": {"pod_name": "api", "namespace": "backend"},
            "l4": {"TCP": {"destination_port": 8080}},
            "IP": {"ipVersion": "TCP"},
            "bytes_sent": 512,
            "bytes_received": 2048,
            "time": "2025-01-01T00:01:00Z",
        },
        {
            "source": {"pod_name": "api", "namespace": "backend"},
            "destination": {"pod_name": "postgres", "namespace": "data"},
            "l4": {"TCP": {"destination_port": 5432}},
            "IP": {"ipVersion": "TCP"},
            "bytes_sent": 256,
            "bytes_received": 8192,
            "time": "2025-01-01T00:02:00Z",
        },
    ]
})


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

class TestParseHubbleFlows:
    def test_parses_all_flows(self) -> None:
        flows = parse_hubble_flows(SAMPLE_HUBBLE_JSON)
        assert len(flows) == 3

    def test_fields_extracted(self) -> None:
        flows = parse_hubble_flows(SAMPLE_HUBBLE_JSON)
        f = flows[0]
        assert f.source_pod == "frontend"
        assert f.source_ns == "web"
        assert f.dest_pod == "api"
        assert f.dest_ns == "backend"
        assert f.dest_port == 8080
        assert f.bytes_sent == 1024
        assert f.bytes_received == 4096

    def test_empty_flows(self) -> None:
        flows = parse_hubble_flows('{"flows": []}')
        assert flows == []

    def test_list_format(self) -> None:
        """Accept bare list without wrapper object."""
        raw = json.dumps([
            {
                "source": {"pod_name": "a", "namespace": "ns"},
                "destination": {"pod_name": "b", "namespace": "ns"},
                "l4": {"TCP": {"destination_port": 80}},
                "IP": {"ipVersion": "TCP"},
                "bytes_sent": 10,
                "bytes_received": 20,
                "time": "2025-01-01T00:00:00Z",
            }
        ])
        flows = parse_hubble_flows(raw)
        assert len(flows) == 1
        assert flows[0].dest_port == 80

    def test_udp_flow(self) -> None:
        raw = json.dumps({
            "flows": [{
                "source": {"pod_name": "dns-client", "namespace": "default"},
                "destination": {"pod_name": "coredns", "namespace": "kube-system"},
                "l4": {"UDP": {"destination_port": 53}},
                "IP": {"ipVersion": "UDP"},
                "bytes_sent": 60,
                "bytes_received": 200,
                "time": "2025-01-01T00:00:00Z",
            }]
        })
        flows = parse_hubble_flows(raw)
        assert flows[0].dest_port == 53
        assert flows[0].protocol == "UDP"


# ---------------------------------------------------------------------------
# Graph building
# ---------------------------------------------------------------------------

class TestBuildDependencyGraph:
    def test_nodes(self) -> None:
        flows = parse_hubble_flows(SAMPLE_HUBBLE_JSON)
        graph = build_dependency_graph(flows)
        assert "web/frontend" in graph.nodes
        assert "backend/api" in graph.nodes
        assert "data/postgres" in graph.nodes

    def test_edges_aggregated(self) -> None:
        flows = parse_hubble_flows(SAMPLE_HUBBLE_JSON)
        graph = build_dependency_graph(flows)
        # frontend->api appears twice, should be aggregated
        api_edge = [e for e in graph.edges if e.destination == "backend/api"][0]
        assert api_edge.flow_count == 2
        assert api_edge.total_bytes == 1024 + 4096 + 512 + 2048

    def test_no_flows(self) -> None:
        graph = build_dependency_graph([])
        assert graph.nodes == []
        assert graph.edges == []


# ---------------------------------------------------------------------------
# Anomaly detection
# ---------------------------------------------------------------------------

class TestDetectAnomalousConnections:
    def test_detects_unexpected(self) -> None:
        flows = parse_hubble_flows(SAMPLE_HUBBLE_JSON)
        graph = build_dependency_graph(flows)
        expected = {
            "web/frontend": [
                {"destination": "backend/api", "port": 8080}
            ]
        }
        anomalies = detect_anomalous_connections(graph, expected)
        # postgres connection is not in expected
        assert any(a.destination == "data/postgres" for a in anomalies)

    def test_all_expected(self) -> None:
        flows = parse_hubble_flows(SAMPLE_HUBBLE_JSON)
        graph = build_dependency_graph(flows)
        expected = {
            "web/frontend": [
                {"destination": "backend/api", "port": 8080}
            ],
            "backend/api": [
                {"destination": "data/postgres", "port": 5432}
            ],
        }
        anomalies = detect_anomalous_connections(graph, expected)
        assert len(anomalies) == 0


# ---------------------------------------------------------------------------
# Cilium policy generation
# ---------------------------------------------------------------------------

class TestGenerateCiliumPolicy:
    def test_policy_contains_correct_fields(self) -> None:
        dep = ServiceDependency(
            source="web/frontend",
            destination="backend/api",
            port=8080,
            protocol="TCP",
        )
        policy = generate_cilium_policy(dep)
        assert "CiliumNetworkPolicy" in policy
        assert "allow-frontend-to-api" in policy
        assert "namespace: backend" in policy
        assert '"8080"' in policy
        assert "frontend" in policy
        assert "api" in policy
