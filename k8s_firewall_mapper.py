#!/usr/bin/env python3
"""Map Kubernetes manifests to vendor-neutral firewall policy recommendations."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml


WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "CronJob",
    "ReplicaSet",
    "ReplicationController",
}

CLUSTER_RESOURCE_GROUPS = [
    ("namespaces", ["namespaces"], False),
    (
        "workloads",
        [
            "deployments.apps",
            "statefulsets.apps",
            "daemonsets.apps",
            "jobs.batch",
            "cronjobs.batch",
            "pods",
            "replicasets.apps",
            "replicationcontrollers",
        ],
        True,
    ),
    (
        "networking",
        [
            "services",
            "ingresses.networking.k8s.io",
            "networkpolicies.networking.k8s.io",
        ],
        True,
    ),
]


@dataclass
class NamespaceInfo:
    name: str
    labels: dict[str, str]
    zone: str


@dataclass
class Workload:
    namespace: str
    name: str
    kind: str
    labels: dict[str, str]
    zone: str

    @property
    def fqdn(self) -> str:
        return f"{self.namespace}/{self.name}"


@dataclass
class ServicePort:
    port: str
    protocol: str
    target_port: str | None = None
    node_port: int | None = None


@dataclass
class Service:
    namespace: str
    name: str
    service_type: str
    selector: dict[str, str]
    ports: list[ServicePort]
    zone: str
    matching_workloads: list[str] = field(default_factory=list)

    @property
    def fqdn(self) -> str:
        return f"{self.namespace}/{self.name}"


@dataclass
class IngressBackend:
    namespace: str
    ingress_name: str
    host: str
    service_name: str
    service_port: str
    tls: bool
    zone: str


@dataclass
class Recommendation:
    category: str
    source: str
    source_zone: str
    destination: str
    destination_zone: str
    ports: list[str]
    rationale: str
    evidence: list[str]


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    evidence: list[str]


def load_yaml_documents(path: Path) -> list[tuple[Path, dict[str, Any]]]:
    files: list[Path] = []
    if path.is_file():
        files = [path]
    else:
        files = sorted(
            candidate
            for candidate in path.rglob("*")
            if candidate.is_file() and candidate.suffix.lower() in {".yaml", ".yml"}
        )

    documents: list[tuple[Path, dict[str, Any]]] = []
    for file_path in files:
        raw = file_path.read_text(encoding="utf-8")
        for document in yaml.safe_load_all(raw):
            for expanded in expand_document(document):
                documents.append((file_path, expanded))
    return documents


def expand_document(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, dict) or not document:
        return []

    items = document.get("items")
    kind = document.get("kind", "")
    if isinstance(items, list) and isinstance(kind, str) and kind.endswith("List"):
        return [item for item in items if isinstance(item, dict) and item]

    return [document]


def kubectl_base_command(binary: str, kubeconfig: Path | None, context: str | None) -> list[str]:
    command = [binary]
    if kubeconfig:
        command.extend(["--kubeconfig", str(kubeconfig)])
    if context:
        command.extend(["--context", context])
    return command


def ensure_live_cluster_context(kubectl_binary: str, kubeconfig: Path | None, context: str | None) -> None:
    if context:
        return

    command = kubectl_base_command(kubectl_binary, kubeconfig, context)
    command.extend(["config", "current-context"])
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError("No current kubectl context is set. Use --context or configure kubectl before using --live.")


def load_live_cluster_documents(
    kubectl_binary: str,
    kubeconfig: Path | None,
    context: str | None,
    namespace: str | None,
) -> list[tuple[Path, dict[str, Any]]]:
    documents: list[tuple[Path, dict[str, Any]]] = []
    ensure_live_cluster_context(kubectl_binary, kubeconfig, context)

    for group_name, resources, namespaced in CLUSTER_RESOURCE_GROUPS:
        command = kubectl_base_command(kubectl_binary, kubeconfig, context)
        command.extend(["get", ",".join(resources)])
        if namespaced:
            if namespace:
                command.extend(["-n", namespace])
            else:
                command.append("-A")
        command.extend(["-o", "yaml"])

        result = subprocess.run(
            command,
            check=True,
            text=True,
            capture_output=True,
        )

        virtual_path = Path(f"live-cluster/{group_name}.yaml")
        for document in yaml.safe_load_all(result.stdout):
            for expanded in expand_document(document):
                documents.append((virtual_path, expanded))

    return documents


def metadata_name(document: dict[str, Any]) -> str:
    return document.get("metadata", {}).get("name", "unknown")


def metadata_namespace(document: dict[str, Any]) -> str:
    return document.get("metadata", {}).get("namespace", "default")


def resource_ref(document: dict[str, Any]) -> str:
    kind = document.get("kind", "Unknown")
    namespace = metadata_namespace(document)
    name = metadata_name(document)
    return f"{kind} {namespace}/{name}"


def load_config(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def match_selector(labels: dict[str, str], selector: dict[str, Any] | None) -> bool:
    if not selector:
        return True

    match_labels = selector.get("matchLabels", {})
    for key, value in match_labels.items():
        if labels.get(key) != value:
            return False

    for expression in selector.get("matchExpressions", []):
        key = expression.get("key")
        operator = expression.get("operator")
        values = expression.get("values", [])
        label_value = labels.get(key)

        if operator == "In" and label_value not in values:
            return False
        if operator == "NotIn" and label_value in values:
            return False
        if operator == "Exists" and key not in labels:
            return False
        if operator == "DoesNotExist" and key in labels:
            return False
    return True


def namespace_labels(name: str, existing: dict[str, str]) -> dict[str, str]:
    labels = dict(existing)
    labels.setdefault("kubernetes.io/metadata.name", name)
    return labels


def workload_labels(document: dict[str, Any]) -> dict[str, str]:
    kind = document.get("kind")
    metadata = document.get("metadata", {})
    spec = document.get("spec", {})

    if kind == "CronJob":
        template = spec.get("jobTemplate", {}).get("spec", {}).get("template", {})
        return template.get("metadata", {}).get("labels", {}) or {}
    if kind in {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "ReplicationController"}:
        template = spec.get("template", {})
        return template.get("metadata", {}).get("labels", {}) or {}
    return metadata.get("labels", {}) or {}


def resolve_zone(namespace: str, name: str, namespace_info: dict[str, NamespaceInfo], config: dict[str, Any]) -> str:
    workload_zones = config.get("workloadZones", {})
    if f"{namespace}/{name}" in workload_zones:
        return workload_zones[f"{namespace}/{name}"]

    namespace_zones = config.get("namespaceZones", {})
    if namespace in namespace_zones:
        return namespace_zones[namespace]

    return namespace_info.get(namespace, NamespaceInfo(namespace, {}, config.get("defaultZone", "cluster"))).zone


def extract_inventory(
    documents: list[tuple[Path, dict[str, Any]]],
    config: dict[str, Any],
) -> tuple[dict[str, NamespaceInfo], list[Workload], list[Service], list[IngressBackend], list[dict[str, Any]], dict[str, list[str]], dict[str, list[str]]]:
    namespace_info: dict[str, NamespaceInfo] = {}
    workloads: list[Workload] = []
    services: list[Service] = []
    ingresses: list[IngressBackend] = []
    policies: list[dict[str, Any]] = []
    policy_sources: dict[str, list[str]] = {}
    resource_sources: dict[str, list[str]] = {}

    default_zone = config.get("defaultZone", "cluster")

    for file_path, document in documents:
        kind = document.get("kind")
        ref = resource_ref(document)
        resource_sources.setdefault(ref, []).append(str(file_path))

        if kind == "Namespace":
            name = metadata_name(document)
            labels = namespace_labels(name, document.get("metadata", {}).get("labels", {}) or {})
            namespace_info[name] = NamespaceInfo(
                name=name,
                labels=labels,
                zone=config.get("namespaceZones", {}).get(name, default_zone),
            )

    referenced_namespaces = set(namespace_info)
    for _, document in documents:
        if document.get("kind") != "Namespace":
            referenced_namespaces.add(metadata_namespace(document))

    for name in sorted(referenced_namespaces):
        namespace_info.setdefault(
            name,
            NamespaceInfo(name=name, labels=namespace_labels(name, {}), zone=config.get("namespaceZones", {}).get(name, default_zone)),
        )

    for file_path, document in documents:
        kind = document.get("kind")
        namespace = metadata_namespace(document)
        name = metadata_name(document)
        ref = resource_ref(document)

        if kind in WORKLOAD_KINDS:
            workloads.append(
                Workload(
                    namespace=namespace,
                    name=name,
                    kind=kind,
                    labels=workload_labels(document),
                    zone=resolve_zone(namespace, name, namespace_info, config),
                )
            )
        elif kind == "Service":
            spec = document.get("spec", {})
            ports = []
            for port in spec.get("ports", []):
                ports.append(
                    ServicePort(
                        port=str(port.get("port", "any")),
                        protocol=port.get("protocol", "TCP"),
                        target_port=str(port["targetPort"]) if "targetPort" in port else None,
                        node_port=port.get("nodePort"),
                    )
                )
            services.append(
                Service(
                    namespace=namespace,
                    name=name,
                    service_type=spec.get("type", "ClusterIP"),
                    selector=spec.get("selector", {}) or {},
                    ports=ports,
                    zone=resolve_zone(namespace, name, namespace_info, config),
                )
            )
        elif kind == "Ingress":
            spec = document.get("spec", {})
            tls_hosts = {
                host
                for tls in spec.get("tls", [])
                for host in tls.get("hosts", []) or []
            }
            rules = spec.get("rules", []) or []
            for rule in rules:
                host = rule.get("host", "*")
                paths = rule.get("http", {}).get("paths", []) or []
                for path_spec in paths:
                    service = path_spec.get("backend", {}).get("service", {})
                    if not service:
                        continue
                    port = service.get("port", {})
                    service_port = str(port.get("number", port.get("name", "unknown")))
                    ingresses.append(
                        IngressBackend(
                            namespace=namespace,
                            ingress_name=name,
                            host=host,
                            service_name=service.get("name", "unknown"),
                            service_port=service_port,
                            tls=host in tls_hosts,
                            zone=resolve_zone(namespace, name, namespace_info, config),
                        )
                    )
        elif kind == "NetworkPolicy":
            policy_key = f"{namespace}/{name}"
            policy_sources[policy_key] = [str(file_path)]
            policies.append(document)

    workload_index = {workload.fqdn: workload for workload in workloads}
    for service in services:
        matches = []
        if service.selector:
            for workload in workloads:
                if workload.namespace == service.namespace and all(workload.labels.get(key) == value for key, value in service.selector.items()):
                    matches.append(workload.fqdn)
        service.matching_workloads = sorted(matches)
        if not service.matching_workloads:
            resource_sources.setdefault(f"Service {service.fqdn}", []).append("selector-mismatch")
        else:
            for matched in service.matching_workloads:
                resource_sources.setdefault(f"Service {service.fqdn}", []).append(matched)

    for workload in workloads:
        workload_index[workload.fqdn] = workload

    return namespace_info, workloads, services, ingresses, policies, policy_sources, resource_sources


def format_port(port: str, protocol: str) -> str:
    return f"{protocol}/{port}"


def collect_policy_target_workloads(policy: dict[str, Any], workloads: list[Workload]) -> list[Workload]:
    namespace = metadata_namespace(policy)
    selector = policy.get("spec", {}).get("podSelector", {})
    return [workload for workload in workloads if workload.namespace == namespace and match_selector(workload.labels, selector)]


def resolve_peer_workloads(
    policy_namespace: str,
    peer: dict[str, Any],
    workloads: list[Workload],
    namespaces: dict[str, NamespaceInfo],
) -> list[Workload]:
    if "ipBlock" in peer:
        return []

    namespace_selector = peer.get("namespaceSelector")
    pod_selector = peer.get("podSelector")

    if namespace_selector:
        allowed_namespaces = {
            namespace.name
            for namespace in namespaces.values()
            if match_selector(namespace.labels, namespace_selector)
        }
    else:
        allowed_namespaces = {policy_namespace}

    matched: list[Workload] = []
    for workload in workloads:
        if workload.namespace not in allowed_namespaces:
            continue
        if pod_selector and not match_selector(workload.labels, pod_selector):
            continue
        matched.append(workload)
    return matched


def policy_rule_ports(rule: dict[str, Any]) -> list[str]:
    ports = rule.get("ports", [])
    if not ports:
        return ["ANY"]

    results = []
    for port in ports:
        value = str(port.get("port", "any"))
        protocol = port.get("protocol", "TCP")
        results.append(format_port(value, protocol))
    return results


def build_recommendations(
    namespaces: dict[str, NamespaceInfo],
    workloads: list[Workload],
    services: list[Service],
    ingresses: list[IngressBackend],
    policies: list[dict[str, Any]],
    config: dict[str, Any],
) -> tuple[list[Recommendation], list[Finding]]:
    recommendations: list[Recommendation] = []
    findings: list[Finding] = []

    external_zone = config.get("externalZone", "internet")
    node_zone = config.get("nodeZone", "k8s-nodes")

    workload_by_name = {workload.fqdn: workload for workload in workloads}
    service_by_name = {service.fqdn: service for service in services}

    policies_selecting_ingress: set[str] = set()
    policies_selecting_egress: set[str] = set()

    for ingress in ingresses:
        destination = f"Service {ingress.namespace}/{ingress.service_name}"
        target_service = service_by_name.get(f"{ingress.namespace}/{ingress.service_name}")
        destination_zone = target_service.zone if target_service else namespaces[ingress.namespace].zone
        ports = ["TCP/443"] if ingress.tls else ["TCP/80"]
        recommendations.append(
            Recommendation(
                category="north-south",
                source=f"Host {ingress.host}",
                source_zone=external_zone,
                destination=destination,
                destination_zone=destination_zone,
                ports=ports,
                rationale="Ingress exposes a backend service and usually requires edge firewall allow rules.",
                evidence=[f"Ingress {ingress.namespace}/{ingress.ingress_name}"],
            )
        )

    for service in services:
        if service.service_type == "LoadBalancer":
            ports = [format_port(port.port, port.protocol) for port in service.ports] or ["ANY"]
            recommendations.append(
                Recommendation(
                    category="north-south",
                    source="External clients",
                    source_zone=external_zone,
                    destination=f"Service {service.fqdn}",
                    destination_zone=service.zone,
                    ports=ports,
                    rationale="LoadBalancer services create direct external exposure that should map to explicit firewall policy.",
                    evidence=[f"Service {service.fqdn} type LoadBalancer"],
                )
            )
            findings.append(
                Finding(
                    severity="medium",
                    title="Public LoadBalancer service",
                    detail=f"Service {service.fqdn} is type LoadBalancer and should be reviewed against intended public exposure.",
                    evidence=[f"Service {service.fqdn}"],
                )
            )
        elif service.service_type == "NodePort":
            ports = [format_port(str(port.node_port or port.port), port.protocol) for port in service.ports] or ["ANY"]
            recommendations.append(
                Recommendation(
                    category="north-south",
                    source="External or adjacent clients",
                    source_zone=external_zone,
                    destination=f"Cluster nodes serving {service.fqdn}",
                    destination_zone=node_zone,
                    ports=ports,
                    rationale="NodePort exposes node-level listener ports and usually needs manual firewall review.",
                    evidence=[f"Service {service.fqdn} type NodePort"],
                )
            )
            findings.append(
                Finding(
                    severity="high",
                    title="NodePort requires manual review",
                    detail=f"Service {service.fqdn} exposes node ports and can bypass cleaner ingress patterns.",
                    evidence=[f"Service {service.fqdn}"],
                )
            )

        if service.selector and not service.matching_workloads:
            findings.append(
                Finding(
                    severity="medium",
                    title="Service selector matches no workloads",
                    detail=f"Service {service.fqdn} has selectors but no matching workloads in the current manifest set.",
                    evidence=[f"Service {service.fqdn}"],
                )
            )

    for policy in policies:
        namespace = metadata_namespace(policy)
        name = metadata_name(policy)
        selected_workloads = collect_policy_target_workloads(policy, workloads)
        target_refs = [workload.fqdn for workload in selected_workloads]
        spec = policy.get("spec", {})
        policy_types = set(spec.get("policyTypes", []))
        if spec.get("ingress") and "Ingress" not in policy_types:
            policy_types.add("Ingress")
        if spec.get("egress") and "Egress" not in policy_types:
            policy_types.add("Egress")

        if "Ingress" in policy_types:
            policies_selecting_ingress.update(target_refs)
            for rule in spec.get("ingress", []):
                peers = rule.get("from", [])
                ports = policy_rule_ports(rule)
                if not peers:
                    recommendations.append(
                        Recommendation(
                            category="east-west",
                            source="Any source",
                            source_zone="any",
                            destination=", ".join(target_refs) if target_refs else f"namespace {namespace}",
                            destination_zone=namespaces[namespace].zone,
                            ports=ports,
                            rationale="NetworkPolicy ingress rule without peer selectors allows traffic from any source on the listed ports.",
                            evidence=[f"NetworkPolicy {namespace}/{name}"],
                        )
                    )
                for peer in peers:
                    if "ipBlock" in peer:
                        cidr = peer["ipBlock"].get("cidr", "unknown")
                        recommendations.append(
                            Recommendation(
                                category="north-south",
                                source=cidr,
                                source_zone=external_zone,
                                destination=", ".join(target_refs) if target_refs else f"namespace {namespace}",
                                destination_zone=namespaces[namespace].zone,
                                ports=ports,
                                rationale="NetworkPolicy permits traffic from external CIDRs, which should map to perimeter policy.",
                                evidence=[f"NetworkPolicy {namespace}/{name}"],
                            )
                        )
                        continue

                    peer_workloads = resolve_peer_workloads(namespace, peer, workloads, namespaces)
                    peer_names = sorted(workload.fqdn for workload in peer_workloads)
                    peer_zone = peer_workloads[0].zone if peer_workloads else namespaces[namespace].zone
                    recommendations.append(
                        Recommendation(
                            category="east-west",
                            source=", ".join(peer_names) if peer_names else "selected peer workloads",
                            source_zone=peer_zone,
                            destination=", ".join(target_refs) if target_refs else f"namespace {namespace}",
                            destination_zone=namespaces[namespace].zone,
                            ports=ports,
                            rationale="NetworkPolicy ingress rule describes permitted source to destination application flows.",
                            evidence=[f"NetworkPolicy {namespace}/{name}"],
                        )
                    )

        if "Egress" in policy_types:
            policies_selecting_egress.update(target_refs)
            for rule in spec.get("egress", []):
                peers = rule.get("to", [])
                ports = policy_rule_ports(rule)
                if not peers:
                    recommendations.append(
                        Recommendation(
                            category="egress",
                            source=", ".join(target_refs) if target_refs else f"namespace {namespace}",
                            source_zone=namespaces[namespace].zone,
                            destination="Any destination",
                            destination_zone="any",
                            ports=ports,
                            rationale="NetworkPolicy egress rule without peer selectors allows outbound traffic to any destination on the listed ports.",
                            evidence=[f"NetworkPolicy {namespace}/{name}"],
                        )
                    )
                for peer in peers:
                    if "ipBlock" in peer:
                        cidr = peer["ipBlock"].get("cidr", "unknown")
                        recommendations.append(
                            Recommendation(
                                category="egress",
                                source=", ".join(target_refs) if target_refs else f"namespace {namespace}",
                                source_zone=namespaces[namespace].zone,
                                destination=cidr,
                                destination_zone=peer.get("zone", "external"),
                                ports=ports,
                                rationale="NetworkPolicy egress rule allows traffic to an external CIDR and should map to explicit outbound policy.",
                                evidence=[f"NetworkPolicy {namespace}/{name}"],
                            )
                        )
                        continue

                    peer_workloads = resolve_peer_workloads(namespace, peer, workloads, namespaces)
                    peer_names = sorted(workload.fqdn for workload in peer_workloads)
                    destination_zone = peer_workloads[0].zone if peer_workloads else namespaces[namespace].zone
                    recommendations.append(
                        Recommendation(
                            category="egress",
                            source=", ".join(target_refs) if target_refs else f"namespace {namespace}",
                            source_zone=namespaces[namespace].zone,
                            destination=", ".join(peer_names) if peer_names else "selected peer workloads",
                            destination_zone=destination_zone,
                            ports=ports,
                            rationale="NetworkPolicy egress rule describes allowed destination application flows.",
                            evidence=[f"NetworkPolicy {namespace}/{name}"],
                        )
                    )

    for workload in workloads:
        if workload.fqdn not in policies_selecting_ingress:
            findings.append(
                Finding(
                    severity="low",
                    title="Workload has no ingress isolation",
                    detail=f"Workload {workload.fqdn} is not selected by any ingress NetworkPolicy in the current manifest set.",
                    evidence=[workload.fqdn],
                )
            )
        if workload.fqdn not in policies_selecting_egress:
            findings.append(
                Finding(
                    severity="low",
                    title="Workload has no egress isolation",
                    detail=f"Workload {workload.fqdn} is not selected by any egress NetworkPolicy in the current manifest set.",
                    evidence=[workload.fqdn],
                )
            )

    manual_egress = config.get("manualEgress", [])
    for item in manual_egress:
        source = item.get("from", {})
        destination = item.get("to", {})
        workload_ref = f"{source.get('namespace', 'default')}/{source.get('workload', 'unknown')}"
        source_workload = workload_by_name.get(workload_ref)
        source_zone = source_workload.zone if source_workload else config.get("defaultZone", "cluster")
        ports = [format_port(str(port), item.get("protocol", "TCP")) for port in item.get("ports", [])] or ["ANY"]
        recommendations.append(
            Recommendation(
                category="manual-egress",
                source=workload_ref,
                source_zone=source_zone,
                destination=destination.get("name", destination.get("value", "external target")),
                destination_zone=destination.get("zone", "external"),
                ports=ports,
                rationale=item.get("justification", "Configured egress requirement"),
                evidence=["manualEgress config"],
            )
        )

    return dedupe_recommendations(recommendations), findings


def dedupe_recommendations(recommendations: list[Recommendation]) -> list[Recommendation]:
    merged: dict[tuple[str, str, str, str, tuple[str, ...]], Recommendation] = {}

    for recommendation in recommendations:
        key = (
            recommendation.source,
            recommendation.source_zone,
            recommendation.destination,
            recommendation.destination_zone,
            tuple(recommendation.ports),
        )
        existing = merged.get(key)
        if existing is None:
            merged[key] = recommendation
            continue

        existing_categories = set(existing.category.split(", "))
        new_categories = set(recommendation.category.split(", "))
        existing.category = ", ".join(sorted(existing_categories | new_categories))

        for evidence in recommendation.evidence:
            if evidence not in existing.evidence:
                existing.evidence.append(evidence)

        if recommendation.rationale not in existing.rationale:
            existing.rationale = f"{existing.rationale} Also supported by: {recommendation.rationale}"

    return list(merged.values())


def inventory_summary(workloads: list[Workload], services: list[Service], ingresses: list[IngressBackend], policies: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "workloads": len(workloads),
        "services": len(services),
        "ingresses": len(ingresses),
        "network_policies": len(policies),
    }


def to_json_output(
    summary: dict[str, int],
    namespaces: dict[str, NamespaceInfo],
    workloads: list[Workload],
    services: list[Service],
    recommendations: list[Recommendation],
    findings: list[Finding],
) -> str:
    payload = {
        "summary": summary,
        "namespaces": [asdict(item) for item in namespaces.values()],
        "workloads": [asdict(item) for item in workloads],
        "services": [asdict(item) for item in services],
        "recommendations": [asdict(item) for item in recommendations],
        "findings": [asdict(item) for item in findings],
    }
    return json.dumps(payload, indent=2)


def markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    output = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        output.append("| " + " | ".join(row) + " |")
    return "\n".join(output)


def to_markdown_output(
    summary: dict[str, int],
    namespaces: dict[str, NamespaceInfo],
    workloads: list[Workload],
    services: list[Service],
    recommendations: list[Recommendation],
    findings: list[Finding],
) -> str:
    lines = [
        "# Kubernetes Firewall Policy Mapping Report",
        "",
        "## Summary",
        "",
        markdown_table(
            ["Item", "Count"],
            [[key.replace("_", " "), str(value)] for key, value in summary.items()],
        ),
        "",
        "## Namespace to Zone Mapping",
        "",
        markdown_table(
            ["Namespace", "Zone"],
            [[namespace.name, namespace.zone] for namespace in namespaces.values()],
        ),
        "",
        "## Workloads",
        "",
        markdown_table(
            ["Workload", "Kind", "Zone", "Labels"],
            [
                [
                    workload.fqdn,
                    workload.kind,
                    workload.zone,
                    ", ".join(f"{key}={value}" for key, value in sorted(workload.labels.items())) or "-",
                ]
                for workload in workloads
            ],
        ),
        "",
        "## Services",
        "",
        markdown_table(
            ["Service", "Type", "Zone", "Matched Workloads"],
            [
                [
                    service.fqdn,
                    service.service_type,
                    service.zone,
                    ", ".join(service.matching_workloads) or "none",
                ]
                for service in services
            ],
        ),
        "",
        "## Firewall Recommendations",
        "",
        markdown_table(
            ["Category", "Source", "Source Zone", "Destination", "Destination Zone", "Ports", "Rationale"],
            [
                [
                    recommendation.category,
                    recommendation.source,
                    recommendation.source_zone,
                    recommendation.destination,
                    recommendation.destination_zone,
                    ", ".join(recommendation.ports),
                    recommendation.rationale,
                ]
                for recommendation in recommendations
            ],
        )
        if recommendations
        else "_No recommendations generated._",
        "",
        "## Findings",
        "",
        markdown_table(
            ["Severity", "Title", "Detail"],
            [[finding.severity, finding.title, finding.detail] for finding in findings],
        )
        if findings
        else "_No findings generated._",
    ]
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Map Kubernetes manifests to firewall policy recommendations.")
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--input", "-i", help="YAML file or directory of manifests")
    source_group.add_argument("--live", action="store_true", help="Fetch resources from the current cluster using kubectl")
    parser.add_argument("--config", "-c", help="Optional YAML config with zone mappings and manual egress entries")
    parser.add_argument("--kubeconfig", help="Optional kubeconfig path for --live mode")
    parser.add_argument("--context", help="Optional kubectl context for --live mode")
    parser.add_argument("--namespace", help="Limit live-cluster collection to one namespace for namespaced resources")
    parser.add_argument("--kubectl-bin", default="kubectl", help="kubectl binary to use in --live mode")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format")
    parser.add_argument("--out", "-o", help="Write output to file instead of stdout")
    return parser.parse_args()


def main() -> int:
    try:
        args = parse_args()
        config_path = Path(args.config).expanduser().resolve() if args.config else None

        if args.live:
            kubeconfig_path = Path(args.kubeconfig).expanduser().resolve() if args.kubeconfig else None
            documents = load_live_cluster_documents(
                kubectl_binary=args.kubectl_bin,
                kubeconfig=kubeconfig_path,
                context=args.context,
                namespace=args.namespace,
            )
        else:
            input_path = Path(args.input).expanduser().resolve()
            documents = load_yaml_documents(input_path)

        config = load_config(config_path)

        namespaces, workloads, services, ingresses, policies, _, _ = extract_inventory(documents, config)
        recommendations, findings = build_recommendations(namespaces, workloads, services, ingresses, policies, config)
        summary = inventory_summary(workloads, services, ingresses, policies)

        if args.format == "json":
            output = to_json_output(summary, namespaces, workloads, services, recommendations, findings)
        else:
            output = to_markdown_output(summary, namespaces, workloads, services, recommendations, findings)

        if args.out:
            Path(args.out).write_text(output + "\n", encoding="utf-8")
        else:
            print(output)

        return 0
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() or exc.stdout.strip() or str(exc)
        print(f"kubectl failed: {detail}", file=sys.stderr)
        return exc.returncode or 1


if __name__ == "__main__":
    raise SystemExit(main())
