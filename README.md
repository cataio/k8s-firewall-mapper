# Kubernetes Firewall Mapper

Vendor-neutral utility that turns Kubernetes manifests into firewall policy recommendations.

## Why this exists

Kubernetes objects describe application intent:

- which workloads exist
- which services expose them
- which ingresses publish them
- which NetworkPolicies allow or deny traffic

Firewall teams and network teams think in a different model:

- source zone
- destination zone
- port and protocol
- why the flow should exist

This tool bridges those two views.

## MVP Scope

The tool reads manifests and produces:

- namespace to zone mapping
- workload and service inventory
- north-south recommendations from `Ingress`, `LoadBalancer`, and `NodePort`
- east-west and egress recommendations inferred from `NetworkPolicy`
- findings for public exposure, selector mismatches, and workloads with no policy coverage

It is intentionally vendor-neutral. The output is a policy recommendation layer, not a PAN-OS or NSX API client.

## Inputs

1. Kubernetes YAML from a file or directory, or live cluster data from `kubectl`
2. Optional config YAML for zone mappings and manual egress needs

### Example config

```yaml
defaultZone: cluster
externalZone: internet
nodeZone: k8s-nodes
namespaceZones:
  ingress-nginx: dmz
  payments: app-payments
  shared: shared-services
manualEgress:
  - from:
      namespace: payments
      workload: payments
    to:
      name: corporate-postgres
      value: 10.20.30.40/32
      zone: db-zone
    ports: [5432]
    protocol: TCP
    justification: Payments API needs database access.
```

## Usage

```bash
python3 k8s_firewall_mapper.py \
  --input examples/manifests \
  --config examples/config.yaml \
  --format markdown
```

Write JSON output:

```bash
python3 k8s_firewall_mapper.py \
  --input examples/manifests \
  --config examples/config.yaml \
  --format json \
  --out report.json
```

Read directly from a live cluster:

```bash
python3 k8s_firewall_mapper.py \
  --live \
  --context my-cluster \
  --config examples/config.yaml \
  --format markdown
```

Limit live collection to one namespace:

```bash
python3 k8s_firewall_mapper.py \
  --live \
  --namespace payments \
  --config examples/config.yaml \
  --format json
```

## Example files

- `examples/manifests/` contains a small payments-style application topology
- `examples/config.yaml` maps namespaces to zones and adds one manual egress flow
- `--live` uses `kubectl get` against namespaces, workloads, services, ingresses, and network policies

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Where this should go next

- collapse duplicate recommendations
- add DNS or FQDN aware egress modeling
- export graph views for workloads, services, and policies
- add vendor adapters that render the recommendation set into platform-specific policy syntax
