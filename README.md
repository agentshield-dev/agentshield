<!-- markdownlint-disable MD033 MD041 -->
<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://agent-shield.dev/docs/images/agentshield-logo-color-dark.svg" alt="agentshield" width="400">
    <source media="(prefers-color-scheme: light)" srcset="https://agent-shield.dev/docs/images/agentshield-logo-color.svg" alt="agentshield" width="400">
    <img src="https://agent-shield.dev/docs/images/agentshield-logo-color.svg" alt="agentshield" width="400">
  </picture>
  <p>
    <a href="https://github.com/agentshield-dev/agentshield/actions/workflows/ci.yml"><img src="https://github.com/agentshield-dev/agentshield/actions/workflows/ci.yml/badge.svg" alt="Build status"></a>
    <a href="https://github.com/agentshield-dev/agentshield/blob/main/LICENSE"><img src="https://img.shields.io/github/license/agentshield-dev/agentshield?style=flat" alt="License: Apache 2.0"></a>
    <a href="https://github.com/agentshield-dev/agentshield"><img src="https://img.shields.io/github/stars/agentshield-dev/agentshield?style=flat&amp;logo=github&amp;label=Stars" alt="GitHub stars"></a>
    <a href="https://discord.gg/Anq24jH8Kp"><img src="https://img.shields.io/badge/Discord-Join-5865F2?style=flat&amp;logo=discord&amp;logoColor=white" alt="Join Discord"></a>
  </p>
</div>
<!-- markdownlint-enable MD033 MD041 -->

Agentshield finds evidence-backed lateral-movement paths and risky security changes in Kubernetes environments that run Istio ambient mesh, Cilium, and agentgateway, and in AWS. It builds one graph of your workloads, identities, network policies, and observed traffic, flags changes that open new paths or remove protection, has a language model investigate them against the graph, and proposes fixes that a person must approve before anything changes.

![agentshield findings view with a selected finding, evidence, and proposed remediations.](https://agent-shield.dev/docs/images/ui-finding-detail.png)

*Finding details, evidence, and proposed remediations, shown with synthetic demo data.*

![agentshield environment graph showing a selected workload and its neighboring resources.](https://agent-shield.dev/docs/images/ui-graph-neighborhood.png)

*A selected workload and its relationships in the environment graph.*

![agentshield explicit approval dialog showing a Kubernetes NetworkPolicy change before it is applied.](https://agent-shield.dev/docs/images/ui-remediation-approval.png)

*The approval step displays the exact change before it is applied.*

## See it in 60 seconds

The web UI ships with an interactive playground that runs the real UI against a fake in-browser backend. It needs only `make`, Node.js 22.23.4, 24.22.1, or 26.12.1 or later on their release lines (`ui/.nvmrc` pins 24), and pnpm 11 (`corepack enable` provides it). No Go, database, cluster, or model.

```bash
git clone https://github.com/agentshield-dev/agentshield.git
cd agentshield
make demo
```

Open <http://127.0.0.1:5173>. Choose a scenario, trigger its observation, and prepare and approve the proposed remediation. Reset restores the clean environment. The first run spends most of its time on `pnpm install`, and everything stays in your browser. More in [Getting started](https://agent-shield.dev/docs/getting-started/).

## Why

Who can reach what in a modern cluster is spread across NetworkPolicies, CiliumNetworkPolicies, Istio AuthorizationPolicies and PeerAuthentications, Gateway API routes, and cloud Security Groups. Attackers moving laterally use ordinary-looking traffic and ordinary-looking configuration changes. No single tool joins these sources and asks, on every change: *did this just open a path that was not there before, and what evidence says so?* agentshield is built to answer that.

It is for platform and security engineers running Kubernetes with Istio ambient, Cilium, or agentgateway (optionally on AWS), and for contributors who want to add providers, detectors, or evaluation scenarios.

## What it does

- **Discovers** your environment into one graph:
  - Kubernetes: workloads, Pods, Services, ServiceAccounts, Nodes, RBAC, admission configuration, NetworkPolicies, Ingress, and Gateway API, through one shared informer per resource type.
  - Istio: AuthorizationPolicy, PeerAuthentication, ambient enrollment, waypoints, ServiceEntry, VirtualService.
  - Cilium: CiliumNetworkPolicy, CiliumClusterwideNetworkPolicy, CiliumEndpoint, CiliumNode.
  - agentgateway: Gateway API resources managed by agentgateway.
  - AWS: EC2 instances, ENIs, Security Groups, ECS clusters, capacity providers, services, task definitions, and tasks including Nitro Sandbox isolation status; with optional CloudTrail change events through EventBridge and SQS.
- **Records where every fact came from.** Each resource has a stable identity (for example, cluster ID plus Kubernetes UID), and each fact records the plugin, rule, and observation that produced it. The graph is stored in PostgreSQL as versioned, atomically replaced contributions with an ordered change feed.
- **Ingests traffic telemetry**: Istio waypoint access logs over OTLP/HTTP and AWS VPC Flow Logs through Firehose. Raw events go to JSONL or ClickHouse; per-minute summaries and `communicates-with` edges go into the graph.
  Istio logs need a custom `envoyOtelAls` extension provider that emits `agentshield.*` attributes; the example labels every caller as a Deployment, so traffic from other workload kinds is rejected. See [Istio telemetry](https://agent-shield.dev/docs/plugins/istio/#telemetry).
- **Detects risky changes.** Built-in detectors look for new exposure, lost governance, changed policy, new RBAC bindings, and workloads reaching destinations they never reached before, while ignoring rollouts and scaling. You can add versioned CEL rules with audited activation and hot reload, and have a model draft a rule for each new Deployment, StatefulSet, or DaemonSet (shadow mode until you approve it). Active rule matches become findings without a model call.
- **Investigates with a model.** A model looks into each signal through six read-only MCP graph tools. Agentshield accepts a finding only if it cites facts and evidence the graph actually returned, and invalidates it when those resources change.
- **Proposes fixes behind an approval gate.** Findings can suggest a Kubernetes NetworkPolicy, CiliumNetworkPolicy, or Istio `STRICT` PeerAuthentication. A person prepares (plans and dry-runs) and approves each one, and discovery confirms the resulting posture in the graph.
- **Serves a web UI and HTTP API** from the same binary.

### Classifying ECS workloads for isolation

The configuration file's `classifiers.file` setting applies named CEL rules to provider metadata. Kubernetes resources expose labels and annotations; AWS ECS tasks and services expose tags. Rules under one classification are OR'd together. Classifiers describe the workload; detection policy decides what that classification requires.

```yaml
discovery:
  aws:
    regions: [us-east-1]
classifiers:
  file: classifiers.yaml
```

The referenced classifier file contains the CEL rules:

```yaml
classifiers:
  untrusted-code:
    - name: ecs-coding-agents
      match: >
        (resource.kind == "aws/ecs-task" || resource.kind == "aws/ecs-service") &&
        "WorkloadType" in resource.metadata.tags &&
        resource.metadata.tags["WorkloadType"] == "CodingAgent"
```

The first pass supports the closed classifications `untrusted-code` and `sensitive-data`. An active resource rule can turn an `untrusted-code` ECS service that reports `SHARED` execution into a finding with the provider-neutral `workload.require-isolation` remediation intent. The AWS plugin can preview and execute a move to Nitro `ISOLATED_SANDBOX` after explicit operator approval.

## What needs a model

Deterministic detection always runs and never calls a model. Resource rule authoring is enabled by
default and calls the configured model after its stabilization window; whole-graph
agentic investigation remains opt-in:

| Flag | Default | Calls a model | What it adds |
| --- | --- | --- | --- |
| `--agentic-investigation` | off, with sampling at `0` | at most once per admitted investigation | A model agent investigates built-in novelty signals (new communication paths, exposure, lost governance) and may promote findings. This whole-graph path requires both the flag and a nonzero `--agentic-investigation-sample-rate`. |
| `--resource-rule-authoring` | on | once per bounded resource context revision | A model agent drafts detection rules for resources opted in by their source plugin, after `--resource-rule-stabilization-window` (default 6h). Kubernetes resources and AWS ECS tasks and services currently supply bounded context. Drafts run in shadow mode until an operator approves individual rules; zero-rule abstentions remain audit records and do not create drafts. |

When detection runs, a match of an active rule (an operator-activated CEL rule or an approved Resource rule) becomes a finding directly, with no model call. Built-in novelty signals become findings only through agentic investigation, which records a finding only when the model's answer passes validation: it must cite facts and evidence the graph returned, including at least one medium-or-higher-risk signal. Agentic investigation drains its own durable queue, so a slow or failing model never delays detection. Batching, sampling, deduplication, and an hourly budget bound its spend; see [Change feed and reasoning](https://agent-shield.dev/docs/architecture/change-feed-and-reasoning/#the-investigation-queue).

Set `AGENTSHIELD_RESOURCE_RULE_AUTHORING=false` or pass
`--resource-rule-authoring=false` to disable default rule authoring. Agentic
investigation remains off unless explicitly enabled, with sampling defaulted to
zero.

Graph data is sent to the model endpoint; see the [security model](https://agent-shield.dev/docs/operations/security/#model-endpoints). Telemetry detection rules currently run only when a graph change opens a detection window; see [Detection rules](https://agent-shield.dev/docs/architecture/detection-rules/#inputs).

## Status

Agentshield is an early, pre-1.0 project. Expect breaking changes to APIs, the database schema, and flags.

- The HTTP API and UI have **no authentication**, so the server binds to `127.0.0.1:8088` by default; read the [security model](https://agent-shield.dev/docs/operations/security/) before changing that.
- One process per database; no high availability.
- Tagged releases publish binaries on GitHub and multi-architecture images at `ghcr.io/agentshield-dev/agentshield`. Deploy them with the [Helm chart](https://agent-shield.dev/docs/operations/helm/).
- Hubble flow and agentgateway access-log normalizers exist, but no transport feeds them yet. Today's telemetry sources are Istio waypoint access logs (via OpenTelemetry) and AWS VPC Flow Logs (via Firehose).

## How it works

1. Source plugins (`kubernetes`, `aws`) watch provider APIs; semantic plugins (`istio`, `cilium`, `agentgateway`) read the same watches and add meaning.
2. Each plugin publishes its complete current output as a contribution to PostgreSQL, which keeps the current graph and an ordered change feed.
3. Telemetry (OTLP logs, VPC Flow Logs) goes to a raw sink (JSONL or ClickHouse) first; per-minute summaries then join the graph.
4. Detectors turn graph changes into signals, a model investigates each signal through read-only graph tools, and only answers that cite real graph evidence become findings.
5. A finding can propose a fix, which runs only after a person prepares and approves it.

The [pipeline diagram](https://agent-shield.dev/docs/concepts/overview/#pipeline) shows this flow. More detail: [What agentshield does](https://agent-shield.dev/docs/concepts/overview/) and the [architecture overview](https://agent-shield.dev/docs/architecture/).

## How well does it work?

There are no published results yet. The evidence today is the [evaluation suite](https://agent-shield.dev/docs/operations/evals/): six campaigns, run against a disposable kind cluster with Cilium, Istio ambient, and agentgateway. They come in three attack/benign pairs, one per threat model:

- a compromised checkout service reading a payment signing key from a secrets manager, against a governed secret-rotation controller;
- a compromised ML workspace build worker reading workspace secrets, against the governed workspace secrets controller;
- a compromised single sign-on server enumerating private repositories, against a governed repository-inventory controller.

Each campaign generates real traffic in the cluster and waits until the plugin-produced observation reaches the graph before scoring; the expected outcome is never shown to the model. An attack campaign counts as a true positive if it produces a promoted finding, and a benign campaign counts as a true negative if it produces none. Each campaign report also records whether the finding category matched. A complete run reports security recall and benign specificity in `summary.json`, along with token usage and model latency. Six campaigns are a smoke test of the end-to-end path, not a measure of detection rates in general.

To reproduce, run `make eval-up`, `make eval-check`, and `make eval-run`. The run makes real, billed model calls; the [evaluation guide](https://agent-shield.dev/docs/operations/evals/) has the requirements and the output format.

A separate rule suite (`make eval-rules`) scores detection rules on eleven campaigns built for them, each attack paired with benign controls. It scores operator rule policies, which need no model, and the rules the Resource rule author drafts. See [rule evals](https://agent-shield.dev/docs/operations/evals/#rule-evals).

## Quickstart

You need:

- Go 1.27 or later (`go.mod`)
- Docker with Compose v2, for PostgreSQL 16 and kind
- [kind](https://kind.sigs.k8s.io) and kubectl, or any Kubernetes 1.30+ cluster in your current kubectl context
- To build the web UI: Node.js 24 (`ui/.nvmrc`; `ui/package.json` accepts 22.23.4, 24.22.1, or 26.12.1 or later on their release lines) and pnpm 11 (`packageManager` in `ui/package.json`). pnpm installs TypeScript and Vite. Skip the UI with `make run UI=0`.

```bash
kind create cluster --name agentshield-demo

export POSTGRES_PASSWORD='development-only-password'
make postgres-up    # returns once PostgreSQL is healthy
export AGENTSHIELD_DATABASE_URL="postgres://agentshield:${POSTGRES_PASSWORD}@127.0.0.1:5432/agentshield?sslmode=disable"

make run    # discovers the current kubectl context
```

`development-only-password` is the default used by the local Compose file.
Changing `POSTGRES_PASSWORD` does not update the role password in an existing
`postgres_agentshield-postgres` volume. `make postgres-down` preserves that
volume; `make postgres-purge` deletes it and all local AgentShield database
data.

Open `http://127.0.0.1:8088` to browse the cluster graph. Set `OPENAI_API_KEY`
before `make run` for the default resource rule authoring workflow. The OpenAI
endpoint defaults to `https://api.openai.com`; whole-graph agentic investigation
remains opt-in (see [What needs a model](#what-needs-a-model)).

Discovery only reads, but `make run` enables live remediation with your kubectl credentials, so a fix you approve in the UI is applied to the cluster. Use a read-only context if you only want to look.

[Getting started](https://agent-shield.dev/docs/getting-started/) covers this path in detail and a full evaluation cluster with Cilium, Istio ambient, and agentgateway (`make eval-up`).

## Binaries

| Command | Purpose | Docs |
| --- | --- | --- |
| `cmd/agentshield` | The service: discovery, telemetry, graph API, UI, detection, agentic investigation, and remediation | [Configuration](https://agent-shield.dev/docs/operations/configuration/#agentshield) |
| `cmd/agentshield-detector-rules` | Validate, save, activate, and show CEL rulesets; review Resource rules; inspect authoring jobs, detection signals, and the investigation queue | [Detection rules](https://agent-shield.dev/docs/architecture/detection-rules/#managing-rulesets) |
| `cmd/agentshield-resource-author` | Run the Resource rule author once against a local JSON file, or print its request with `--dry-run` | [Detection rules](https://agent-shield.dev/docs/architecture/detection-rules/#trying-the-author-without-a-cluster) |
| `cmd/agentshield-reasoning-mcp` | Serve the reasoning MCP graph tools over streamable HTTP for a saved packet | [Change feed and reasoning](https://agent-shield.dev/docs/architecture/change-feed-and-reasoning/#investigation-tools) |

## Documentation

Run `make docs-reference` to generate the complete code-backed reference set.
See [Generated reference docs](CONTRIBUTING.md#generated-reference-docs) for
coverage, local website updates, and the website workflow that opens update PRs.

Start with the [documentation index](https://agent-shield.dev/docs/). Common destinations:

- [Getting started](https://agent-shield.dev/docs/getting-started/)
- [Glossary](https://agent-shield.dev/docs/concepts/glossary/) and [data model](https://agent-shield.dev/docs/concepts/data-model/)
- [Architecture overview](https://agent-shield.dev/docs/architecture/)
- [Writing a plugin](https://agent-shield.dev/docs/plugins/write-a-plugin/)
- [Configuration](https://agent-shield.dev/docs/operations/configuration/) and [Helm deployment](https://agent-shield.dev/docs/operations/helm/)
- [Testing](https://agent-shield.dev/docs/development/testing/)

## Contributing

See [Contributing](CONTRIBUTING.md) for setup, design docs, and testing.

For vulnerabilities, follow the private reporting guidance in [Security policy](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
