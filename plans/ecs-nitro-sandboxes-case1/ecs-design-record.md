<!-- markdownlint-disable MD013 -->

# ECS design record (Case 1)

This is the [plugin design record](../../.github/skills/create-discovery-plugin/references/checklist.md) for the ECS layer of the `aws` plugin. It covers what Phase 2 added to the task inventory imported from Keith's `ecs-nitro` branch, as built. "Observed" means seen in the shared account on 23 Nov 2026 ([phase-0-verify.md](phase-0-verify.md), [phase-2-verify.md](phase-2-verify.md)).

## Design

- **Plugin ID and version:** `aws`, 0.1.0. ECS is part of the existing plugin because joining tasks to ENIs and hosts needs one coherent snapshot and the plugin already owns the AWS identity scheme.
- **Parts:**
  - source: EC2 inventory (existing) plus ECS inventory;
  - remediation: `ecs-nitro-isolated-sandbox/v1` (advisory today, executable in Phase 5);
  - telemetry: the Phase 3 runtime-events poller.
- **Provider authority:** the 12-digit owner account parsed from each ARN, not the caller account.
- **Source ID:** `aws/<partition>/<caller-account>/<region>` (unchanged).
- **Identity scheme and immutable key:** reuse `aws.amazon.com/v1` `Resource` with five-segment keys `<partition>/ecs/<region>/<type>/<id>`.

  | Type | `<id>` | Immutable? |
  |---|---|---|
  | `task` | task ID (32 hex) | yes |
  | `service` | `cluster-name/service-name` | no: a deleted and recreated service reuses the key |
  | `cluster` | cluster name | no: same caveat |
  | `capacity-provider` | capacity provider name | no: same caveat |

  ECS names are case-sensitive, and the service key contains `/`. ECS keys therefore keep their case, and the last segment keeps letters, digits, `-` and `_` and escapes every other byte as `%XX`: `aws/ecs/us-west-2/service/agentshield-demo%2Fcoding-agent`. Only the canonical escaping is accepted. EC2 keys are still lowercased. Name-based keys are acceptable for the demo; generation handling is Phase 7.

  Task definitions are not graph resources, so they have no key. Their collection key is `family:revision`.
- **Snapshot API:** per poll, `ListClusters` followed by `DescribeClusters` (`INACTIVE` clusters are skipped), then for each cluster:
  - `ListServices` + `DescribeServices` (10 per call, `include=TAGS` only when classifiers are configured);
  - `ListTasks(RUNNING)` + `DescribeTasks` (100 per call, `include=TAGS` only when classifiers are configured);
  - `DescribeTaskDefinition` for each distinct revision in use (immutable, so cache by ARN);
  - `DescribeCapacityProviders` by cluster **name** (it rejects an ARN, and rejects `capacityProviders` and `cluster` together), keeping the providers the cluster uses or owns;
  - `DescribeContainerInstances` for the container instances the tasks name, to get `ec2InstanceId`.

  The EC2 inventory sets `IncludeManagedResources=true` on `DescribeInstances` and `DescribeNetworkInterfaces`. Managed Instances hosts are hidden by default (their `operator.hiddenByDefault` is true): observed, the region's listing went from 0 to 4 instances and gained 4 trunk ENIs. That replaces the by-ID lookup planned after Phase 0.
- **Change API:** polling (`--aws-poll-interval`, default 5m), plus CloudTrail events for `ecs.amazonaws.com` (`RunTask`, `StopTask`, `CreateService`, `UpdateService`, `DeleteService`, `RegisterTaskDefinition`) through EventBridge → SQS as prompts to re-read, like the EC2 events.
- **How deletions are reported:** omission from the next full snapshot.
- **Stream cursor:** none; every read is a full snapshot.
- **Collections consumed:** none.
- **Collections published:** `aws/ecs/<region>/tasks` (exists), plus `clusters`, `services`, `task-definitions` and `capacity-providers`. The host instance ID is a task field, not a container-instances collection.
- **Kubernetes resource requirements:** none.
- **Contribution names:** `inventory` (existing).
- **Resource kinds, predicates, and facets:**
  - kinds: `aws/ecs-task` (exists), `aws/ecs-service`, `aws/ecs-cluster`, `aws/ecs-capacity-provider`. Hosts are ordinary `aws/ec2-instance` resources, with `aws/operator-principal=ecs.amazonaws.com`;
  - predicates, all already registered: task `backed-by` ENI (exists), cluster `contains` service, cluster `contains` capacity provider (only cluster-scoped Managed Instances providers, not the shared `FARGATE` ones), service `instantiates` task, task `runs-on` instance (only when the host is in the same snapshot);
  - task definitions are not resources. A task-definition `instantiates` task edge would give each task two controllers, and the detector's workload grouping picks one by ID order. Each `isolate` also registers a new revision, so revision nodes would accumulate. Their configured mode and task role are attributes of the service and task instead;
  - no new facets.
- **Security semantics emitted:** none.
- **Facts kept provider-native, why, and what would change that:**
  - `aws/ecs-isolation-mode`, `aws/ecs-configured-isolation-mode` and `aws/ecs-attestation-policy-status`. The graph has no workload-isolation or attestation domain, so the Phase 4 posture check reads these attributes directly. A provider-neutral isolation vocabulary, agreed upstream, would move them into security semantics;
  - running mode when `trustedExecutionSummary` is absent: `SHARED` for `MANAGED_INSTANCES` tasks, unknown otherwise. Observed: a task whose definition omits `trustedExecutionConfiguration` (the normal case for `SHARED`) reports no summary at all; only definitions that set `SHARED` explicitly get `isolationMode=SHARED` back.
- **Who consumes the output:** the Phase 4 posture detector, the Phase 5 remediation provider, the resource-rule authoring context, and the UI.
- **Expected inventory size and change rate:** demo scale: 1–2 clusters, under 10 services, under 20 tasks, a few rollouts per rehearsal. Calls per poll grow with clusters × (3 + services/10 + tasks/100) + new task-definition revisions; a cached revision costs nothing.
- **Required and optional provider APIs:** required, read-only: `ecs:List*`, `ecs:Describe*`, `ec2:DescribeInstances`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeSecurityGroups`. Optional: tags through `include=TAGS`, only when classifiers are configured. Remediation needs a separate principal (Phase 5).
- **Coverage and health states reported:** unchanged. An initial API failure prevents readiness; after a coherent publication, a failed poll republishes the last coherent input once with degraded health. A `MISSING` describe failure for a cluster, task, service or container instance (it went away between list and describe) is skipped; any other failure fails the poll.

## Review evidence

- Unit tests: `plugins/aws/ecs_test.go` (fixture-driven capture and projection, identity, enumeration, `MISSING`, cache), `plugins/aws/plugin_test.go`, `plugins/aws/subscription_test.go`, `plugins/aws/remediation_test.go`, `evals/nitro_test.go`.
- Redacted provider responses: `plugins/aws/testdata/ecs/`:
  - `earlier-poc`: `SHARED` and `CONFIDENTIAL_SANDBOX` tasks, explicit `SHARED` task definitions, branch ENIs, three hosts;
  - `demo-shared` and `demo-isolated`: one service before and after the rollout, including the absent summary for an implicit `SHARED` task.
- Live runs against the account: [phase-0-verify.md](phase-0-verify.md) (tasks), [phase-2-verify.md](phase-2-verify.md) (full topology in both modes and during a rollout).
- Not yet tested: CloudTrail-triggered re-reads through a real EventBridge rule and SQS queue.
