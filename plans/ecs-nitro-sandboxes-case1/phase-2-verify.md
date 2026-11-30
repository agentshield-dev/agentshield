# Phase 2 verification: ECS inventory in the `aws` plugin

Phase 2 extends the imported task inventory so AgentShield sees the whole demo: cluster, capacity provider, service, task and host, with both the configured and the running isolation mode. Everything below was run on 23 Nov 2026 against the Phase 0 demo in `us-west-2`.

## What changed

| Area | Change |
|---|---|
| ECS reads (`plugins/aws/ecs.go`) | Per cluster: `DescribeClusters`, `DescribeCapacityProviders` (by cluster **name**), `ListServices` + `DescribeServices`, `ListTasks` + `DescribeTasks`, `DescribeContainerInstances` for the host ID. `DescribeTaskDefinition` once per revision in use, cached across polls. Tags only when classifiers are configured. A `MISSING` describe failure (the object went away after it was listed) is skipped; any other failure fails the poll. |
| EC2 reads (`plugins/aws/adapter.go`) | `DescribeInstances` and `DescribeNetworkInterfaces` set `IncludeManagedResources=true`. Instances record `aws/operator-principal` (`ecs.amazonaws.com` for Managed Instances hosts). |
| Cluster enumeration | `ListClusters` discovers every cluster in the configured region. A cluster removed between list and describe is skipped as ordinary provider churn. |
| Collections | `aws/ecs/<region>/{clusters,services,task-definitions,capacity-providers,tasks}`. |
| Graph (`plugins/aws/project_ecs.go`) | Kinds `aws/ecs-cluster`, `aws/ecs-capacity-provider`, `aws/ecs-service`, `aws/ecs-task`. Edges: cluster `contains` service, cluster `contains` its own (Managed Instances) capacity provider, service `instantiates` task, task `backed-by` ENI, task `runs-on` instance. |
| Attributes | Service: `aws/ecs-configured-isolation-mode`, `aws/ecs-task-definition-arn`, `aws/ecs-task-role-arn`, `aws/ecs-capacity-provider`, `aws/ecs-rollout-state`, desired, running and pending counts, deployment count, classifications. Task adds `aws/ecs-configured-isolation-mode`, `aws/ecs-task-role-arn`, `aws/ecs-service-name`, `aws/ecs-host-instance-id`. Capacity provider: `aws/ecs-nitro-enclaves-enabled`. Services get a resource-rule authoring context like tasks. |
| Identity | ECS keys keep their case and escape the last segment: `aws/ecs/us-west-2/service/agentshield-demo%2Fcoding-agent`. EC2 keys are still lowercased. |
| CloudTrail | Subscription `ecs` for `aws.ecs` / `ecs.amazonaws.com`: `CreateService`, `DeleteService`, `RegisterTaskDefinition`, `RunTask`, `StopTask`, `UpdateService`. |
| Classifiers | `examples/ecs-nitro-demo/classifiers.yaml` also classifies `aws/ecs-service`, because the remediation changes the service. |

### Deviations from the plan

- **Hosts aren't described by ID.** The plan said to look up Managed Instances hosts one by one. The real cause of the hidden hosts is EC2's managed-resource visibility, and `IncludeManagedResources=true` on the existing listing returns them (0 → 4 instances, plus 4 trunk ENIs, in this account). There is no separate container-instances collection; the host ID is on the task.
- **Task definitions are a collection, not graph resources.** A task-definition `instantiates` task edge would give each task two controllers, and the detector's workload grouping (`pkg/detector/builtin.go` `newWorkloadTopology`) picks the lexically smallest one. The configured mode and task role are projected onto the service and task instead. Each `isolate` run also registers a new revision, so revision nodes would pile up in the graph.
- **`DescribeCapacityProviders` takes the cluster name.** An ARN gets `ClientException: cluster name must match ^[a-zA-Z0-9\-_]+$`. The live run caught this; the test fake now rejects ARNs the same way.

## 1. Unit tests

```bash
go test ./plugins/aws/... ./cmd/agentshield/... ./evals/...
go test ./...
GOTOOLCHAIN=go1.27.4 go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run ./plugins/aws/... ./cmd/agentshield/... ./evals/...
```

**Expect:** all pass, and lint reports `0 issues`. The ECS tests run the redacted Phase 0 fixtures in `plugins/aws/testdata/ecs/` through capture and projection:

| Test | Checks |
|---|---|
| `TestCaptureDemoSharedFixture` | Implicit `SHARED` task (no summary) and task definition (no `trustedExecutionConfiguration`) both read `SHARED`. Service, host, classifications from the real `classifiers.yaml`. Only the Nitro capacity provider is kept, not `FARGATE`. |
| `TestProjectDemoSharedFixtureTopology` | Escaped service key, all four ECS edges, service authoring context. |
| `TestCaptureDemoIsolatedFixture` | `ISOLATED_SANDBOX` on both task and service. |
| `TestCaptureAgentgatewayPOCFixture` | 6 tasks, `SHARED` and `CONFIDENTIAL_SANDBOX`, 4 hosts with operator `ecs.amazonaws.com`, 6 `instantiates` and 6 `runs-on` edges. |
| `TestProjectECSFixtureDeterministicUnderShuffledInput` | Same canonical graph for 20 shuffles. |
| `TestCaptureECSClusterFilter`, `…SkipsTasksThatStopBeforeDescribe`, `…CachesTaskDefinitions` | Filter, `MISSING` handling, cache reuse and pruning. |
| `TestECSIdentityKeysPreserveCaseAndEscape` | Case-different names don't collide; non-canonical escapes and unknown types are rejected. |
| `TestSQSSubscriberMatchesECSRollout` | An `UpdateService` CloudTrail event triggers a re-read. |

## 2. Live run against the demo

Prerequisites are those of [phase-0-verify.md](phase-0-verify.md), with the demo up. Start AgentShield using the [ECS Nitro vertical demo](../../examples/ecs-nitro-demo/README.md), then inspect the cluster, service, task, capacity-provider and EC2-host resources in the graph UI.

**Observed with the service in `ISOLATED_SANDBOX`:**
- resources: 1 `aws/ecs-cluster`, 1 `aws/ecs-capacity-provider` (`nitro-enclaves-enabled=true`), 1 `aws/ecs-service`, 1 `aws/ecs-task`, **4 `aws/ec2-instance`** (all operator `ecs.amazonaws.com`; Phase 0 saw none), 17 ENIs (13 before, plus 4 trunk);
- resources from every ECS cluster in the region are included in the snapshot;
- edges: cluster contains service, cluster contains capacity provider, service instantiates task, task backed-by ENI, task runs-on instance, all resolved;
- the task reports running and configured mode `ISOLATED_SANDBOX`.

## 3. Watch a rollout to `SHARED`

```bash
go run ./examples/ecs-nitro-demo/cmd/nitro-capacity isolate --cluster agentshield-demo --service coding-agent --mode SHARED
```

The graph, sampled every 15 s while AgentShield polled every 30 s:

| Time | Service | Task |
|---|---|---|
| t+0 s | configured `ISOLATED_SANDBOX`, `COMPLETED` | old task `RUNNING`, `ISOLATED_SANDBOX` |
| t+15 s | configured **`SHARED`**, `IN_PROGRESS`, 2 deployments | old task still `ISOLATED_SANDBOX` |
| t+45 s | running 0 | none |
| t+75 s | | new task `PROVISIONING`, `SHARED`, same host |
| t+105 s | running 1 | new task `RUNNING`, `SHARED` |
| t+165 s | 1 deployment | |

`isolate` reported `COMPLETED` at 176.4 s, matching Phase 0. The graph then reported running and configured mode `SHARED`.

**Pass:** the service shows the new configured mode before the task changes, the task stays on the same host, and the recommendation flips with the running mode.

The demo is left in `SHARED` (revision `agentshield-demo-coding-agent:4`), the starting state for the demo.

## Pass/fail checklist

- [ ] `go test ./...` passes and lint reports `0 issues`.
- [ ] The live graph has the cluster, capacity provider, service, task and host, with the five ECS edges resolved, and no resources from other clusters.
- [ ] The graph reports both configured and running isolation modes in `ISOLATED_SANDBOX` and `SHARED`.
- [ ] During a rollout, the service's configured mode changes before the task's running mode.

## Not covered yet

- CloudTrail-triggered re-reads against a real EventBridge rule and SQS queue. The subscription is unit-tested only; the demo has no queue yet (Phase 3 adds SQS).
- The UI's rendering of the new kinds. Phase 4 reworks the UI around the real finding.
