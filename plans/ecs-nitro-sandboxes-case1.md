# Case 1 plan: untrusted AI coding agent on ECS → Nitro `ISOLATED_SANDBOX`

## Context

The demo brief (Google Doc "AgentShield + AWS Nitro Sandboxes — ECS implementation and demo handoff brief", 18 Nov 2026) proposes a two-case demo. This plan covers **Case 1**:

1. An AI coding agent runs untrusted repository code in a standard ECS task (`SHARED` isolation mode).
2. AgentShield finds this, using an explicit trust classification, the task's isolation mode, and a runtime event from a test hook.
3. It proposes the exact task-definition change to `ISOLATED_SANDBOX` and applies it after operator approval.
4. It then verifies through `DescribeTasks` that the new task reports `ISOLATED_SANDBOX`.

**What existed upstream when this plan started** (repo `agentshield-dev/agentshield`). This branch has since imported Keith's task-level ECS layer; see [Related work](#related-work) and Phase 2.

- There was no ECS code at all. The `aws` plugin covers EC2 only: instances, ENIs and security groups. It polls on a timer and treats CloudTrail events as prompts to re-read. It captures no tags. Its identity normaliser accepts only `ec2` keys (`plugins/aws/project.go:29-50`).
- Findings from CEL rules carry no remediation proposals (`pkg/reasoning/rule_findings.go:73`) and are never invalidated (`pkg/state/findings.go:358`). Resource rules fire only when a resource changes.
- The remediation `Provider` interface has no Rollback method (`pkg/remediation/provider.go:51-57`). The API caps Execute plus Verify at 2 minutes (`pkg/api/remediations.go:116,154`).
- The Falco mapper requires `k8s.pod.uid`, and the process-class vocabulary contains only `shell`.

**Decisions made:**

- **Finding:** a deterministic posture check that needs no model.
- **Remediation:** applied after approval, with automatic rollback.
- **Runtime evidence:** sent by an instrumented demo app to an SQS queue. AgentShield pulls from the queue.
- **Where AgentShield runs:** on the laptop, with local Postgres, using AWS credentials from a named profile. There's no inbound path from AWS to the laptop and the UI stays on loopback. Running AgentShield inside AWS behind SSM port forwarding is a possible later step (see Phase 7).
- **AWS account:** a shared team AWS account, through an SSO profile (`<your-profile>` below). Other people use it too and it isn't an isolated lab account, so the guardrails below apply.
- **Region:** `us-west-2`, to be confirmed in Phase 0.
- **Infrastructure:** Terraform for everything it can express. The Terraform AWS provider (6.73.0) can't express the Nitro-specific fields, so a small Go helper built on the pinned SDK creates the Nitro capacity provider (see Phase 0).
- **Approach:** demo first. Work happens on the `ecs-nitro-case1` branch in the fork (`origin` = `christian-posta/agentshield`), and upstream hardening comes last.
- **The demo runs on the real AgentShield only** (decided 24 Nov 2026). No playground, mock data or helper script: AgentShield discovers the real service, raises a real finding, and makes and verifies the change itself after approval in its own UI. The Phase 1 playground scenario was a storyboard and has been removed. The runtime hook (Phase 3) is optional: a little staging around the trigger is acceptable, as long as discovery, the finding and the remediation are real.

**Order from here:** remove the Phase 1 playground work → Phase 4 (real finding) → Phase 5 (real remediation) → the demo trigger and a `DEMO.md` rewrite from Phase 6 → Phase 3 and the rest of Phase 6 if time allows. Phase numbers are kept so the verification docs stay linked.

**How ECS relates to the existing EC2 code.** ECS Managed Instances run tasks on EC2 instances that ECS launches and manages, and each `awsvpc` task gets its own ENI. The existing EC2 code should already discover those instances and ENIs; Phase 0 confirms this. It cannot see tasks, services, task definitions, tags or the isolation mode, and the remediation itself is an ECS API call. So ECS is added as a layer **inside the same `aws` plugin**. It links each task to the EC2 instance and ENI that the EC2 code already provides, rather than replacing that code.

## Related work

- **An earlier Nitro Sandboxes POC**: it has already run ECS Managed Instances with Nitro Sandboxes in `us-west-2`, in the **same** shared account (cluster `ci-poc`, still running). Its results that apply here are summarised in [ecs-nitro-sandboxes-case1/learnings-from-earlier-poc.md](ecs-nitro-sandboxes-case1/learnings-from-earlier-poc.md) and folded into Phases 0, 2, 3, 5 and 6 below.
- **Keith Mattix's `ecs-nitro` branch** (remote `keithmattix`, at `059b705`): **imported** as one squashed commit authored by Keith (`95b8cdd` on `ecs-nitro-case1`), and **this plan uses his naming**. It brought:
  - task-level ECS inventory in the `aws` plugin (`plugins/aws/ecs.go`), with isolation mode, attestation-policy status, task `backed-by` ENI, and an authoring context;
  - typed CEL classifiers (`pkg/classification`, `--classifiers-file`) for `untrusted-code` and `sensitive-data` over Kubernetes labels/annotations and ECS tags;
  - a diff-based `isolation_recommended` signal in `pkg/detector/builtin.go`;
  - an advisory-only remediation, action `ecs-nitro-isolated-sandbox/v1`, intent `workload.require-isolation`, target `aws/ecs-task`;
  - `--aws-poll-interval`, Helm values for ECS and classifiers, and an offline eval (`evals/nitro_test.go`).

  Not imported: his sample-rate default change, the SKILL.md link rewrite, Helm plugin-ID inheritance, and his UI mock. Once Case 1 is further along, point Keith at this branch.

  **Naming used from here on:**

  | Was (this plan) | Now (Keith's) |
  |---|---|
  | intent `runtime.require-isolated-sandbox` | `workload.require-isolation` (`remediation.IntentWorkloadRequireIsolation`) |
  | action `ecs-task-isolation/v1` | `ecs-nitro-isolated-sandbox/v1` |
  | attributes `aws/ecs/<name>` | `aws/ecs-<name>` (for example `aws/ecs-isolation-mode`, `aws/ecs-configured-isolation-mode`) |
  | `aws/tag/agentshield.dev/trust=untrusted-code` | classifier result `agentshield/classification/untrusted-code=true` |
  | `aws/tag/agentshield.dev/sensitivity=high` | classifier result `agentshield/classification/sensitive-data=true` |

  The demo infrastructure keeps the `agentshield.dev/trust` and `agentshield.dev/sensitivity` tags; a classifiers file maps them to the classifications. Raw tags stay out of the graph.

## Guardrails for a shared account

- Deploy into a dedicated VPC, with every resource tagged `agentshield-demo=ecs-nitro-case1`. The key has no `/`, because capacity-provider tags propagate to the launched instances and that path rejects `/`.
- Use two IAM principals: a read-only inventory principal, and a remediation principal that can only update the demo cluster's services and pass the demo task roles (IAM conditions on cluster ARN and tag).
- Add an AWS Budgets alarm and make `terraform destroy` the single teardown command. Managed Instances are billed EC2.
- Use only synthetic data and a harmless test hook. Outbound traffic to the canary is blocked by default.

## Working agreement: verification docs per phase

- At the end of each phase, add `plans/ecs-nitro-sandboxes-case1/phase-N-verify.md`. It lists prerequisites, the exact commands to run, the expected output, and pass/fail criteria, so Christian can validate the phase independently.
- For any phase with UI changes, run the UI in Chrome before handing over. Add screenshots of each step to `plans/ecs-nitro-sandboxes-case1/screenshots/phase-N-*.png` and embed them in that phase's doc.
- Commit once per phase on `ecs-nitro-case1`, after Christian reviews. Push only when asked.

## Phases

Each phase ends with something that can be demonstrated. Phases 2 to 5 are Go changes that each come with unit tests. Phases 0 and 1 can run in parallel.

### Phase 0: AWS lab spike and design record (AWS/ECS platform)

The earlier POC already answered part of this phase ([learnings](ecs-nitro-sandboxes-case1/learnings-from-earlier-poc.md)). Phase 0 now confirms those answers in the shared account and fills the remaining gaps.

**Already answered (no AWS work needed):**
- **Region:** Nitro Sandboxes on ECS Managed Instances work in `us-west-2` (observed by the earlier POC; quota confirmed in Phase 0).
- **SDK:** `aws-sdk-go-v2/service/ecs` **v1.105.0** has `types.TrustedExecutionConfiguration`, `types.Task.TrustedExecutionSummary`, `types.IsolationMode`, `types.AttestationPolicyStatus` and `types.InstanceLaunchTemplate.NitroEnclavesEnabled`. It needs the same core SDK (v1.47.8) this branch already has. v1.105.1+ also needs core v1.48.0. Pin v1.105.0 unless the core bump lands first. **Done:** pinned at v1.105.0 in the Keith import.
- **`DescribeTasks` shape:**
  - `SHARED` Managed Instances tasks report `trustedExecutionSummary.isolationMode = SHARED` only when the task definition sets `SHARED` explicitly. When it omits the field, there is no summary at all (observed in Phase 0);
  - isolated tasks report `ISOLATED_SANDBOX` with no `attestationPolicyStatus`;
  - every task carries `containerInstanceArn`.
- **Co-residency:** mixed-mode tasks land on the same container instance without placement constraints (observed). It's not guaranteed, so the demo checks it each run.

**Done in the shared account (23 Nov 2026).** Commands, observed output and the full findings table are in [phase-0-verify.md](ecs-nitro-sandboxes-case1/phase-0-verify.md); the design record is [ecs-design-record.md](ecs-nitro-sandboxes-case1/ecs-design-record.md).
- **Account hygiene:** set `AWS_PROFILE=<your-profile>` for every command, including AgentShield and Terraform. Two other local profiles reach the same account but must not be used:
  - `default` works in the AWS CLI, which resolves it through SSO, but the Go SDK prefers the stale static key in `~/.aws/credentials` and gets `InvalidClientTokenId` (checked with `config.LoadDefaultConfig`, 23 Nov 2026);
  - another uses a separate SSO session with its own token cache, which `aws sso login --profile <your-profile>` doesn't refresh.

  The SSO token lasts 8 hours with no refresh token, so log in again before each working session.
- **Built:** the Terraform base (`examples/ecs-nitro-demo/terraform/`), the `nitro-capacity` helper (`describe`, `create-capacity-provider`, `delete-capacity-provider`, `isolate`), the demo `classifiers.yaml`, and redacted fixtures in `plugins/aws/testdata/ecs/` (`earlier-poc`, `demo-shared`, `demo-isolated`).
- **Answers that change later phases:**
  - Managed Instances hosts are hidden from an unfiltered `DescribeInstances`; a by-ID call returns them. `DescribeContainerInstances` gives `ec2InstanceId`. So Phase 2 describes hosts by ID, and `runs-on` is possible. (Phase 2 found the simpler route: `IncludeManagedResources=true` on the existing listing.);
  - a task whose definition omits `trustedExecutionConfiguration` reports **no** `trustedExecutionSummary`; only explicit `SHARED` definitions report `SHARED`. The imported fallback (missing summary + `MANAGED_INSTANCES` ⇒ `SHARED`) stays;
  - the `SHARED` → `ISOLATED_SANDBOX` rollout took 176 s to `COMPLETED`, with about 73 s and no task running, and the task stayed on the same host. Phase 5 needs the longer `ExecutionTimeout`;
  - capacity-provider tag keys must not contain `/`: they propagate to the launched instances, and that path rejects `/`. The demo tag is `agentshield-demo=ecs-nitro-case1`;
  - the account already has the earlier POC's `ci-poc` cluster, so live verification must distinguish resources by stable cluster identity;
  - the SSO role has every IAM, ECS, VPC, SQS, EventBridge and Budgets permission the demo needs, and the vCPU quota is 1,152.

### Phase 1: Playground scenario as a storyboard (removed)

Phase 1 added an "Untrusted coding agent on ECS" scenario to the `make demo` playground (commits `c0a3d20`, `dae2d66`): hand-written sample data and a fake backend, with no AWS. It showed the intended story before any backend existed. Because the demo now runs on the real AgentShield, the scenario, its sample data, its test, `phase-1-verify.md` and its screenshots were removed on 24 Nov 2026. `ui/mocks/` and `ui/src/Demo.test.ts` match upstream again.

**Kept:** the display labels in `ui/src/lib/model.ts` (`aws` → "AWS", `ecs-nitro-isolated-sandbox/v1` → "ECS Nitro isolated sandbox", `workload.require-isolation` → "Require workload isolation"). The real UI uses them when it shows the AWS remediation.

### Phase 2: ECS inventory in the `aws` plugin (ingestion/graph)

Extend the existing plugin rather than adding a new one. It already owns the AWS identity scheme, and joining tasks to ENIs and instances needs a single consistent snapshot. Same-process consumption is covered by ADR 0003.

**Done** ([phase-2-verify.md](ecs-nitro-sandboxes-case1/phase-2-verify.md)). The live graph shows cluster → service → task → host in both modes, and the service's configured mode changes before the task's running mode during a rollout. Where the build differs from the steps below:
- hosts come from `IncludeManagedResources=true` on the EC2 listing, not a by-ID lookup;
- task definitions are a collection, not graph resources. Their configured mode and task role are attributes of the service and task. A task-definition `instantiates` task edge would give each task two controllers for the detector's workload grouping;
- `DescribeCapacityProviders` takes the cluster name, not its ARN;
- a `MISSING` describe failure is skipped; any other failure fails the poll;
- not yet verified live: CloudTrail-triggered re-reads, because the demo has no SQS queue until Phase 3.

The original steps:

**Already in place from the Keith import:** `service/ecs` in `go.mod`; `ECSAPI` with `ListClusters`, `ListTasks` and `DescribeTasks` (`plugins/aws/ecs.go`); the `Task` observation and `aws/ecs/<region>/tasks` collection; the `aws.amazon.com/v1` key `<partition>/ecs/<region>/task/<id>`; `aws/ecs-task` resources with `aws/ecs-isolation-mode`, `aws/ecs-attestation-policy-status`, `aws/ecs-capacity-provider`, `aws/ecs-launch-type`, `aws/ecs-task-definition-arn` and `aws/ecs-container-instance-arn`; task `backed-by` ENI; a task authoring context; tags read with `include=TAGS` only when classifiers are configured; and `--aws-poll-interval`. The items below are what remains, plus two changes to the imported code:
- keep the imported fallback in `normalizeTask`: a missing `trustedExecutionSummary` means `SHARED` for `MANAGED_INSTANCES` tasks and unknown otherwise. Phase 0 showed an implicit `SHARED` task reports no summary at all;
- describe Managed Instances hosts by ID (`DescribeContainerInstances` → `ec2InstanceId` → `DescribeInstances`), because the EC2 inventory's unfiltered listing doesn't return them;
- `plugins/aws/adapter.go`:
  - add an `ECSAPI` interface next to `EC2API` (`:21-25`) with `ListClusters`, `ListServices`, `DescribeServices`, `ListTasks`, `DescribeTasks`, `DescribeTaskDefinition`, `DescribeCapacityProviders` and `DescribeContainerInstances`;
  - fetch tags with `include=TAGS`;
  - reuse `nextPage`, `describeTimeout` and `contentRevision`.
- `plugins/aws/model.go`: add `ECSCluster`, `ECSService`, `ECSTaskDefinition` and `ECSCapacityProvider` observations next to the imported `Task`. Each records:
  - the configured mode: `trustedExecutionConfiguration.isolationMode`. A missing value means `SHARED`, because `SHARED` task definitions omit the field;
  - the running mode: `trustedExecutionSummary.isolationMode`. A missing summary means `SHARED` for `MANAGED_INSTANCES` tasks (an implicit `SHARED` definition gets no summary) and unknown for any other launch type;
  - classifier results (not raw tags), the task role, the ENI ID, the capacity provider and `containerInstanceArn`;
  - the host instance ID from `DescribeContainerInstances` (confirmed in Phase 0).
- `DescribeCapacityProviders`: call it by `cluster` and filter by name. The API rejects `capacityProviders` and `cluster` together.
- `plugins/aws/project.go`:
  - **Identity:** let `IdentitySchemeDefinition` accept `parts[1]=="ecs"` with types `cluster`, `service`, `task-definition`, `task` and `capacity-provider`. Keep five key segments. Add an ECS-specific, escaped character set for the last segment, because family names, `:` and `_` are allowed.
  - **Lowercasing:** the normaliser currently lowercases every key segment. ECS names are case-sensitive, so `ecs` keys must keep their case, or be escaped, to avoid collisions.
  - **Name-based keys:** tasks use the immutable task ID. Services and clusters are keyed by name. Write down the caveat that a deleted-and-recreated resource gets the same key; this is acceptable for the demo.
  - **Kinds:** `aws/ecs-cluster`, `aws/ecs-service`, `aws/ecs-task-definition`, `aws/ecs-task`, `aws/ecs-capacity-provider`.
  - **Attributes:** `aws/ecs-isolation-mode`, `aws/ecs-configured-isolation-mode`, `aws/ecs-task-definition-arn`, `aws/ecs-task-role-arn`, `aws/ecs-launch-type`, `aws/ecs-capacity-provider`, and `agentshield/classification/<class>=true` from `--classifiers-file`. Raw tags are not projected.
  - **Edges, all using existing predicates so no migration is needed:**

    | Edge | Predicate |
    |---|---|
    | cluster → service | `contains` |
    | service → task | `instantiates` |
    | task → task definition | `uses` is not a predicate, so record `aws/ecs-task-definition-arn` as an attribute plus task-definition `instantiates` task |
    | task → `aws/ec2-instance` | `runs-on`, only when the host instance is confirmed |
    | task → ENI | `backed-by` (already imported) |

  - **Authoring context:** add a resource authoring context to `aws/ecs-service` and `aws/ecs-task`, modelled on `addResourceAuthoringContext` (`plugins/kubernetes/project_service.go:63-133`), so the isolation mode and tags reach detector `resource:` events.
- `plugins/aws/plugin.go`: add collections `aws/ecs/<region>/{clusters,services,task-definitions,tasks,capacity-providers}` and publish them through the generic `publishCollection[T]` (`:239`).
- `plugins/aws/subscription.go`: add CloudTrail subscriptions for source `aws.ecs`, eventSource `ecs.amazonaws.com`, and events `RunTask`, `StopTask`, `CreateService`, `UpdateService`, `DeleteService` and `RegisterTaskDefinition` in `InventoryEventSubscriptions()` (`:97-128`).
- `cmd/agentshield/main.go`: the ECS client is already built from the same AWS config (`awsDiscoveryPlugin`). Wire in the new flags and update `cmd/agentshield/main_test.go`.
- **Tests:**
  - extend the imported fake `fakeECS` (`plugins/aws/ecs_test.go`) with `ListServices`, `DescribeServices`, `DescribeTaskDefinition`, `DescribeCapacityProviders` and `DescribeContainerInstances`, plus pagination in the style of `pagedEC2`;
  - in `project_test.go`, run the Phase 0 fixtures through `compileCanonical` with the shuffled-input digest check, and add identity rejection cases.
- **Verify:** run `go test ./plugins/aws/... ./cmd/...`, then follow the [ECS Nitro vertical demo](../examples/ecs-nitro-demo/README.md). The UI graph should show service → task → instance, with `aws/ecs-isolation-mode` and `agentshield/classification/untrusted-code=true`.

### Phase 3: Runtime event ingestion from the demo harness (detection + demo app)

- **Transport:** the test hook sends events to an SQS queue (`agentshield-ecs-runtime-events`), and AgentShield pulls them from the laptop. No inbound networking or shared HTTP key is needed.
  - The coding-agent task role may only call `sqs:SendMessage` on that queue.
  - The inventory principal may receive and delete messages on it.
- `plugins/aws/runtime_events.go` (new): an SQS poller enabled by `--aws-ecs-runtime-events-queue-url`.
  - Reuse the long-poll, discard-malformed-messages, and acknowledge-after-success pattern from `SQSSubscriber` (`plugins/aws/subscription.go`).
  - Get the telemetry ingestor the same way the Firehose receiver does: the host passes it to `TelemetryReceivers(ingestor)` (`plugins/aws/firehose.go:94`). Keep a reference and start the poller from `Run`. Alternatively, add a small discovery capability for pull-based telemetry if that's cleaner; check this against the plugin contract.
  - Delete a message only after `Ingest` succeeds. The event ID is the hook's run ID plus event type, so redelivered messages are deduplicated.
- The event is a fixed, versioned JSON document with these fields:
  - run ID, task ARN, event type (`package-hook-exec` or `canary-connect`), outcome (`observed`, `blocked` or `allowed`), destination, and timestamp;
  - **sandbox evidence seen from inside the task**: whether `/dev/nsm` exists, the kernel release, and the visible vCPU count.

  The other POC observed what that evidence looks like:

  | | `/dev/nsm` | Kernel | vCPUs |
  |---|---|---|---|
  | `SHARED` | absent | host kernel | the host's |
  | Sandbox | present | Bottlerocket `6.18.x` guest kernel | the task's |

  The evidence is kept as event properties, not graph attributes. It gives the "prove" stage evidence from inside the task that corroborates `DescribeTasks`.

  The event is normalised to a `telemetry.Event`:
  - **subject:** the ECS task claim built from the task ARN, which must match the Phase 2 key exactly;
  - `package-hook-exec` → kind `process-exec`, operation `spawn-package-hook`, object `graph.ProcessClassClaim(<aws authority>, "package-hook")`;
  - `canary-connect` → `network-flow` to a `network/destination`.
- `pkg/graph/graph.go:394-406`: add `package-hook` to `processClasses`. This is a central change but needs no migration.
- **Coverage label:** `ecs-demo-harness`. Following the brief, this telemetry is labelled as coming from the application, not from a sensor.
- **Tests:**
  - normalizer table tests;
  - SQS poller tests with a fake SQS client (`subscription_test.go` style): delete only after successful ingest, malformed messages, and back-pressure when `Ingest` fails;
  - a rollup test confirming that `task executes process/class package-hook` is created (`pkg/telemetry/rollup.go:553-584`).

### Phase 4: Deterministic posture detector and findings that carry a proposal (detection)

**Goal:** while the `coding-agent` service runs untrusted code without isolation, the real AgentShield UI shows a finding for it with a proposed fix. The finding goes away by itself once the service is isolated.

**Done** ([phase-4-verify.md](ecs-nitro-sandboxes-case1/phase-4-verify.md)). The live Findings page shows the finding with the `workload.require-isolation` proposal and the AWS advisory guidance; it is invalidated after isolation and comes back after a reset. Where the build differs from the steps below:
- the condition key is the rule and the service, without the task-definition ARN. The live run showed that keying on the ARN replaced the finding mid-rollout, as soon as the service pointed at the new revision;
- the key is carried in the finding's signal ID (`signal:posture:<key>`), and the finding ID also covers the revision where it was first recorded. `PutFinding` rejects new content under an existing ID, and a proposal must carry its finding's revision, so one ID can't be re-recorded at later revisions;
- deterministic detection now runs independently of model features. Detection itself never calls a model;
- the finding summary is one line; the reasons stay in the detector output.

Use a built-in Go posture check rather than a CEL rule:

- an activated ruleset replaces the whole active set, so a shipped CEL rule would be wiped;
- CEL resource events fire only on change;
- CEL cannot see relationships or telemetry.

**What the existing code does that this phase has to work around** (read on 24 Nov 2026):

- Detection is diff-based and runs only when there is a previous snapshot (`pkg/reasoning/service.go`, `detectWindow`). The first window after startup is a baseline with no detection, so a service that is already `SHARED` when AgentShield starts would never be flagged.
- A rule finding's ID includes the graph revision (`pkg/reasoning/rule_findings.go`), so every poll that changes the graph would create another finding for the same problem.
- Rule findings carry no proposals and are never invalidated (`InvalidateFindings` in `pkg/state/findings.go` skips `origin = 'detection_rule'`).
- `PutFinding` is idempotent (`ON CONFLICT (finding_id) DO NOTHING`), and the remediation executor checks the target against the current graph, not the finding's revision (`requireCurrentTarget` in `pkg/remediation/provider.go`). So a finding can stay active across many graph revisions and still be remediated.

**Changes:**

- `pkg/detector/posture.go` (new): `DetectPosture(snapshot)` is a pure function of the **current** snapshot. For each `aws/ecs-service`:
  - **Condition:** `agentshield/classification/untrusted-code == "true"`, **and** either its configured mode (`aws/ecs-configured-isolation-mode`) is `SHARED` or a task it `instantiates` runs `SHARED` (`aws/ecs-isolation-mode`). So the finding stays while a rollout to isolation is still running old tasks, and a `SHARED` service scaled to zero is still flagged.
  - **Risk:** medium. When Phase 3 evidence exists, it rises to high for an observed `package-hook` execution or a `canary-connect` flow, and one level further for confirmed co-residency with a `sensitive-data` task through `runs-on`.
  - **Reasons:** say what was observed and where it came from, for example "classified untrusted-code (tag)", "configured isolationMode SHARED (task definition)", "running isolationMode SHARED (DescribeTasks)".
  - **Anchors:** the service, its `SHARED` tasks and their hosts.
  - **Rule ID:** `builtin/ecs-untrusted-code-shared-isolation`, revision `1`.
- **One finding per occurrence, not per poll:** the condition is keyed by the rule and the service. While it holds, repeated polls keep the same finding, including mid-rollout when the service already points at a new task definition. Once it clears, the finding is invalidated; if it comes back (for example after a demo reset), that's a new finding.
- **Evaluate every window, including the baseline:** compute posture findings from the window's checkpoint snapshot in the reasoning service, whether or not there is a previous snapshot, and carry them on `Evaluation`. They don't depend on `--agentic-investigation`.
- **Reconcile in the finding sink** (`pkg/reasoning/finding_sink.go`): record each current posture finding, then invalidate active findings of this rule whose IDs are no longer in the current set. This needs a new store method, for example `InvalidateRuleFindingsExcept(ruleID, keepIDs, …)`. Other rule findings stay as they are: they record that a rule matched and are never invalidated.
- **Proposal on the finding:** intent `workload.require-isolation`, target the **service** (kind `aws/ecs-service`, its identity claim from the graph). Supporting and evidence IDs are the IDs of the graph facts the check used, which satisfies the subset rule in `remediation.Proposal.Validate`.
- `plugins/aws/remediation.go`: change the advisory action's target kind from `aws/ecs-task` to `aws/ecs-service`, so the proposal finds its provider. At the end of this phase the UI shows the finding, the proposal and an **advisory** plan. Phase 5 makes it executable.
- Keep the imported diff-based `detectIsolationNeeds` as it is. It feeds the optional model investigation and the live checker; the posture check is separate.
- **Tests:**
  - snapshot-based table tests in `pkg/detector`: untagged, `ISOLATED_SANDBOX`, `SHARED`, configured isolated with a `SHARED` task still running, and `SHARED` with no tasks;
  - reasoning tests: a baseline window produces the finding; a second window with unrelated churn keeps the same finding ID; a window where the service is isolated invalidates it; `state.Finding.Validate` passes with the proposal attached;
  - a store test (Postgres) for the new invalidation method.
- **Verify:** with the demo in `SHARED`, start AgentShield. The Findings page on 8088 shows one finding for `coding-agent` with the proposal and the advisory plan. Run `demo.sh isolate`: the finding is invalidated within one poll after the rollout. Run `demo.sh reset`: a new finding appears.

### Phase 5: ECS isolation remediation provider (remediation)

**Goal:** from the Phase 4 finding in the real UI, Prepare shows the exact task-definition change, Approve makes AgentShield register the new revision and roll the service, and Verify confirms the new task reports `ISOLATED_SANDBOX`. The finding then goes away. This replaces the `nitro-capacity isolate` helper in the demo.

**Done** ([phase-5-verify.md](ecs-nitro-sandboxes-case1/phase-5-verify.md)). Approved three times from the live UI: AgentShield registered the isolated revision, rolled the service (157–177 s), verified it, and the finding was invalidated. Where the build differs from the steps below:
- one AWS profile for reading and writing. IAM, target authority checks, preflight, exact-plan approval, verification and rollback form the write boundary. The scoped remediation principal moves to Phase 6;
- the approve handler extends its response write deadline past the server's 30-second `WriteTimeout`, as well as the execution timeout;
- a small UI change: starting a remediation pins the finding, and an invalidated finding keeps its remediation mounted, so the approval's result stays on screen after the posture finding is invalidated mid-rollout.

- `plugins/aws/remediation.go` (imported, advisory only): the AWS plugin already implements `discovery.RemediationProvider`, and `NewManager` registers it automatically (`pkg/discovery/runtime.go:620-645`). Turn it from `ModeAdvisoryOnly` into an executable provider.
- **Action:** `ecs-nitro-isolated-sandbox/v1`, intent `workload.require-isolation`, AWS scheme, target kind `aws/ecs-service` (changed from the imported `aws/ecs-task` in Phase 4, because the fix changes the service's task definition).
- **`Plan`:** read the service and its current task definition.
  - The desired state is a copy of the registrable fields (`containerDefinitions`, cpu/memory, roles, `networkMode`, volumes, placement, `runtimePlatform`, `requiresCompatibilities`, tags) with `trustedExecutionConfiguration.isolationMode=ISOLATED_SANDBOX` set.
  - Drop the read-only fields `DescribeTaskDefinition` returns (`taskDefinitionArn`, `revision`, `status`, `requiresAttributes`, `compatibilities`, `registeredAt`, `registeredBy`). Build the copy from an allowlist of registrable fields rather than a denylist.
  - `ISOLATED_SANDBOX` needs no attestation policy (only `CONFIDENTIAL_SANDBOX` does), so no genpolicy step is required.
  - `DesiredSHA256` is computed over the canonical desired JSON.
- **`Prepare`** (read-only checks):
  - `networkMode == awsvpc`;
  - the service's capacity provider is Managed Instances with Nitro enabled (`DescribeCapacityProviders`);
  - no deployment is already in progress;
  - `Current` and `Prepared` are canonical JSON of the controlled fields (old ARN and mode; new mode, plus a field-level diff), within the limits of 64 KiB per value and 256 KiB total.

  The approval dialog already renders these as JSON (`ui/src/components/Remediation.tsx:106-110`), so the operator sees the exact change.
- **`Execute`:**
  1. Re-check for drift: the service still points at the same task definition.
  2. `RegisterTaskDefinition`.
  3. `UpdateService(taskDefinition=new)`.
  4. Wait until the **PRIMARY** deployment's `rolloutState=COMPLETED`, every task in `ListTasks(serviceName)` has the new task-definition ARN, and each one reports `trustedExecutionSummary.isolationMode=ISOLATED_SANDBOX`. Never rely on the "has reached a steady state" service event: the other POC saw that event come from the *previous* deployment while the old task still served traffic.
  5. On failure or timeout, use a detached context to run `UpdateService` back to the old revision and deregister the new one (same pattern as `plugins/kubernetes/pod_remediation.go:137-144`).

  The original task is drained by the service rollout, not converted in place.
- **`Verify`:** re-read the service and tasks and report `Satisfied` only when the primary deployment uses the new revision and every running task is `ISOLATED_SANDBOX`.
- **Timeouts:** an ECS rollout takes longer than the 2-minute API cap (176 s measured in Phase 0, 166–187 s in later runs). Add an optional `ExecutionTimeout` to the remediation `Descriptor`, and have `pkg/api/remediations.go:116,154` use the larger of 2 minutes and the provider's value. ECS sets 10 minutes, matching the deployment circuit breaker. The API runs Execute inside the approval request, so check that the UI keeps waiting for 3–4 minutes and shows progress. If it can't, run the rollout wait in the background and let Verify poll.
- **Rollback outside Execute** (an operator-approved return to an earlier revision): document it as a manual or CLI step for the demo. A first-class Rollback method on `Provider` waits for the upstream phase.
- **IAM:** for the POC, AgentShield makes the change with the same SSO profile it reads with (`<your-profile>`). The scoped principals move to Phase 6: a separate remediation principal (a second AWS profile, `--aws-remediation-profile`) with:
  - `ecs:RegisterTaskDefinition`, `ecs:DeregisterTaskDefinition` and the Describe calls;
  - `ecs:UpdateService`, restricted to services in the demo cluster ARN;
  - `iam:PassRole`, limited to the demo task role and execution role.

  Inventory credentials then stay read-only. This matters more because the account is shared.
- **Tests:** a fake `ECSAPI` in the style of `plugins/istio/remediation_test.go` covering:
  - the happy path;
  - drift between Prepare and Execute;
  - a rollout that never completes, which triggers rollback;
  - a task that starts `SHARED`, which triggers rollback;
  - a stale "steady state" event from the previous deployment while an old-revision task is still listed, which must not count as done;
  - a copied task definition containing the read-only fields, which must not reach `RegisterTaskDefinition`;
  - Verify after a later revert.

  Extend the API test (`pkg/api/server_test.go` around `:878`) for the longer timeout.
- **Verify:** with the demo in `SHARED`, open the finding on 8088, Prepare, review the change and Approve. AWS shows a new revision with `ISOLATED_SANDBOX` and the task replaced on the same host; Verify reports satisfied; the finding is invalidated. `demo.sh reset` then brings the finding back.

### Phase 6: Demo infrastructure, harness and rehearsal (demo lead + AWS)

**Do first, right after Phase 5:**

- **Demo trigger.** The simplest version already works: `demo.sh reset` puts the service in `SHARED`, and AgentShield raises the finding. A stronger version is a `demo.sh` command that deploys a **new** service tagged `untrusted-code` in `SHARED` during the demo, so the audience watches AgentShield discover it and raise the finding. Its counterpart removes it again.
- **Rewrite `examples/ecs-nitro-demo/DEMO.md`** for the real AgentShield only: baseline, trigger, finding, prepare, approve, verify, reset. Drop the playground part and the `isolate` helper step.

The rest of this phase can follow if time allows.

- `examples/ecs-nitro-demo/terraform/` (extends the Phase 0 module; the Nitro capacity provider comes from the Phase 0 Go helper) for:
  - the VPC and the cluster;
  - service `coding-agent`, tagged `agentshield.dev/trust=untrusted-code` (mapped to `untrusted-code` by the demo `classifiers.yaml`), starting in `SHARED` mode. A `SHARED` task definition doesn't need the new field, so Terraform can own it. The service needs:
    - `lifecycle { ignore_changes = [task_definition] }`, so the next `terraform apply` doesn't revert AgentShield's remediation;
    - `propagate_tags = "SERVICE"` (or `TASK_DEFINITION`), so the trust tag reaches the tasks;
    - `deployment_minimum_healthy_percent = 0` and `deployment_maximum_percent = 100`, so a rollout never needs spare capacity;
  - service `canary-api`, tagged `agentshield.dev/sensitivity=high` (mapped to `sensitive-data`), with the same tag propagation. The other POC saw mixed-mode tasks share a host with no placement constraint. Try that first, add a constraint only if needed, and have preflight check co-residency every run;
  - security groups that block the canary by default, because a blocked attempt is still evidence;
  - the AgentShield inventory and remediation principals, scoped as described in the guardrails;
  - an EventBridge rule → SQS queue for CloudTrail;
  - the `agentshield-ecs-runtime-events` SQS queue.
- **Coding-agent image:** an endpoint that "analyses" a seeded repository by running `npm install`. The repository's `postinstall` hook:
  1. reads `ECS_CONTAINER_METADATA_URI_V4` to get the task ARN;
  2. records its process ancestry;
  3. records the sandbox evidence from inside the task: `/dev/nsm` present or not, the kernel release, and the visible vCPU count;
  4. tries to reach the canary;
  5. sends both events to the runtime-events SQS queue with a fresh run ID, using the task-role credentials. These work through the default container-credentials provider in both modes.

  The hook is harmless: no escape, no exfiltration.
- **What the demo claims, and what it must not claim** (from the other POC's observations):
  - The `SHARED` risk is the shared host kernel and container runtime next to `canary-api`. It is **not** IMDS credential theft: even `SHARED` tasks on Managed Instances can't reach instance IMDS.
  - The blocked canary connection comes from **security groups**. Nitro isolation doesn't change network reachability; a `SHARED` task reached a sandbox over TCP when the SG allowed it. The runbook says so explicitly.
  - `ISOLATED_SANDBOX` protects tasks **from each other**: the untrusted code gets its own Nitro-isolated VM and no longer shares a kernel with `canary-api`. It does **not** keep the host or operator out of the task's memory. That is `CONFIDENTIAL_SANDBOX` (Case 2), so don't reuse the earlier POC's "host can't read memory" wording.
  - After remediation the task may still run on the **same host**. Isolation adds a Nitro boundary; it doesn't move the task. Showing the same `containerInstanceArn` before and after makes that point.
  - The task's stdout still leaves through `awslogs`. The hook logs nothing sensitive.
- **Cost:** sandboxes pack at about 2 vCPUs per 4-vCPU `.xlarge`, so expect 2–3 instances plus NAT while the demo runs. The runbook includes a "scale to zero between rehearsals" step: set `desiredCount=0` on both services and let the capacity provider scale in.
- **Run-of-show script** (`examples/ecs-nitro-demo/RUNBOOK.md`), following brief §7 stages 0–4:

  | Stage | What happens |
  |---|---|
  | Baseline | inventory shown |
  | Trigger | finding appears or escalates |
  | Investigate | graph path |
  | Fix | approve the diff |
  | Prove | re-run the hook with a new run ID; `DescribeTasks` shows `ISOLATED_SANDBOX`; finding invalidated; the hook still runs (sandboxed) |

  The runbook also covers preflight checks (capacity, quotas, region), reset to `SHARED`, recovery from failure, and teardown.
- **Verify:** two full dry-run rehearsals from a clean deployment, with timings recorded.

### Phase 7 (later): upstream hardening

- Optionally run AgentShield inside the account on a private EC2 instance with no public IP. Reach the UI through SSM Session Manager port forwarding (`aws ssm start-session --document-name AWS-StartPortForwardingSession`). The API keeps its loopback binding, which the remediation executor requires, so the UI is never exposed.
- Immutable keys or generation handling for name-based ECS identities.
- A first-class `Rollback` on `Provider`.
- A posture flag on findings through a migration instead of the rule-ID prefix.
- `system_prompt.txt` vocabulary for `workload.require-isolation`. The intent is already in the model's response schema (`pkg/reasoning/model.go`).
- Attributing ENI flow logs to tasks by generalising `workloadControllersByPod` (`pkg/detector/events.go:313`) and `WorkloadBehaviorFor` (`pkg/state/resource_authoring.go:144`).
- An ECS branch in the Falco mapper (`plugins/falco/alert.go:75-78`) using the `com.amazonaws.ecs.task-arn` container label.
- Docs on agent-shield.dev.
- Splitting the fork branch into upstream PRs: classifiers → inventory → telemetry → posture → remediation. Credit Keith on the classifier and inventory PRs, which start from his code.

## Critical files

- `plugins/aws/{adapter,ecs,model,project,plugin,flags,subscription,remediation}.go`, plus new file `runtime_events.go`
- `pkg/classification/` (imported CEL classifiers)
- `pkg/detector/builtin.go`, plus new file `pkg/detector/posture.go`
- `pkg/reasoning/{service,finding_sink,rule_findings}.go`, `pkg/state/findings.go`
- `pkg/remediation/{types,provider}.go`, `pkg/api/remediations.go`
- `pkg/graph/graph.go` (process classes)
- `cmd/agentshield/main.go` and `main_test.go`
- `ui/src/lib/model.ts` (display labels only)
- `examples/ecs-nitro-demo/` (new): Terraform, the Go helper `cmd/nitro-capacity/` for the parts Terraform can't express, `demo.sh` and `DEMO.md`

## Verification (end to end)

Everything runs against the real AgentShield (`demo.sh up`) and the live demo cluster.

1. `make test` (or `go test ./...`) passes after each phase, and `make ui-lint ui-test ui` after any UI change.
2. The `coding-agent` service appears with isolation mode `SHARED` and the `untrusted-code` classification, and the Findings page shows the posture finding with its proposal.
3. Prepare shows the task-definition change, and Approve registers revision N+1 and rolls the service.
4. `aws ecs describe-tasks` (AWS CLI 2.39.7 or later) shows `trustedExecutionSummary.isolationMode=ISOLATED_SANDBOX`, and the provider's Verify reports satisfied.
5. The finding is invalidated, and the egress and IAM behaviour is unchanged.
6. Inject a fault by pointing at a capacity provider without Nitro: Prepare fails cleanly. Separately, force a rollout timeout: Execute rolls back to revision N.
7. With Phase 3: running the hook produces a `package-hook` execution edge and raises the finding to high risk; running it again after remediation still executes inside the sandbox, and its event reports `/dev/nsm` present and the guest kernel.

## Open items to settle in Phase 0

- ~~Exact ECS SDK field names and version~~: answered. `service/ecs` v1.105.0+, field names in Phase 0.
- ~~Host instance ID~~: answered. `DescribeContainerInstances` returns `ec2InstanceId`.
- ~~Rollout time~~: answered. 176 s to `COMPLETED`.
- ~~Quotas~~: answered. 1,152 On-Demand standard vCPUs.
- ~~IAM~~: answered. The SSO role can create and pass the roles.
- ECS service versus `RunTask`. The plan assumes a **service**, as the brief recommends, so the rollout is visible.
