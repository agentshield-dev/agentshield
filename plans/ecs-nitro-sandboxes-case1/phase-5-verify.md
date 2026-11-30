# Phase 5 verification: AgentShield isolates the service itself

This is the historical Phase 5 verification record. Use the current
[setup runbook](../../examples/ecs-nitro-demo/README.md) and
[presenter script](../../examples/ecs-nitro-demo/DEMO.md) for a new live run; the `demo.sh` commands
below no longer exist.

Phase 5 turns the AWS remediation from advisory into executable. From the Phase 4 finding in the real UI, **Preview change** shows the exact change, **Approve and apply** makes AgentShield register an `ISOLATED_SANDBOX` revision and roll the service, and AgentShield verifies the result in AWS. The finding is invalidated by itself once the running task changes. No helper script is involved. Everything below was run on 24 Nov 2026 against the Phase 0 demo in `us-west-2`.

## What changed

| Area | Change |
|---|---|
| Provider (`plugins/aws/remediation.go`) | `ecs-nitro-isolated-sandbox/v1` on `aws/ecs-service` is **executable** when the host passes an ECS remediation client. Otherwise it stays advisory. |
| Plan | Reads the service; the plan digest covers the cluster, service and current task definition, so a later change to the service invalidates the plan. |
| Prepare (read-only) | Refuses when: the service has a rollout in progress; the task definition already sets `ISOLATED_SANDBOX`; network mode isn't `awsvpc`; a capacity provider the service uses (or the cluster default) isn't Managed Instances with Nitro enabled; the service changed task definition since the plan. Provider state shows the current task definition and mode, and the change to apply. |
| Execute | Re-checks the service, writing nothing if it changed. Registers a copy of the task definition built from an allowlist of registrable fields (tags kept) with `ISOLATED_SANDBOX`, updates the service, and waits until the **primary** deployment is `COMPLETED` and every running task runs the new revision in `ISOLATED_SANDBOX`. A stale steady state from the previous deployment, or an old-revision task still listed, doesn't count. On a failed rollout, a new task running another mode, or a timeout, it points the service back at the original revision and deregisters the new one, detached from the request. |
| Verify | Satisfied when the primary deployment uses the new revision and every running task reports `ISOLATED_SANDBOX`. |
| Timeout (`pkg/remediation`, `pkg/api`) | Actions can declare `ExecutionTimeout`; the ECS action declares 10 minutes. The approve handler uses the larger of 2 minutes and that, and extends the response's write deadline past the server's 30-second `WriteTimeout`. |
| Command | One ECS client serves discovery and the remediation. |
| UI | Starting a remediation pins the finding in the URL, and an invalidated finding keeps its remediation mounted. The posture finding is invalidated about a minute into the rollout, while the approval is still running; before this change, the finding left the Active list and the approval's result was never shown. |

### Deviations from the plan

- **One AWS profile.** The plan's separate remediation principal moved to Phase 6. For the POC, AgentShield writes with the same SSO profile it reads with; IAM, target authority checks, preflight, exact-plan approval, verification and rollback form the write boundary.
- **No `--aws-remediation-profile` flag** for the same reason.
- **UI change.** The plan expected no UI work. The live run showed the approval result disappearing when the finding was invalidated mid-rollout (see above).

## 1. Unit tests

```bash
go test ./plugins/aws/... ./pkg/remediation/... ./pkg/api/... ./cmd/agentshield/...
go test ./...
make ui-lint ui-test ui
GOTOOLCHAIN=go1.27.4 go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run ./pkg/... ./plugins/aws/... ./cmd/agentshield/... ./evals/...
```

**Expect:** all pass, and lint reports `0 issues`.

| Test | Checks |
|---|---|
| `TestNitroIsolationRequiresRemediationClient` | Executable with a client and the 10-minute timeout; advisory without a client; rejected without ECS discovery. |
| `TestNitroIsolationHappyPath` | Plan → Prepare (state shows revision 4, `SHARED`) → Execute registers revision 5 with `ISOLATED_SANDBOX`, family, tags, task role and containers kept → Verify satisfied. A later revert makes Verify unsatisfied. |
| `TestNitroIsolationRefusesDriftWithoutWriting` | The service changed after Prepare: Execute writes nothing, and Prepare rejects the old plan. |
| `TestNitroIsolationRollsBackAFailedRollout` | A rollout that never completes, a new task running `SHARED`, and a failed deployment each roll the service back to revision 4 and deregister revision 5. |
| `TestNitroIsolationDoesNotCountAStaleSteadyState` | A completed primary deployment with an old-revision task still listed isn't done. |
| `TestNitroIsolationPrepareChecks` | Rollout in progress, already isolated, bridge networking, no Nitro. |
| `TestExecutorReportsActionExecutionTimeout`, `TestRemediationApprovalUsesTheActionTimeout` | The declared timeout reaches the approve handler; a negative one is rejected. |
| `App.stories.tsx` "Approve remediation" | After approval and invalidation, the remediation still shows "Applied and verified." |

## 2. Live run: approve in the UI

With the demo in `SHARED`:

```bash
export AWS_PROFILE=<your-profile>
examples/ecs-nitro-demo/demo.sh up
```

Open <http://127.0.0.1:8088>, **Findings**. The posture finding offers the AWS action as executable:

![Finding with the executable AWS action](screenshots/phase-5-01-finding.jpg)

**Preview change** shows the current task definition and mode, and the change to apply:

![Review change](screenshots/phase-5-02-review-change.jpg)

**Approve and apply.** Observed:

| Time after approval | What happened |
|---|---|
| ~2 s | AgentShield registered the next revision with `ISOLATED_SANDBOX` and updated the service (`demo.sh status`: configured `ISOLATED_SANDBOX`, rollout `IN_PROGRESS`, task still `SHARED`) |
| ~60 s | the finding was invalidated (the `SHARED` task was gone); the finding stays open, marked historical, while the approval keeps running |
| 157–177 s (three runs) | `remediation executed` in the log, verification satisfied |

![Applied and verified](screenshots/phase-5-03-applied-verified.jpg)

Then:

```bash
examples/ecs-nitro-demo/demo.sh status
```

**Observed:** AWS and AgentShield both show the new revision, `configured=ISOLATED_SANDBOX`, `rollout=COMPLETED`, the task `running=ISOLATED_SANDBOX` on the **same host**, and the check prints `recommended=false` and `PASS`.

`demo.sh reset` returns the service to `SHARED` and a new finding appears, ready for the next run.

Screenshots: the AWS account ID (in the action's source and the task-definition ARN) and the host instance ID are blacked out.

## Pass/fail checklist

- [ ] Tests pass, UI checks pass, and lint reports `0 issues`.
- [ ] The finding's AWS action is executable when the host supplies the ECS remediation client.
- [ ] Preview shows the current revision and `SHARED`, and the change to `ISOLATED_SANDBOX`.
- [ ] After approval, AWS shows a new revision with `ISOLATED_SANDBOX`, the task replaced on the same host, and the remediation shows "Applied and verified."
- [ ] The finding is invalidated and stays open as historical.
- [ ] `demo.sh reset` brings the finding back.

## Not covered yet

- The scoped remediation principal and a separate profile (Phase 6).
- A live fault injection: the rollback paths are unit-tested only. Pointing at a capacity provider without Nitro, or forcing a timeout, is still to do live.
- Rollback after a successful execution is a manual step (`demo.sh reset`), as planned.
