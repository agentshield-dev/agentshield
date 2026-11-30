# Present the ECS Nitro demo

Allow 3–4 minutes of narration, plus ECS rollout time. The demo starts with `coding-agent` running
in `ISOLATED_SANDBOX`. You’ll show the approved rule, change that service to `SHARED`, and use
AgentShield to restore isolation.

## Off camera

Use the dedicated demo ECS service and verify the expected AWS account privately. If you need to
provision the demo, follow the [setup and teardown runbook](README.md). With an existing service,
resume from its current state.

```bash
TF_DIR=examples/ecs-nitro-demo/terraform
export AWS_PAGER=""
AWS_REGION=$(terraform -chdir="$TF_DIR" output -raw region)
export AWS_REGION
CLUSTER=$(terraform -chdir="$TF_DIR" output -raw cluster)
aws sts get-caller-identity --region "$AWS_REGION"

aws ecs describe-services --region "$AWS_REGION" \
  --cluster "$CLUSTER" --services coding-agent --include TAGS \
  --query 'services[0].{status:status,desired:desiredCount,running:runningCount,rollout:deployments[?status==`PRIMARY`]|[0].rolloutState,demoTag:tags[?key==`agentshield-demo`]|[0].value,trust:tags[?key==`agentshield.dev/trust`]|[0].value}'
```

Expect `ACTIVE`, one desired and running task, a `COMPLETED` rollout, `ecs-nitro-case1`, and
`untrusted-code`. Use the task check at the end of this script to confirm `ISOLATED_SANDBOX`. If the
demo task is already shared, use the isolation setup command in the runbook to restore it and wait
for the rollout before starting.

Open <http://127.0.0.1:8088> with the current demo service selected. If AgentShield isn’t running,
start it using [the runbook](README.md#2-start-agentshield) with the same AWS credentials, the
existing PostgreSQL URL, and the demo configuration. Keep the server running through both rollouts.
In **Rules → Loaded rules**, verify the `coding-agent` ECS service rule is `active`. In **Findings**,
confirm the service has no active isolation finding. An existing approved rule is suitable for the
take. For a fresh authoring segment, prepare a disposable demo database with no existing rule,
start AgentShield while the service is isolated, and review the first draft before recording. Keep
your existing database for replaying the approved rule.

Record only the demo window and a terminal with narrow output. The Prepared change panel and action
dropdown contain AWS identifiers. Review and redact those frames before sharing, and keep STS
output, raw API responses, logs, and model credentials off camera.

## 1. Show discovery and the approved rule

**Show** `coding-agent` in the graph, then its draft under **Rules → Drafts** or the active rule under
**Loaded rules**. Point out the service’s configured isolation, human-readable rule title, CEL
condition, and **Require workload isolation** intent. For a new draft, approve only the relevant
`resource:aws/ecs-service` rule. Wait until the selected rule is `active` in **Loaded rules**.

**Say** “Here’s the ECS service we’re tracking. Our classifier reads the AWS trust tag and identifies
it as an untrusted workload. The model uses that context to propose a rule for this service. The rule
requires a qualifying configured isolation mode and proposes workload isolation on a match. Only
approved rules can create findings.”

## 2. Introduce the regression and show the finding

**Run** this from the repository root in the same terminal as the preflight.

```bash
go run ./examples/ecs-nitro-demo/cmd/nitro-capacity set-service-isolation \
  --terraform-dir "$TF_DIR" --service coding-agent --mode SHARED
```

**Say** “I’m changing this disposable demo service to shared execution. ECS replaces its task.
AgentShield sees the updated configuration on its next inventory pass, and the approved CEL rule
evaluates the change.”

**Show** the new active finding for `coding-agent` in **Findings**, including the matched rule and
configured `SHARED` posture. You can show the finding while the command is waiting, then cut the
rollout wait. Let the command finish before clicking **Preview change**. If the rollout fails, check the
service before advancing and restore `ISOLATED_SANDBOX` with the setup command once it is safe.

## 3. Apply and show the result

**Show** the AWS candidate for **Require workload isolation**, click **Preview change**, and review the
`SHARED` → `ISOLATED_SANDBOX` change. Click **Approve and apply** once. The dialog closes and the UI
reports the result when AWS verification completes. Let the ECS rollout and AgentShield discovery
finish before the final shot.

**Say** “The model proposed the security outcome. The AWS plugin prepared the exact task-definition
and service change, and I approved it. ECS replaces the task, then AgentShield observes the corrected
posture. The active finding clears and its historical record remains.”

**Verify** the running task independently without printing its ARN. The fixture runs one task.

```bash
TASK_ARN=$(aws ecs list-tasks --region "$AWS_REGION" --cluster "$CLUSTER" \
  --service-name coding-agent --desired-status RUNNING \
  --query 'taskArns[0]' --output text)
if [ -n "$TASK_ARN" ] && [ "$TASK_ARN" != None ]; then
  aws ecs describe-tasks --region "$AWS_REGION" --cluster "$CLUSTER" \
    --tasks "$TASK_ARN" \
    --query 'tasks[].{status:lastStatus,isolation:trustedExecutionSummary.isolationMode}'
else
  echo 'The demo task is still rolling out.' >&2
fi
```

End on `RUNNING` and `ISOLATED_SANDBOX`, with the finding visible under **Invalidated**. Leave the
service isolated for the next take. Follow the linked teardown after the final take if the demo
infrastructure is no longer needed.
