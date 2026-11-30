# ECS Nitro vertical demo

This demo starts with an untrusted ECS service already protected by Nitro isolation. AgentShield
discovers that workload, a model proposes a CEL rule and provider-neutral remediation intent, and an
operator reviews and activates the rule. An explicit command then regresses the service to shared
execution so the normal ECS graph update produces a finding. The operator previews and applies the
AWS remediation in the UI.

The AWS environment costs money while it exists. It includes a NAT gateway and an ECS Managed
Instances host. The defaults use `us-west-2` and the cluster name `agentshield-demo`; pass matching
Terraform variables if you change either value.

## 1. Create the AWS environment

Confirm the SDK identity, create the foundation and capacity provider, then create the service:

```bash
export AWS_PROFILE=<profile>
export AWS_PAGER=""
aws sts get-caller-identity

terraform -chdir=examples/ecs-nitro-demo/terraform init
terraform -chdir=examples/ecs-nitro-demo/terraform apply -var 'owner=<name>'

go run ./examples/ecs-nitro-demo/cmd/nitro-capacity \
  create-capacity-provider \
  --terraform-dir examples/ecs-nitro-demo/terraform

terraform -chdir=examples/ecs-nitro-demo/terraform apply \
  -var 'owner=<name>' \
  -var 'enable_services=true'
```

Terraform creates the task definition in `SHARED` mode because the pinned provider does not expose
the trusted execution configuration. Make the demo's initial protected state explicit:

```bash
go run ./examples/ecs-nitro-demo/cmd/nitro-capacity \
  set-service-isolation \
  --terraform-dir examples/ecs-nitro-demo/terraform \
  --mode ISOLATED_SANDBOX
```

The command registers one task-definition revision, updates `coding-agent`, and returns only after
all running tasks report `ISOLATED_SANDBOX`.

## 2. Start AgentShield

Start PostgreSQL, build the embedded UI, and configure an OpenAI-compatible model endpoint. The
resource-rule authoring worker is enabled by default. The zero stabilization window makes the demo
draft immediately; omit it if you want to use **Author now** from the UI instead.

```bash
export POSTGRES_PASSWORD=development-only-password
export AGENTSHIELD_DATABASE_URL="postgres://agentshield:${POSTGRES_PASSWORD}@127.0.0.1:5432/agentshield?sslmode=disable"
make postgres-up
make ui

export AGENTSHIELD_MODEL_ENDPOINT=https://api.openai.com
export OPENAI_API_KEY=<key>

go run ./cmd/agentshield \
  --config=examples/ecs-nitro-demo/agentshield.yaml \
  --listen=127.0.0.1:8088 \
  --resource-rule-stabilization-window=0
```

Edit `agentshield.yaml` if you changed the Terraform region.

Agentic investigation remains disabled. Only resource-rule authoring calls the model; approved CEL
rules run deterministically.

Open <http://127.0.0.1:8088>. Under **Rules**, open the current draft for the `coding-agent` ECS
service. The useful proposal has all of these properties:

- selector `resource:aws/ecs-service`;
- CEL that detects a missing configured isolation mode or a mode outside `ISOLATED_SANDBOX` and
  `CONFIDENTIAL_SANDBOX` for this classified service;
- remediation intent `workload.require-isolation`.

The exact rationale and CEL formatting are model-authored. Regenerate the draft if it omits the
security condition or intent. The approval dialog shows both the expression and intent; select that
rule and approve it. Wait for that rule to show as `active` under **Loaded rules** before changing
the service. No finding should be active while the service remains isolated.

## 3. Regress the service to shared execution

In another terminal, make the unsafe transition explicit:

```bash
go run ./examples/ecs-nitro-demo/cmd/nitro-capacity \
  set-service-isolation \
  --terraform-dir examples/ecs-nitro-demo/terraform \
  --mode SHARED
```

The next authoritative ECS publication changes the service's resource context. That ordinary graph
change evaluates the approved rule and produces the finding; the demo does not replay a newly
approved rule against an unchanged graph.

Check the result independently of the UI:

```bash
curl -fsS 'http://127.0.0.1:8088/api/v1/findings?status=active' |
  jq '.findings[] | {summary,detectionRuleId,affectedEntityIds,remediations}'
```

The finding should target `coding-agent` and contain one `workload.require-isolation` remediation.

## 4. Preview and apply the remediation

Wait for the command above to finish the `SHARED` rollout. Open the finding, click **Preview change**, then
choose **Approve and apply**. AgentShield rechecks
the current ECS service and task definition, registers an `ISOLATED_SANDBOX` revision, updates the
service, waits for replacement tasks, and verifies their reported isolation. Provider mechanics are
not model-authored: the approved rule supplies the desired outcome, and the AWS plugin supplies the
plan and executor.

Verify the result directly in AWS:

```bash
CLUSTER=$(terraform -chdir=examples/ecs-nitro-demo/terraform output -raw cluster)
AWS_REGION=$(terraform -chdir=examples/ecs-nitro-demo/terraform output -raw region)
TASKS=$(aws ecs list-tasks \
  --region "$AWS_REGION" \
  --cluster "$CLUSTER" \
  --service-name coding-agent \
  --query 'taskArns' \
  --output text)

if [ -n "$TASKS" ] && [ "$TASKS" != None ]; then
  aws ecs describe-tasks \
    --region "$AWS_REGION" \
    --cluster "$CLUSTER" \
    --tasks $TASKS \
    --query 'tasks[].trustedExecutionSummary'
else
  echo 'The demo task is still rolling out.' >&2
fi
```

The expected isolation mode is `ISOLATED_SANDBOX`. The following ECS publication changes the
resource context again, so the finding is invalidated through the normal graph change path.

## 5. Clean up

```bash
terraform -chdir=examples/ecs-nitro-demo/terraform apply \
  -var 'owner=<name>' \
  -var 'enable_services=false'

go run ./examples/ecs-nitro-demo/cmd/nitro-capacity \
  delete-capacity-provider \
  --terraform-dir examples/ecs-nitro-demo/terraform

terraform -chdir=examples/ecs-nitro-demo/terraform destroy -var 'owner=<name>'
make postgres-down
```

Terraform state and local variable files are ignored. No demo command deletes AgentShield's
database automatically.
