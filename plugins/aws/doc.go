// Package aws is a regional AWS source plugin for EC2 instances, elastic
// network interfaces, security groups, and ECS clusters, services,
// capacity providers, task definitions and tasks, with optional VPC Flow Log
// ingestion from Amazon Data Firehose.
//
// # Source and collections
//
// The plugin polls EC2 and ECS Describe APIs with full pagination at startup,
// every poll interval, and immediately when an optional SQS subscriber reports
// a matching CloudTrail change. EC2 reads include service-managed resources, so
// ECS Managed Instances hosts and their trunk interfaces are inventoried. Polling, not the event stream, is authoritative:
// events only trigger a current-state read, so duplicates and reordering are
// harmless. Each object is content-digested so retries keep stable event IDs,
// and the plugin publishes the aws/ec2/<region>/network-interfaces, instances,
// security-groups collections and aws/ecs/<region>/clusters, services,
// task-definitions, capacity-providers and tasks. ECS discovery reads every
// cluster in the region. Task
// observations include the running Nitro Sandbox isolation mode (SHARED when a
// Managed Instances task reports none) and attestation-policy status; task
// definitions carry the configured mode. A task that stops between list and
// describe is omitted rather than failing the poll. Task definition revisions
// are immutable and are described once.
//
// # Credentials
//
// The host uses the AWS SDK default credential chain. For AgentShield running
// outside AWS, use IAM Roles Anywhere with aws_signing_helper through the
// shared-config credential_process provider so the SDK receives renewable
// temporary credentials. Protect the X.509 private key and shared config as
// secrets and grant the role only the discovery permissions AgentShield needs.
// See https://docs.aws.amazon.com/sdkref/latest/guide/access-rolesanywhere.html.
//
// # Identity
//
// Resources use the aws.amazon.com/v1 Resource scheme. The authority is each
// resource's 12-digit owner account, not the caller account, so shared-VPC
// resources owned by another account keep their owner's identity. Immutable
// keys are <partition>/<service>/<region>/<type>/<id>. EC2 keys are lowercase.
// ECS keys keep their case and escape the <id>, so a service keyed by
// <cluster>/<service> becomes cluster%2Fservice. The source ID
// aws/<partition>/<caller-account>/<region> identifies the observer only.
// [Plugin.ResolveIdentityReference] turns a Kubernetes Node's aws:// provider
// ID into an instance claim so Kubernetes can assert Node backed-by instance.
//
// # Graph output and failure behavior
//
// The "inventory" contribution asserts instances, network interfaces, security
// groups, ECS clusters, capacity providers, services and tasks; network
// interface governed-by security group; ECS cluster contains service and its
// own capacity providers; ECS service instantiates task; ECS task backed-by
// network interface and runs-on its host instance; and network interface
// exposes network destination for its current addresses, with an
// aws-security-group-rules facet carrying typed security semantics. Task
// definitions are not graph resources: their configured isolation mode and
// task role are projected onto the services and tasks that use them. Nitro isolation remains provider-native because the
// graph security vocabulary has no workload-isolation or attestation domain.
// Each ECS service and task also publishes a bounded resource-rule authoring
// context with its capacity provider, launch type, running and configured
// isolation modes, attestation status, and AgentShield classifications. Raw AWS
// tags and task payloads are excluded.
// An initial API failure prevents readiness. After a coherent publication, a failed poll
// republishes the last coherent input once with degraded health; recovery
// restores healthy status.
//
// # Telemetry
//
// [Plugin.FirehoseHandler] authenticates Firehose HTTP endpoint deliveries for
// one stream and access key and decodes VPC Flow Log records with
// [NormalizeVPCFlowLog]. It acknowledges a delivery only after every event is
// accepted into the shared pipeline's bounded queue. A full queue blocks the
// delivery as backpressure, and a delivery abandoned while blocked returns 503
// so Firehose retries. Raw events reach the sink before any graph rollup.
//
// # Remediation
//
// The plugin offers one remediation action, ecs-nitro-isolated-sandbox/v1, for
// intent workload.require-isolation on an aws/ecs-service. It is executable
// only when the host passes an [ECSRemediationAPI]; otherwise it is advisory.
// Prepare checks, without writing, that the service has no rollout in
// progress, uses awsvpc networking and a Managed Instances capacity provider
// with Nitro enabled, and still uses the planned task definition. Execute
// re-checks that, registers a copy of the task definition built from an
// allowlist of registrable fields with isolation mode ISOLATED_SANDBOX,
// updates the service, and waits until the primary deployment completes and
// every running task reports ISOLATED_SANDBOX. A failed or timed-out rollout
// leaves the registered revision and observed service state intact for graph
// discovery and operator recovery. The action declares a 10-minute execution
// timeout, because a rollout takes about three minutes.
//
// See https://agent-shield.dev/docs/plugins/aws/.
package aws
