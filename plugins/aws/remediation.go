package aws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	awsdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/agentshield-dev/agentshield/pkg/remediation"
)

const (
	nitroIsolationActionID = "ecs-nitro-isolated-sandbox/v1"
	// nitroIsolationTimeout bounds Execute and Verify. A SHARED to
	// ISOLATED_SANDBOX rollout took about three minutes in the demo account,
	// with about a minute and no task running.
	nitroIsolationTimeout = 10 * time.Minute
	// rollbackTimeout bounds the rollback that runs after a failed rollout,
	// detached from the caller's context.
	rollbackTimeout = 2 * time.Minute
	// isolationStateKey names the provider state entry for the service.
	isolationStateKey = "ecs-service"
	isolatedSandbox   = ecstypes.IsolationModeIsolatedSandbox
)

// ECSRemediationAPI is the ECS API the Nitro isolation remediation uses.
// *ecs.Client implements it.
type ECSRemediationAPI interface {
	DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error)
	DescribeTaskDefinition(context.Context, *ecs.DescribeTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error)
	DescribeCapacityProviders(context.Context, *ecs.DescribeCapacityProvidersInput, ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error)
	DescribeClusters(context.Context, *ecs.DescribeClustersInput, ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error)
	ListTasks(context.Context, *ecs.ListTasksInput, ...func(*ecs.Options)) (*ecs.ListTasksOutput, error)
	DescribeTasks(context.Context, *ecs.DescribeTasksInput, ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error)
	RegisterTaskDefinition(context.Context, *ecs.RegisterTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.RegisterTaskDefinitionOutput, error)
	DeregisterTaskDefinition(context.Context, *ecs.DeregisterTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DeregisterTaskDefinitionOutput, error)
	UpdateService(context.Context, *ecs.UpdateServiceInput, ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error)
}

// RemediationDescriptor offers the Nitro isolation action for ECS services.
// It is executable only with an ECS remediation client; otherwise it is advisory.
func (p *Plugin) RemediationDescriptor() remediation.Descriptor {
	if p.config.ECS == nil {
		return remediation.Descriptor{}
	}
	parts := strings.Split(p.config.SourceID, "/")
	if len(parts) != 4 {
		return remediation.Descriptor{}
	}
	action := remediation.Action{
		ID: nitroIsolationActionID, Intent: remediation.IntentWorkloadRequireIsolation, TargetKind: "aws/ecs-service",
		Scheme: resourceScheme, AuthorityID: parts[2], Mode: remediation.ModeAdvisoryOnly,
	}
	if p.executableIsolation() {
		action.Mode, action.ExecutionTimeout = remediation.ModeExecutable, nitroIsolationTimeout
	}
	return remediation.Descriptor{Actions: []remediation.Action{action}}
}

func (p *Plugin) executableIsolation() bool {
	return p.config.ECSRemediation != nil
}

// isolationTarget is the ECS service a proposal names.
type isolationTarget struct {
	cluster, service string
}

// target checks the proposal and action and returns the service it names.
func (p *Plugin) target(proposal remediation.Proposal, actionID string) (isolationTarget, error) {
	if actionID != nitroIsolationActionID {
		return isolationTarget{}, fmt.Errorf("unsupported AWS remediation action %q", actionID)
	}
	ineligible := func(reason string) error {
		return &remediation.IneligibleTargetError{ProviderID: PluginID, Reason: reason}
	}
	parts := strings.Split(p.config.SourceID, "/")
	if len(parts) != 4 || proposal.Intent != remediation.IntentWorkloadRequireIsolation || proposal.Target.Kind != "aws/ecs-service" || proposal.Target.Identity.Scheme != resourceScheme || proposal.Target.Identity.AuthorityID != parts[2] {
		return isolationTarget{}, ineligible("target is not an ECS service owned by this AWS source")
	}
	key := strings.Split(proposal.Target.Identity.ImmutableKey, "/")
	if len(key) != 5 || key[0] != p.config.Partition || key[1] != "ecs" || key[2] != p.config.Region || key[3] != "service" {
		return isolationTarget{}, ineligible("target is not an ECS service in this partition and region")
	}
	name, err := url.PathUnescape(key[4])
	if err != nil {
		return isolationTarget{}, ineligible("target service key is not escaped correctly")
	}
	cluster, service, found := strings.Cut(name, "/")
	if !found || cluster == "" || service == "" {
		return isolationTarget{}, ineligible("target service key does not name a cluster and service")
	}
	return isolationTarget{cluster: cluster, service: service}, nil
}

// Plan returns an executable plan when this plugin may change the service,
// and the advisory text otherwise. The executable plan's digest covers the
// service and the task definition it changes, so a later change to the
// service invalidates the plan.
func (p *Plugin) Plan(ctx context.Context, proposal remediation.Proposal, actionID string) (remediation.Plan, error) {
	target, err := p.target(proposal, actionID)
	if err != nil {
		return remediation.Plan{}, err
	}
	if !p.executableIsolation() {
		advisory := "Register a new revision of the service's task definition with trustedExecutionConfiguration.isolationMode set to ISOLATED_SANDBOX, update the service to that revision, and verify that the replacement tasks report ISOLATED_SANDBOX."
		return remediation.NewAdvisoryPlan(proposal, PluginID, p.config.SourceID, actionID, advisory)
	}
	service, err := p.describeIsolationService(ctx, target)
	if err != nil {
		return remediation.Plan{}, err
	}
	return remediation.NewPlan(proposal, PluginID, p.config.SourceID, actionID, isolationDigest(target, awsdk.ToString(service.TaskDefinition)))
}

func isolationDigest(target isolationTarget, taskDefinition string) string {
	digest := sha256.Sum256([]byte(strings.Join([]string{nitroIsolationActionID, target.cluster, target.service, taskDefinition, string(isolatedSandbox)}, "\x00")))
	return hex.EncodeToString(digest[:])
}

// isolationCurrent is what Prepare observed and Execute re-checks.
type isolationCurrent struct {
	Cluster        string `json:"cluster"`
	Service        string `json:"service"`
	TaskDefinition string `json:"taskDefinition"`
	IsolationMode  string `json:"isolationMode"`
	RunningCount   int32  `json:"runningCount"`
}

// isolationChange is the change Prepare validated, and after Execute, the
// revision it registered.
type isolationChange struct {
	Change         string `json:"change"`
	Family         string `json:"family"`
	IsolationMode  string `json:"isolationMode"`
	TaskDefinition string `json:"taskDefinition,omitempty"`
}

// Prepare checks, without writing, that the service can move to
// ISOLATED_SANDBOX: it is active, has no rollout in progress, still uses the
// planned task definition, runs on a Nitro-enabled Managed Instances capacity
// provider, and uses awsvpc networking.
func (p *Plugin) Prepare(ctx context.Context, proposal remediation.Proposal, plan remediation.Plan) (remediation.Preparation, error) {
	if plan.Mode == remediation.ModeAdvisoryOnly {
		return remediation.Preparation{}, &remediation.AdvisoryOnlyError{ProviderID: PluginID, Operation: "prepare"}
	}
	target, err := p.target(proposal, plan.ActionID)
	if err != nil {
		return remediation.Preparation{}, err
	}
	service, err := p.describeIsolationService(ctx, target)
	if err != nil {
		return remediation.Preparation{}, err
	}
	current := awsdk.ToString(service.TaskDefinition)
	if isolationDigest(target, current) != plan.DesiredSHA256 {
		return remediation.Preparation{}, errors.New("the service changed task definition since the plan was made; plan again")
	}
	if err := rolloutSettled(service); err != nil {
		return remediation.Preparation{}, err
	}
	definition, err := p.describeTaskDefinition(ctx, current, false)
	if err != nil {
		return remediation.Preparation{}, err
	}
	mode := configuredIsolation(definition.TaskDefinition)
	switch {
	case mode != string(ecstypes.IsolationModeShared):
		return remediation.Preparation{}, fmt.Errorf("the service's task definition already satisfies workload isolation with %s", mode)
	case definition.TaskDefinition.TrustedExecutionConfiguration != nil && strings.TrimSpace(awsdk.ToString(definition.TaskDefinition.TrustedExecutionConfiguration.AttestationPolicy)) != "":
		return remediation.Preparation{}, errors.New("the service's task definition has an attestation policy that this action cannot preserve")
	case definition.TaskDefinition.NetworkMode != ecstypes.NetworkModeAwsvpc:
		return remediation.Preparation{}, fmt.Errorf("network mode is %q; Nitro sandboxes need awsvpc", definition.TaskDefinition.NetworkMode)
	}
	if err := p.requireNitroCapacity(ctx, target, service); err != nil {
		return remediation.Preparation{}, err
	}
	state, err := isolationState(
		isolationCurrent{Cluster: target.cluster, Service: target.service, TaskDefinition: current, IsolationMode: mode, RunningCount: service.RunningCount},
		isolationChange{
			Change: fmt.Sprintf("Register a new revision of %s with trustedExecutionConfiguration.isolationMode=ISOLATED_SANDBOX and update the service to it. ECS replaces the running tasks; the service can have no running task for about a minute.",
				awsdk.ToString(definition.TaskDefinition.Family)),
			Family: awsdk.ToString(definition.TaskDefinition.Family), IsolationMode: string(isolatedSandbox),
		},
	)
	if err != nil {
		return remediation.Preparation{}, err
	}
	return remediation.NewPreparation(plan, true, []remediation.ProviderState{state})
}

// Execute registers the isolated revision, updates the service, and waits
// until every task runs it in ISOLATED_SANDBOX. It writes nothing if the
// service changed since Prepare. A failed rollout is restored only while the
// service still references the remediation's revisions.
func (p *Plugin) Execute(ctx context.Context, proposal remediation.Proposal, plan remediation.Plan, preparation remediation.Preparation) (remediation.ExecutionResult, error) {
	if plan.Mode == remediation.ModeAdvisoryOnly {
		return remediation.ExecutionResult{}, &remediation.AdvisoryOnlyError{ProviderID: PluginID, Operation: "execute"}
	}
	target, err := p.target(proposal, plan.ActionID)
	if err != nil {
		return remediation.ExecutionResult{}, err
	}
	lockValue, _ := p.isolationExecutions.LoadOrStore(target, new(sync.Mutex))
	lock := lockValue.(*sync.Mutex)
	lock.Lock()
	defer lock.Unlock()
	var current isolationCurrent
	if err := preparedState(preparation.ProviderState, &current, nil); err != nil {
		return remediation.ExecutionResult{}, err
	}
	service, err := p.describeIsolationService(ctx, target)
	if err != nil {
		return remediation.ExecutionResult{}, err
	}
	if awsdk.ToString(service.TaskDefinition) != current.TaskDefinition {
		return remediation.ExecutionResult{}, errors.New("the service changed task definition since it was prepared; nothing was changed")
	}
	if err := rolloutSettled(service); err != nil {
		return remediation.ExecutionResult{}, fmt.Errorf("%w; nothing was changed", err)
	}
	definition, err := p.describeTaskDefinition(ctx, current.TaskDefinition, true)
	if err != nil {
		return remediation.ExecutionResult{}, err
	}
	if err := p.requireNitroCapacity(ctx, target, service); err != nil {
		return remediation.ExecutionResult{}, fmt.Errorf("capacity changed since preparation: %w; nothing was changed", err)
	}
	input := registrableCopy(definition.TaskDefinition, definition.Tags)
	input.TrustedExecutionConfiguration = &ecstypes.TrustedExecutionConfiguration{IsolationMode: isolatedSandbox}
	registered, err := p.config.ECSRemediation.RegisterTaskDefinition(ctx, input)
	if err != nil {
		return remediation.ExecutionResult{}, fmt.Errorf("register isolated task definition: %w", err)
	}
	next := awsdk.ToString(registered.TaskDefinition.TaskDefinitionArn)
	if _, err := p.config.ECSRemediation.UpdateService(ctx, &ecs.UpdateServiceInput{Cluster: &target.cluster, Service: &target.service, TaskDefinition: &next}); err != nil {
		return remediation.ExecutionResult{}, errors.Join(fmt.Errorf("update service: %w", err), p.reconcileFailedUpdate(ctx, target, current.TaskDefinition, next))
	}
	if err := p.awaitIsolation(ctx, target, next); err != nil {
		return remediation.ExecutionResult{}, errors.Join(err, p.rollback(ctx, target, current.TaskDefinition, next))
	}
	state, err := isolationState(current, isolationChange{
		Change: "Registered " + taskDefinitionName(next) + " with ISOLATED_SANDBOX and rolled the service to it.",
		Family: awsdk.ToString(definition.TaskDefinition.Family), IsolationMode: string(isolatedSandbox), TaskDefinition: next,
	})
	if err != nil {
		return remediation.ExecutionResult{}, err
	}
	return remediation.NewExecutionResult(plan, preparation, true, []remediation.ProviderState{state})
}

func (p *Plugin) reconcileFailedUpdate(ctx context.Context, target isolationTarget, previous, next string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	for {
		service, err := p.describeIsolationService(ctx, target)
		if err != nil {
			return fmt.Errorf("reconcile failed service update: %w; leaving %s registered", err, taskDefinitionName(next))
		}
		current := awsdk.ToString(service.TaskDefinition)
		switch current {
		case next:
			return p.rollback(ctx, target, previous, next)
		case previous:
		default:
			return fmt.Errorf("service changed task definition to %s; leaving %s registered", taskDefinitionName(current), taskDefinitionName(next))
		}
		timer := time.NewTimer(remediationPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("service update outcome remained uncertain: %w; leaving %s registered", ctx.Err(), taskDefinitionName(next))
		case <-timer.C:
		}
	}
}

// Verify re-reads the service: satisfied when its primary deployment uses the
// revision Execute registered and every running task reports
// ISOLATED_SANDBOX.
func (p *Plugin) Verify(ctx context.Context, proposal remediation.Proposal, plan remediation.Plan, result remediation.ExecutionResult) (remediation.Verification, error) {
	if plan.Mode == remediation.ModeAdvisoryOnly {
		return remediation.Verification{}, &remediation.AdvisoryOnlyError{ProviderID: PluginID, Operation: "verify"}
	}
	target, err := p.target(proposal, plan.ActionID)
	if err != nil {
		return remediation.Verification{}, err
	}
	var change isolationChange
	if err := preparedState(result.ProviderState, nil, &change); err != nil {
		return remediation.Verification{}, err
	}
	done, err := p.isolated(ctx, target, change.TaskDefinition)
	if err != nil {
		return remediation.Verification{}, err
	}
	return remediation.Verification{
		PlanID: plan.ID, ProviderID: plan.ProviderID, SourceID: plan.SourceID, ActionID: plan.ActionID,
		ExecutionResultID: result.ID, Satisfied: done,
	}, nil
}

// remediationPollInterval is how often Execute re-reads a rollout.
var remediationPollInterval = 5 * time.Second

// awaitIsolation waits until the rollout to next is complete and isolated, the
// rollout fails, a new task runs in another mode, or ctx ends.
func (p *Plugin) awaitIsolation(ctx context.Context, target isolationTarget, next string) error {
	for {
		service, err := p.describeIsolationService(ctx, target)
		if err != nil {
			return err
		}
		if current := awsdk.ToString(service.TaskDefinition); current != next {
			return fmt.Errorf("service changed task definition to %s during remediation", taskDefinitionName(current))
		}
		done, err := p.isolated(ctx, target, next)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		timer := time.NewTimer(remediationPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("rollout to %s did not finish: %w", taskDefinitionName(next), ctx.Err())
		case <-timer.C:
		}
	}
}

// isolated reports whether the service's primary deployment uses next and
// has completed, and every running task runs next in ISOLATED_SANDBOX. A
// "steady state" service event alone is not enough: it can come from the
// previous deployment. It returns an error for a failed rollout or a new task
// running in another mode.
func (p *Plugin) isolated(ctx context.Context, target isolationTarget, next string) (bool, error) {
	service, err := p.describeIsolationService(ctx, target)
	if err != nil {
		return false, err
	}
	primary := primaryDeployment(service)
	if primary == nil || awsdk.ToString(primary.TaskDefinition) != next {
		return false, nil
	}
	if primary.RolloutState == ecstypes.DeploymentRolloutStateFailed {
		return false, fmt.Errorf("rollout failed: %s", awsdk.ToString(primary.RolloutStateReason))
	}
	tasks, err := p.serviceTasks(ctx, target)
	if errors.Is(err, errTaskListChanged) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	isolated := 0
	for _, task := range tasks {
		if awsdk.ToString(task.TaskDefinitionArn) != next || awsdk.ToString(task.LastStatus) != "RUNNING" {
			continue
		}
		mode := ""
		if task.TrustedExecutionSummary != nil {
			mode = string(task.TrustedExecutionSummary.IsolationMode)
		}
		if mode != string(isolatedSandbox) {
			return false, fmt.Errorf("task %s runs %s in isolation mode %q", awsdk.ToString(task.TaskArn), taskDefinitionName(next), mode)
		}
		isolated++
	}
	confirmed, err := p.describeIsolationService(ctx, target)
	if err != nil {
		return false, err
	}
	if current := awsdk.ToString(confirmed.TaskDefinition); current != next {
		return false, fmt.Errorf("service changed task definition to %s during remediation", taskDefinitionName(current))
	}
	primary = primaryDeployment(confirmed)
	if primary == nil || awsdk.ToString(primary.TaskDefinition) != next {
		return false, nil
	}
	if primary.RolloutState == ecstypes.DeploymentRolloutStateFailed {
		return false, fmt.Errorf("rollout failed: %s", awsdk.ToString(primary.RolloutStateReason))
	}
	return primary.RolloutState == ecstypes.DeploymentRolloutStateCompleted && len(tasks) > 0 && isolated == len(tasks), nil
}

func primaryDeployment(service ecstypes.Service) *ecstypes.Deployment {
	for index := range service.Deployments {
		if awsdk.ToString(service.Deployments[index].Status) == "PRIMARY" {
			return &service.Deployments[index]
		}
	}
	return nil
}

// rollback restores previous and deregisters next only while the service still
// references one of those revisions. It runs detached from the caller context.
func (p *Plugin) rollback(ctx context.Context, target isolationTarget, previous, next string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	service, err := p.describeIsolationService(ctx, target)
	if err != nil {
		return fmt.Errorf("reconcile service before cleanup: %w", err)
	}
	current := awsdk.ToString(service.TaskDefinition)
	if current != next && current != previous {
		return fmt.Errorf("service changed task definition to %s; leaving %s registered", taskDefinitionName(current), taskDefinitionName(next))
	}
	if current == next && previous != "" {
		if _, err := p.config.ECSRemediation.UpdateService(ctx, &ecs.UpdateServiceInput{Cluster: &target.cluster, Service: &target.service, TaskDefinition: &previous}); err != nil {
			return fmt.Errorf("roll back service to %s: %w", taskDefinitionName(previous), err)
		}
	}
	if previous != "" {
		if err := p.awaitServiceRevision(ctx, target, previous); err != nil {
			return fmt.Errorf("verify rollback to %s: %w; leaving %s registered", taskDefinitionName(previous), err, taskDefinitionName(next))
		}
	}
	if _, err := p.config.ECSRemediation.DeregisterTaskDefinition(ctx, &ecs.DeregisterTaskDefinitionInput{TaskDefinition: &next}); err != nil {
		return fmt.Errorf("deregister %s: %w", taskDefinitionName(next), err)
	}
	return nil
}

func (p *Plugin) awaitServiceRevision(ctx context.Context, target isolationTarget, revision string) error {
	for {
		service, err := p.describeIsolationService(ctx, target)
		if err != nil {
			return err
		}
		if current := awsdk.ToString(service.TaskDefinition); current != revision {
			return fmt.Errorf("service changed task definition to %s", taskDefinitionName(current))
		}
		primary := primaryDeployment(service)
		if primary != nil && awsdk.ToString(primary.TaskDefinition) == revision {
			if primary.RolloutState == ecstypes.DeploymentRolloutStateFailed {
				return fmt.Errorf("rollback failed: %s", awsdk.ToString(primary.RolloutStateReason))
			}
			if primary.RolloutState == ecstypes.DeploymentRolloutStateCompleted {
				return nil
			}
		}
		timer := time.NewTimer(remediationPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (p *Plugin) describeIsolationService(ctx context.Context, target isolationTarget) (ecstypes.Service, error) {
	output, err := p.config.ECSRemediation.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: &target.cluster, Services: []string{target.service}})
	if err != nil {
		return ecstypes.Service{}, fmt.Errorf("describe service %s/%s: %w", target.cluster, target.service, err)
	}
	if len(output.Services) != 1 || awsdk.ToString(output.Services[0].Status) != "ACTIVE" {
		return ecstypes.Service{}, fmt.Errorf("service %s/%s is not active", target.cluster, target.service)
	}
	return output.Services[0], nil
}

func (p *Plugin) describeTaskDefinition(ctx context.Context, arn string, tags bool) (*ecs.DescribeTaskDefinitionOutput, error) {
	input := &ecs.DescribeTaskDefinitionInput{TaskDefinition: &arn}
	if tags {
		input.Include = []ecstypes.TaskDefinitionField{ecstypes.TaskDefinitionFieldTags}
	}
	output, err := p.config.ECSRemediation.DescribeTaskDefinition(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("describe task definition %s: %w", taskDefinitionName(arn), err)
	}
	if output.TaskDefinition == nil {
		return nil, fmt.Errorf("task definition %s not found", taskDefinitionName(arn))
	}
	return output, nil
}

var errTaskListChanged = errors.New("ECS task list changed during observation")

func (p *Plugin) serviceTasks(ctx context.Context, target isolationTarget) ([]ecstypes.Task, error) {
	paginator := ecs.NewListTasksPaginator(p.config.ECSRemediation, &ecs.ListTasksInput{
		Cluster: &target.cluster, ServiceName: &target.service, DesiredStatus: ecstypes.DesiredStatusRunning,
	})
	var arns []string
	for paginator.HasMorePages() {
		listed, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list tasks of %s/%s: %w", target.cluster, target.service, err)
		}
		arns = append(arns, listed.TaskArns...)
	}
	if len(arns) == 0 {
		return nil, nil
	}
	result := make([]ecstypes.Task, 0, len(arns))
	for start := 0; start < len(arns); start += 100 {
		output, err := p.config.ECSRemediation.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: &target.cluster, Tasks: arns[start:min(start+100, len(arns))]})
		if err != nil {
			return nil, fmt.Errorf("describe tasks of %s/%s: %w", target.cluster, target.service, err)
		}
		if err := unexpectedFailures("tasks", target.cluster, output.Failures); err != nil {
			return nil, err
		}
		if len(output.Failures) > 0 || len(output.Tasks) != len(arns[start:min(start+100, len(arns))]) {
			return nil, errTaskListChanged
		}
		result = append(result, output.Tasks...)
	}
	return result, nil
}

// requireNitroCapacity checks that every capacity provider the service uses,
// or the cluster's default strategy when the service names none, is a
// Managed Instances provider with Nitro enabled.
func (p *Plugin) requireNitroCapacity(ctx context.Context, target isolationTarget, service ecstypes.Service) error {
	var names []string
	for _, item := range service.CapacityProviderStrategy {
		names = append(names, awsdk.ToString(item.CapacityProvider))
	}
	if len(names) == 0 {
		clusters, err := p.config.ECSRemediation.DescribeClusters(ctx, &ecs.DescribeClustersInput{Clusters: []string{target.cluster}})
		if err != nil {
			return fmt.Errorf("describe cluster %s: %w", target.cluster, err)
		}
		for _, cluster := range clusters.Clusters {
			for _, item := range cluster.DefaultCapacityProviderStrategy {
				names = append(names, awsdk.ToString(item.CapacityProvider))
			}
		}
	}
	if len(names) == 0 {
		return errors.New("the service uses no capacity provider; Nitro sandboxes need a Managed Instances capacity provider with Nitro enabled")
	}
	providers := map[string]ecstypes.CapacityProvider{}
	var token *string
	for {
		output, err := p.config.ECSRemediation.DescribeCapacityProviders(ctx, &ecs.DescribeCapacityProvidersInput{Cluster: &target.cluster, NextToken: token})
		if err != nil {
			return fmt.Errorf("describe capacity providers of %s: %w", target.cluster, err)
		}
		for _, provider := range output.CapacityProviders {
			providers[awsdk.ToString(provider.Name)] = provider
		}
		if token = output.NextToken; token == nil {
			break
		}
	}
	for _, name := range names {
		provider, found := providers[name]
		if !found || provider.Type != ecstypes.CapacityProviderTypeManagedInstances || provider.ManagedInstancesProvider == nil ||
			provider.ManagedInstancesProvider.InstanceLaunchTemplate == nil || !awsdk.ToBool(provider.ManagedInstancesProvider.InstanceLaunchTemplate.NitroEnclavesEnabled) {
			return fmt.Errorf("capacity provider %q is not a Managed Instances provider with Nitro enabled", name)
		}
	}
	return nil
}

// rolloutSettled returns an error while the service has a deployment other
// than a completed primary one.
func rolloutSettled(service ecstypes.Service) error {
	for _, deployment := range service.Deployments {
		if awsdk.ToString(deployment.Status) != "PRIMARY" || deployment.RolloutState != ecstypes.DeploymentRolloutStateCompleted {
			return errors.New("the service has a rollout in progress; wait for it to finish")
		}
	}
	return nil
}

// configuredIsolation is the task definition's isolation mode; SHARED when it
// sets none.
func configuredIsolation(definition *ecstypes.TaskDefinition) string {
	if definition.TrustedExecutionConfiguration == nil || definition.TrustedExecutionConfiguration.IsolationMode == "" {
		return string(ecstypes.IsolationModeShared)
	}
	return string(definition.TrustedExecutionConfiguration.IsolationMode)
}

// registrableCopy builds a RegisterTaskDefinition input from an allowlist of
// registrable fields, so read-only fields (ARN, revision, status,
// requiresAttributes, compatibilities, registeredAt/By) never reach the API.
func registrableCopy(definition *ecstypes.TaskDefinition, tags []ecstypes.Tag) *ecs.RegisterTaskDefinitionInput {
	return &ecs.RegisterTaskDefinitionInput{
		Family:                  definition.Family,
		ContainerDefinitions:    definition.ContainerDefinitions,
		Cpu:                     definition.Cpu,
		Memory:                  definition.Memory,
		EnableFaultInjection:    definition.EnableFaultInjection,
		EphemeralStorage:        definition.EphemeralStorage,
		ExecutionRoleArn:        definition.ExecutionRoleArn,
		TaskRoleArn:             definition.TaskRoleArn,
		IpcMode:                 definition.IpcMode,
		PidMode:                 definition.PidMode,
		NetworkMode:             definition.NetworkMode,
		PlacementConstraints:    definition.PlacementConstraints,
		ProxyConfiguration:      definition.ProxyConfiguration,
		RequiresCompatibilities: definition.RequiresCompatibilities,
		RuntimePlatform:         definition.RuntimePlatform,
		Volumes:                 definition.Volumes,
		Tags:                    slices.Clone(tags),
	}
}

// isolationState encodes the service state as one canonical provider state
// entry.
func isolationState(current isolationCurrent, change isolationChange) (remediation.ProviderState, error) {
	encodedCurrent, err := canonicalJSON(current)
	if err != nil {
		return remediation.ProviderState{}, err
	}
	encodedChange, err := canonicalJSON(change)
	if err != nil {
		return remediation.ProviderState{}, err
	}
	return remediation.ProviderState{Key: isolationStateKey, Current: encodedCurrent, Prepared: encodedChange}, nil
}

// canonicalJSON encodes value with sorted keys, as provider state requires.
func canonicalJSON(value any) (json.RawMessage, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return nil, err
	}
	return json.Marshal(decoded)
}

// preparedState decodes the service entry of states into current and change,
// either of which may be nil.
func preparedState(states []remediation.ProviderState, current *isolationCurrent, change *isolationChange) error {
	for _, state := range states {
		if state.Key != isolationStateKey {
			continue
		}
		if current != nil {
			if err := json.Unmarshal(state.Current, current); err != nil || current.TaskDefinition == "" {
				return errors.New("remediation state has no prepared service")
			}
		}
		if change != nil {
			if err := json.Unmarshal(state.Prepared, change); err != nil || change.TaskDefinition == "" {
				return errors.New("remediation state has no registered task definition")
			}
		}
		return nil
	}
	return errors.New("remediation state has no ECS service entry")
}

// taskDefinitionName returns family:revision from a task definition ARN.
func taskDefinitionName(arn string) string {
	if _, name, found := strings.Cut(arn, ":task-definition/"); found {
		return name
	}
	return arn
}
