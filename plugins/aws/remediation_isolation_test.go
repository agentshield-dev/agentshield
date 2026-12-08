package aws

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	awsdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/agentshield-dev/agentshield/pkg/remediation"
)

const (
	testCluster  = "demo"
	testService  = "coding-agent"
	testFamily   = "demo-coding-agent"
	testAccount  = "111111111111"
	testProvider = "demo-nitro"
	testCreated  = "2026-11-23T18:07:03.404Z"
)

var testCreatedAt = time.Date(2026, time.November, 23, 18, 7, 3, 404000000, time.UTC)

func testDefinitionARN(revision int) string {
	return fmt.Sprintf("arn:aws:ecs:us-west-2:%s:task-definition/%s:%d", testAccount, testFamily, revision)
}

// rolloutBehavior is how the fake rolls a service to a new revision.
type rolloutBehavior int

const (
	rolloutIsolates rolloutBehavior = iota // new task runs ISOLATED_SANDBOX, rollout completes
	rolloutStalls                          // rollout never completes
	rolloutShared                          // new task runs SHARED
	rolloutFails                           // deployment reports FAILED
	rolloutTakeover
)

// isolationECS is a fake ECS with one service that rolls out in a few reads.
type isolationECS struct {
	mu          sync.Mutex
	behavior    rolloutBehavior
	nitro       bool
	createdAt   time.Time
	controller  ecstypes.DeploymentControllerType
	strategy    ecstypes.DeploymentStrategy
	desired     int32
	definitions map[string]*ecstypes.TaskDefinition
	tags        []ecstypes.Tag
	current     string
	deployments []ecstypes.Deployment
	tasks       []ecstypes.Task
	updated     bool // UpdateService was called
	reads       int  // DescribeServices calls since the last UpdateService
	registered  []*ecs.RegisterTaskDefinitionInput
	updates     []string
	deregisters []string
}

type paginatedIsolationECS struct{ *isolationECS }

func (fake paginatedIsolationECS) ListTasks(_ context.Context, input *ecs.ListTasksInput, _ ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	start := 0
	if input.NextToken != nil {
		start = 100
	}
	end := min(start+100, len(fake.tasks))
	output := &ecs.ListTasksOutput{}
	for _, task := range fake.tasks[start:end] {
		if input.DesiredStatus == "" || strings.EqualFold(awsdk.ToString(task.DesiredStatus), string(input.DesiredStatus)) {
			output.TaskArns = append(output.TaskArns, awsdk.ToString(task.TaskArn))
		}
	}
	if end < len(fake.tasks) {
		output.NextToken = awsdk.String("next")
	}
	return output, nil
}

func (fake paginatedIsolationECS) DescribeTasks(_ context.Context, input *ecs.DescribeTasksInput, _ ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	wanted := make(map[string]struct{}, len(input.Tasks))
	for _, arn := range input.Tasks {
		wanted[arn] = struct{}{}
	}
	output := &ecs.DescribeTasksOutput{}
	for _, task := range fake.tasks {
		if _, found := wanted[awsdk.ToString(task.TaskArn)]; found {
			output.Tasks = append(output.Tasks, task)
		}
	}
	return output, nil
}

func newIsolationECS() *isolationECS {
	first := testDefinitionARN(4)
	return &isolationECS{
		nitro: true, createdAt: testCreatedAt, desired: 1,
		definitions: map[string]*ecstypes.TaskDefinition{first: {
			TaskDefinitionArn: awsdk.String(first), Family: awsdk.String(testFamily), Revision: 4,
			NetworkMode: ecstypes.NetworkModeAwsvpc, Status: ecstypes.TaskDefinitionStatusActive,
			RequiresCompatibilities: []ecstypes.Compatibility{ecstypes.CompatibilityManagedInstances},
			Compatibilities:         []ecstypes.Compatibility{ecstypes.CompatibilityManagedInstances},
			ContainerDefinitions:    []ecstypes.ContainerDefinition{{Name: awsdk.String("agent"), Image: awsdk.String("busybox")}},
			InferenceAccelerators:   []ecstypes.InferenceAccelerator{{DeviceName: awsdk.String("device0"), DeviceType: awsdk.String("eia2.medium")}},
			TaskRoleArn:             awsdk.String("arn:aws:iam::111111111111:role/task"),
			RegisteredBy:            awsdk.String("arn:aws:iam::111111111111:user/someone"),
		}},
		tags:        []ecstypes.Tag{{Key: awsdk.String("agentshield.dev/trust"), Value: awsdk.String("untrusted-code")}},
		current:     first,
		deployments: []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(first), RolloutState: ecstypes.DeploymentRolloutStateCompleted}},
		tasks:       []ecstypes.Task{sharedTask("old", first)},
	}
}

func sharedTask(id, definition string) ecstypes.Task {
	return ecstypes.Task{
		TaskArn: awsdk.String("arn:aws:ecs:us-west-2:111111111111:task/demo/" + id), TaskDefinitionArn: awsdk.String(definition),
		DesiredStatus: awsdk.String(string(ecstypes.DesiredStatusRunning)), LastStatus: awsdk.String("RUNNING"),
	}
}

func (fake *isolationECS) DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.reads++
	if !fake.updated || fake.current != awsdk.ToString(fake.deployments[0].TaskDefinition) || fake.reads < 3 {
		return fake.service(), nil
	}
	// The third read after UpdateService finds the rollout finished, failed or stalled.
	next := fake.current
	switch fake.behavior {
	case rolloutIsolates:
		fake.tasks = nil
		if fake.desired > 0 {
			fake.tasks = []ecstypes.Task{sharedTask("new", next)}
			fake.tasks[0].TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
		}
		fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateCompleted}}
	case rolloutShared:
		fake.tasks = []ecstypes.Task{sharedTask("new", next)}
		fake.tasks[0].TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeShared}
	case rolloutFails:
		fake.deployments[0].RolloutState, fake.deployments[0].RolloutStateReason = ecstypes.DeploymentRolloutStateFailed, awsdk.String("circuit breaker")
	case rolloutStalls:
	case rolloutTakeover:
		other := testDefinitionARN(9)
		fake.current = other
		fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(other), RolloutState: ecstypes.DeploymentRolloutStateInProgress}}
	}
	return fake.service(), nil
}

func (fake *isolationECS) service() *ecs.DescribeServicesOutput {
	var controller *ecstypes.DeploymentController
	if fake.controller != "" {
		controller = &ecstypes.DeploymentController{Type: fake.controller}
	}
	var deployment *ecstypes.DeploymentConfiguration
	if fake.strategy != "" {
		deployment = &ecstypes.DeploymentConfiguration{Strategy: fake.strategy}
	}
	deployments := append([]ecstypes.Deployment(nil), fake.deployments...)
	for index := range deployments {
		if awsdk.ToString(deployments[index].Status) != "PRIMARY" {
			continue
		}
		deployments[index].DesiredCount = fake.desired
		deployments[index].RunningCount = 0
		for _, task := range fake.tasks {
			if awsdk.ToString(task.TaskDefinitionArn) == awsdk.ToString(deployments[index].TaskDefinition) && !strings.EqualFold(awsdk.ToString(task.LastStatus), string(ecstypes.DesiredStatusStopped)) {
				deployments[index].RunningCount++
			}
		}
	}
	return &ecs.DescribeServicesOutput{Services: []ecstypes.Service{{
		ServiceName: awsdk.String(testService), Status: awsdk.String("ACTIVE"), CreatedAt: awsdk.Time(fake.createdAt), TaskDefinition: awsdk.String(fake.current),
		DeploymentController: controller, DeploymentConfiguration: deployment, DesiredCount: fake.desired, RunningCount: int32(len(fake.tasks)),
		Deployments:              deployments,
		CapacityProviderStrategy: []ecstypes.CapacityProviderStrategyItem{{CapacityProvider: awsdk.String(testProvider), Weight: 1}},
	}}}
}

func (fake *isolationECS) DescribeTaskDefinition(_ context.Context, input *ecs.DescribeTaskDefinitionInput, _ ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	definition, found := fake.definitions[awsdk.ToString(input.TaskDefinition)]
	if !found {
		return nil, errors.New("not found")
	}
	output := &ecs.DescribeTaskDefinitionOutput{TaskDefinition: definition}
	if len(input.Include) > 0 {
		output.Tags = fake.tags
	}
	return output, nil
}

func (fake *isolationECS) DescribeCapacityProviders(_ context.Context, input *ecs.DescribeCapacityProvidersInput, _ ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error) {
	if strings.Contains(awsdk.ToString(input.Cluster), ":") {
		return nil, errors.New("cluster name must match ^[a-zA-Z0-9\\-_]+$")
	}
	return &ecs.DescribeCapacityProvidersOutput{CapacityProviders: []ecstypes.CapacityProvider{{
		Name: awsdk.String(testProvider), Type: ecstypes.CapacityProviderTypeManagedInstances,
		ManagedInstancesProvider: &ecstypes.ManagedInstancesProvider{InstanceLaunchTemplate: &ecstypes.InstanceLaunchTemplate{NitroEnclavesEnabled: awsdk.Bool(fake.nitro)}},
	}}}, nil
}

func (fake *isolationECS) DescribeClusters(context.Context, *ecs.DescribeClustersInput, ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error) {
	return &ecs.DescribeClustersOutput{}, nil
}

func (fake *isolationECS) ListTasks(_ context.Context, input *ecs.ListTasksInput, _ ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	output := &ecs.ListTasksOutput{}
	for _, task := range fake.tasks {
		if input.DesiredStatus == "" || strings.EqualFold(awsdk.ToString(task.DesiredStatus), string(input.DesiredStatus)) {
			output.TaskArns = append(output.TaskArns, awsdk.ToString(task.TaskArn))
		}
	}
	return output, nil
}

func (fake *isolationECS) DescribeTasks(context.Context, *ecs.DescribeTasksInput, ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return &ecs.DescribeTasksOutput{Tasks: append([]ecstypes.Task(nil), fake.tasks...)}, nil
}

func (fake *isolationECS) RegisterTaskDefinition(_ context.Context, input *ecs.RegisterTaskDefinitionInput, _ ...func(*ecs.Options)) (*ecs.RegisterTaskDefinitionOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.registered = append(fake.registered, input)
	revision := int32(4 + len(fake.registered))
	arn := testDefinitionARN(int(revision))
	definition := &ecstypes.TaskDefinition{
		TaskDefinitionArn: awsdk.String(arn), Family: input.Family, Revision: revision, NetworkMode: input.NetworkMode,
		TrustedExecutionConfiguration: input.TrustedExecutionConfiguration, Status: ecstypes.TaskDefinitionStatusActive,
	}
	fake.definitions[arn] = definition
	return &ecs.RegisterTaskDefinitionOutput{TaskDefinition: definition}, nil
}

func (fake *isolationECS) DeregisterTaskDefinition(_ context.Context, input *ecs.DeregisterTaskDefinitionInput, _ ...func(*ecs.Options)) (*ecs.DeregisterTaskDefinitionOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.deregisters = append(fake.deregisters, awsdk.ToString(input.TaskDefinition))
	return &ecs.DeregisterTaskDefinitionOutput{}, nil
}

func (fake *isolationECS) UpdateService(_ context.Context, input *ecs.UpdateServiceInput, _ ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	next := awsdk.ToString(input.TaskDefinition)
	fake.updates = append(fake.updates, next)
	fake.current, fake.reads, fake.updated = next, 0, true
	fake.deployments = []ecstypes.Deployment{
		{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateInProgress},
		{Status: awsdk.String("ACTIVE"), TaskDefinition: awsdk.String(testDefinitionARN(4)), RolloutState: ecstypes.DeploymentRolloutStateCompleted},
	}
	return &ecs.UpdateServiceOutput{}, nil
}

// isolationPlugin returns a plugin that may change ECS services.
func isolationPlugin(t *testing.T, client ECSRemediationAPI) *Plugin {
	t.Helper()
	remediationPollInterval = time.Millisecond
	t.Cleanup(func() { remediationPollInterval = 5 * time.Second })
	plugin, err := New(Config{
		Partition: "aws", Region: "us-west-2", SourceID: "aws/aws/" + testAccount + "/us-west-2",
		EC2: &failingEC2{}, ECS: fakeECS{}, ECSRemediation: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	return plugin
}

func isolationProposal(t *testing.T) remediation.Proposal {
	t.Helper()
	claim := serviceClaim(ProjectionContext{Partition: "aws", Region: "us-west-2"}, ECSService{Name: testService, ClusterName: testCluster, CreatedAt: testCreated, OwnerID: testAccount})
	proposal, err := remediation.NewProposal("finding", "analysis", 1,
		remediation.Suggestion{Intent: remediation.IntentWorkloadRequireIsolation, TargetEntityIDs: []string{"service"}, SupportingIDs: []string{"service"}},
		remediation.Target{EntityID: "service", Kind: "aws/ecs-service", Identity: claim}, []string{"service"})
	if err != nil {
		t.Fatal(err)
	}
	return proposal
}

func TestNitroIsolationParsesServiceIncarnation(t *testing.T) {
	plugin := isolationPlugin(t, newIsolationECS())
	target, err := plugin.target(isolationProposal(t), nitroIsolationActionID)
	if err != nil || target.cluster != testCluster || target.service != testService {
		t.Fatalf("target=%#v err=%v", target, err)
	}
}

func TestNitroIsolationRejectsRecreatedService(t *testing.T) {
	fake := newIsolationECS()
	fake.createdAt = fake.createdAt.Add(time.Minute)
	plugin := isolationPlugin(t, fake)
	if _, err := plugin.Plan(context.Background(), isolationProposal(t), nitroIsolationActionID); err == nil || !strings.Contains(err.Error(), "creation time") {
		t.Fatalf("plan for recreated service: %v", err)
	}
}

func TestNitroIsolationRejectsUnsupportedDeploymentController(t *testing.T) {
	fake := newIsolationECS()
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	fake.controller = ecstypes.DeploymentControllerTypeCodeDeploy
	if _, err := plugin.Execute(context.Background(), proposal, plan, preparation); err == nil || !strings.Contains(err.Error(), "deployment controller") {
		t.Fatalf("execute with CodeDeploy controller: %v", err)
	}
	if len(fake.registered) != 0 {
		t.Fatalf("registered task definition for CodeDeploy service: %d", len(fake.registered))
	}
	fake = newIsolationECS()
	fake.controller = ecstypes.DeploymentControllerTypeExternal
	plugin = isolationPlugin(t, fake)
	plan, err := plugin.Plan(context.Background(), proposal, nitroIsolationActionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.Prepare(context.Background(), proposal, plan); err == nil || !strings.Contains(err.Error(), "deployment controller") {
		t.Fatalf("prepare with external controller: %v", err)
	}
}

func TestNitroIsolationRejectsUnsupportedDeploymentStrategy(t *testing.T) {
	fake := newIsolationECS()
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	fake.strategy = ecstypes.DeploymentStrategyBlueGreen
	if _, err := plugin.Execute(context.Background(), proposal, plan, preparation); err == nil || !strings.Contains(err.Error(), "deployment strategy") {
		t.Fatalf("execute with blue-green strategy: %v", err)
	}
	if len(fake.registered) != 0 {
		t.Fatalf("registered task definition for blue-green service: %d", len(fake.registered))
	}
	fake = newIsolationECS()
	fake.strategy = ecstypes.DeploymentStrategyCanary
	plugin = isolationPlugin(t, fake)
	plan, err := plugin.Plan(context.Background(), proposal, nitroIsolationActionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.Prepare(context.Background(), proposal, plan); err == nil || !strings.Contains(err.Error(), "deployment strategy") {
		t.Fatalf("prepare with canary strategy: %v", err)
	}
}

func TestNitroIsolationCompletesForScaledToZeroService(t *testing.T) {
	fake := newIsolationECS()
	fake.desired = 0
	fake.tasks = nil
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	result, err := plugin.Execute(ctx, proposal, plan, preparation)
	if err != nil || !result.Successful {
		t.Fatalf("scaled-to-zero execution: result=%#v err=%v", result, err)
	}
}

// prepared plans and prepares the isolation of the test service.
func prepared(t *testing.T, plugin *Plugin, proposal remediation.Proposal) (remediation.Plan, remediation.Preparation) {
	t.Helper()
	plan, err := plugin.Plan(context.Background(), proposal, nitroIsolationActionID)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := plugin.Prepare(context.Background(), proposal, plan)
	if err != nil {
		t.Fatal(err)
	}
	return plan, preparation
}

func TestNitroIsolationRequiresRemediationClient(t *testing.T) {
	executable := isolationPlugin(t, newIsolationECS())
	actions := executable.RemediationDescriptor().Actions
	if len(actions) != 1 || actions[0].Mode != remediation.ModeExecutable || actions[0].TargetKind != "aws/ecs-service" || actions[0].ExecutionTimeout != nitroIsolationTimeout {
		t.Fatalf("actions = %#v", actions)
	}
	withoutClient, err := New(Config{Partition: "aws", Region: "us-west-2", SourceID: "aws/aws/" + testAccount + "/us-west-2", EC2: &failingEC2{}, ECS: fakeECS{}})
	if err != nil {
		t.Fatal(err)
	}
	if actions := withoutClient.RemediationDescriptor().Actions; len(actions) != 1 || actions[0].Mode != remediation.ModeAdvisoryOnly {
		t.Fatalf("without a remediation client: %#v", actions)
	}
	if _, err := New(Config{Partition: "aws", Region: "us-west-2", SourceID: "aws/aws/" + testAccount + "/us-west-2", EC2: &failingEC2{}, ECSRemediation: newIsolationECS()}); err == nil {
		t.Fatal("remediation accepted without ECS discovery")
	}
}

func TestNitroIsolationHappyPath(t *testing.T) {
	fake := newIsolationECS()
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	if plan.Mode != remediation.ModeExecutable || !preparation.Successful || len(preparation.ProviderState) != 1 {
		t.Fatalf("plan = %#v preparation = %#v", plan, preparation)
	}
	state := preparation.ProviderState[0]
	if !strings.Contains(string(state.Current), `"isolationMode":"SHARED"`) || !strings.Contains(string(state.Current), testDefinitionARN(4)) || !strings.Contains(string(state.Prepared), `"isolationMode":"ISOLATED_SANDBOX"`) {
		t.Fatalf("provider state = %s / %s", state.Current, state.Prepared)
	}
	result, err := plugin.Execute(context.Background(), proposal, plan, preparation)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.registered) != 1 || len(fake.updates) != 1 || fake.updates[0] != testDefinitionARN(5) || len(fake.deregisters) != 0 {
		t.Fatalf("registered = %d updates = %v deregisters = %v", len(fake.registered), fake.updates, fake.deregisters)
	}
	input := fake.registered[0]
	if input.TrustedExecutionConfiguration == nil || input.TrustedExecutionConfiguration.IsolationMode != ecstypes.IsolationModeIsolatedSandbox ||
		awsdk.ToString(input.Family) != testFamily || len(input.Tags) != 1 || awsdk.ToString(input.TaskRoleArn) == "" || len(input.ContainerDefinitions) != 1 ||
		len(input.InferenceAccelerators) != 1 || awsdk.ToString(input.InferenceAccelerators[0].DeviceName) != "device0" {
		t.Fatalf("register input = %#v", input)
	}
	if !result.Successful || !strings.Contains(string(result.ProviderState[0].Prepared), testDefinitionARN(5)) {
		t.Fatalf("result = %#v", result)
	}
	verification, err := plugin.Verify(context.Background(), proposal, plan, result)
	if err != nil || !verification.Satisfied || verification.ExecutionResultID != result.ID {
		t.Fatalf("verification = %#v err = %v", verification, err)
	}

	// A later revert to SHARED makes verification unsatisfied.
	fake.mu.Lock()
	fake.current = testDefinitionARN(4)
	fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(testDefinitionARN(4)), RolloutState: ecstypes.DeploymentRolloutStateCompleted}}
	fake.tasks = []ecstypes.Task{sharedTask("reverted", testDefinitionARN(4))}
	fake.mu.Unlock()
	if verification, err := plugin.Verify(context.Background(), proposal, plan, result); err != nil || verification.Satisfied {
		t.Fatalf("verification after a revert = %#v err = %v", verification, err)
	}
}

func TestNitroIsolationRefusesDriftWithoutWriting(t *testing.T) {
	fake := newIsolationECS()
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	fake.mu.Lock()
	fake.definitions[testDefinitionARN(9)] = fake.definitions[testDefinitionARN(4)]
	fake.current = testDefinitionARN(9)
	fake.deployments[0].TaskDefinition = awsdk.String(testDefinitionARN(9))
	fake.mu.Unlock()
	if _, err := plugin.Execute(context.Background(), proposal, plan, preparation); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("execute after drift: %v", err)
	}
	if len(fake.registered) != 0 || len(fake.updates) != 0 {
		t.Fatalf("drift still wrote: registered = %d updates = %v", len(fake.registered), fake.updates)
	}
	if _, err := plugin.Prepare(context.Background(), proposal, plan); err == nil {
		t.Fatal("prepare accepted a plan for an older task definition")
	}
}

func TestNitroIsolationRefusesCapacityDriftWithoutWriting(t *testing.T) {
	fake := newIsolationECS()
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	fake.nitro = false
	if _, err := plugin.Execute(context.Background(), proposal, plan, preparation); err == nil || !strings.Contains(err.Error(), "Nitro enabled") {
		t.Fatalf("execute after capacity drift: %v", err)
	}
	if len(fake.registered) != 0 || len(fake.updates) != 0 {
		t.Fatalf("capacity drift still wrote: registered = %d updates = %v", len(fake.registered), fake.updates)
	}
}

type registrationTakeoverECS struct{ *isolationECS }

func (fake *registrationTakeoverECS) RegisterTaskDefinition(ctx context.Context, input *ecs.RegisterTaskDefinitionInput, options ...func(*ecs.Options)) (*ecs.RegisterTaskDefinitionOutput, error) {
	output, err := fake.isolationECS.RegisterTaskDefinition(ctx, input, options...)
	if err != nil {
		return nil, err
	}
	fake.mu.Lock()
	other := testDefinitionARN(9)
	fake.current = other
	fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(other), RolloutState: ecstypes.DeploymentRolloutStateInProgress}}
	fake.mu.Unlock()
	return output, nil
}

func TestNitroIsolationRechecksServiceAfterRegistration(t *testing.T) {
	fake := &registrationTakeoverECS{isolationECS: newIsolationECS()}
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	if _, err := plugin.Execute(context.Background(), proposal, plan, preparation); err == nil || !strings.Contains(err.Error(), "changed task definition") {
		t.Fatalf("execute after registration takeover: %v", err)
	}
	if len(fake.updates) != 0 {
		t.Fatalf("overwrote concurrent deployment: %v", fake.updates)
	}
}

type zeroWeightCapacityECS struct{ *isolationECS }

func (fake *zeroWeightCapacityECS) DescribeServices(ctx context.Context, input *ecs.DescribeServicesInput, options ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	output, err := fake.isolationECS.DescribeServices(ctx, input, options...)
	if err == nil {
		output.Services[0].CapacityProviderStrategy = append(output.Services[0].CapacityProviderStrategy, ecstypes.CapacityProviderStrategyItem{
			CapacityProvider: awsdk.String("unused-fargate"),
		})
	}
	return output, err
}

func (fake *zeroWeightCapacityECS) DescribeCapacityProviders(ctx context.Context, input *ecs.DescribeCapacityProvidersInput, options ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error) {
	output, err := fake.isolationECS.DescribeCapacityProviders(ctx, input, options...)
	if err == nil {
		output.CapacityProviders = append(output.CapacityProviders, ecstypes.CapacityProvider{Name: awsdk.String("unused-fargate"), Type: ecstypes.CapacityProviderTypeFargate})
	}
	return output, err
}

func TestNitroIsolationIgnoresUnusedCapacityProviders(t *testing.T) {
	fake := &zeroWeightCapacityECS{isolationECS: newIsolationECS()}
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, err := plugin.Plan(context.Background(), proposal, nitroIsolationActionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.Prepare(context.Background(), proposal, plan); err != nil {
		t.Fatalf("prepare with unused capacity provider: %v", err)
	}
}

type launchTypeECS struct{ *isolationECS }

func (fake *launchTypeECS) DescribeServices(ctx context.Context, input *ecs.DescribeServicesInput, options ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	output, err := fake.isolationECS.DescribeServices(ctx, input, options...)
	if err == nil {
		output.Services[0].LaunchType = ecstypes.LaunchTypeFargate
		output.Services[0].CapacityProviderStrategy = nil
	}
	return output, err
}

func TestNitroIsolationRejectsLaunchTypeService(t *testing.T) {
	fake := &launchTypeECS{isolationECS: newIsolationECS()}
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, err := plugin.Plan(context.Background(), proposal, nitroIsolationActionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.Prepare(context.Background(), proposal, plan); err == nil || !strings.Contains(err.Error(), "launch type") {
		t.Fatalf("prepare Fargate service: %v", err)
	}
}

type registrationCapacityTakeoverECS struct {
	*isolationECS
	registered bool
}

func (fake *registrationCapacityTakeoverECS) RegisterTaskDefinition(ctx context.Context, input *ecs.RegisterTaskDefinitionInput, options ...func(*ecs.Options)) (*ecs.RegisterTaskDefinitionOutput, error) {
	output, err := fake.isolationECS.RegisterTaskDefinition(ctx, input, options...)
	if err == nil {
		fake.registered = true
	}
	return output, err
}

func (fake *registrationCapacityTakeoverECS) DescribeServices(ctx context.Context, input *ecs.DescribeServicesInput, options ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	output, err := fake.isolationECS.DescribeServices(ctx, input, options...)
	if err == nil && fake.registered {
		output.Services[0].CapacityProviderStrategy = []ecstypes.CapacityProviderStrategyItem{{CapacityProvider: awsdk.String("fargate"), Weight: 1}}
	}
	return output, err
}

func (fake *registrationCapacityTakeoverECS) DescribeCapacityProviders(ctx context.Context, input *ecs.DescribeCapacityProvidersInput, options ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error) {
	output, err := fake.isolationECS.DescribeCapacityProviders(ctx, input, options...)
	if err == nil {
		output.CapacityProviders = append(output.CapacityProviders, ecstypes.CapacityProvider{Name: awsdk.String("fargate"), Type: ecstypes.CapacityProviderTypeFargate})
	}
	return output, err
}

func TestNitroIsolationRechecksCapacityAfterRegistration(t *testing.T) {
	fake := &registrationCapacityTakeoverECS{isolationECS: newIsolationECS()}
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	if _, err := plugin.Execute(context.Background(), proposal, plan, preparation); err == nil || !strings.Contains(err.Error(), "capacity provider") {
		t.Fatalf("execute after capacity takeover: %v", err)
	}
	if len(fake.updates) != 0 {
		t.Fatalf("updated service after capacity takeover: %v", fake.updates)
	}
}

func TestNitroIsolationLeavesFailedRolloutForReconciliation(t *testing.T) {
	for _, test := range []struct {
		name     string
		behavior rolloutBehavior
		want     string
	}{
		{name: "rollout never completes", behavior: rolloutStalls, want: "did not finish"},
		{name: "new task runs SHARED", behavior: rolloutShared, want: `isolation mode "SHARED"`},
		{name: "deployment fails", behavior: rolloutFails, want: "rollout failed: circuit breaker"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := newIsolationECS()
			fake.behavior = test.behavior
			plugin := isolationPlugin(t, fake)
			proposal := isolationProposal(t)
			plan, preparation := prepared(t, plugin, proposal)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			_, err := plugin.Execute(ctx, proposal, plan, preparation)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("execute error = %v, want %q", err, test.want)
			}
			if len(fake.updates) != 1 {
				t.Fatalf("updates = %v, want no automatic rollback", fake.updates)
			}
			if len(fake.deregisters) != 0 {
				t.Fatalf("deregistered failed revision: %v", fake.deregisters)
			}
		})
	}
}

type uncertainUpdateECS struct {
	*isolationECS
	failed     bool
	staleReads int
}

func (fake *uncertainUpdateECS) UpdateService(ctx context.Context, input *ecs.UpdateServiceInput, options ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error) {
	output, err := fake.isolationECS.UpdateService(ctx, input, options...)
	if err == nil && !fake.failed {
		fake.failed = true
		return output, errors.New("transport closed")
	}
	return output, err
}

func (fake *uncertainUpdateECS) DescribeServices(ctx context.Context, input *ecs.DescribeServicesInput, options ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	fake.mu.Lock()
	if fake.failed && fake.staleReads > 0 {
		fake.staleReads--
		previous := testDefinitionARN(4)
		output := &ecs.DescribeServicesOutput{Services: []ecstypes.Service{{
			ServiceName: awsdk.String(testService), Status: awsdk.String("ACTIVE"), CreatedAt: awsdk.Time(testCreatedAt), TaskDefinition: awsdk.String(previous), RunningCount: 1,
			Deployments: []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(previous), RolloutState: ecstypes.DeploymentRolloutStateCompleted}},
		}}}
		fake.mu.Unlock()
		return output, nil
	}
	fake.mu.Unlock()
	return fake.isolationECS.DescribeServices(ctx, input, options...)
}

func TestNitroIsolationReconcilesUncertainUpdateBeforeCleanup(t *testing.T) {
	fake := &uncertainUpdateECS{isolationECS: newIsolationECS(), staleReads: 1}
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	if _, err := plugin.Execute(context.Background(), proposal, plan, preparation); err == nil || !strings.Contains(err.Error(), "transport closed") {
		t.Fatalf("execute error = %v", err)
	}
	if len(fake.updates) != 1 || len(fake.deregisters) != 0 {
		t.Fatalf("uncertain update cleanup: updates=%v deregisters=%v", fake.updates, fake.deregisters)
	}
}

func TestNitroIsolationDoesNotOverwriteConcurrentDeployment(t *testing.T) {
	fake := newIsolationECS()
	fake.behavior = rolloutTakeover
	plugin := isolationPlugin(t, fake)
	proposal := isolationProposal(t)
	plan, preparation := prepared(t, plugin, proposal)
	if _, err := plugin.Execute(context.Background(), proposal, plan, preparation); err == nil || !strings.Contains(err.Error(), "changed task definition") {
		t.Fatalf("execute error = %v", err)
	}
	if len(fake.updates) != 1 || len(fake.deregisters) != 0 {
		t.Fatalf("concurrent deployment was overwritten: updates=%v deregisters=%v", fake.updates, fake.deregisters)
	}
}

type taskObservationTakeoverECS struct {
	*isolationECS
	taken bool
}

func (fake *taskObservationTakeoverECS) DescribeTasks(ctx context.Context, input *ecs.DescribeTasksInput, options ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	output, err := fake.isolationECS.DescribeTasks(ctx, input, options...)
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if !fake.taken {
		fake.taken = true
		other := testDefinitionARN(9)
		fake.current = other
		fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(other), RolloutState: ecstypes.DeploymentRolloutStateInProgress}}
	}
	return output, err
}

func TestNitroIsolationRechecksServiceAfterTaskObservation(t *testing.T) {
	base := newIsolationECS()
	next := testDefinitionARN(5)
	base.current = next
	base.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateCompleted}}
	base.tasks = []ecstypes.Task{sharedTask("new", next)}
	base.tasks[0].TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
	plugin := isolationPlugin(t, &taskObservationTakeoverECS{isolationECS: base})
	done, err := plugin.isolated(context.Background(), isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}, next)
	if err == nil || done || !strings.Contains(err.Error(), "changed task definition") {
		t.Fatalf("concurrent deployment after task observation: done=%t err=%v", done, err)
	}
}

type missingTaskECS struct {
	*isolationECS
	missing bool
}

func (fake *missingTaskECS) DescribeTasks(ctx context.Context, input *ecs.DescribeTasksInput, options ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	if !fake.missing {
		fake.missing = true
		return &ecs.DescribeTasksOutput{Failures: []ecstypes.Failure{{Arn: awsdk.String(input.Tasks[0]), Reason: awsdk.String(failureMissing)}}}, nil
	}
	return fake.isolationECS.DescribeTasks(ctx, input, options...)
}

func TestNitroIsolationRetriesTaskListChurn(t *testing.T) {
	base := newIsolationECS()
	next := testDefinitionARN(5)
	base.current = next
	base.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateCompleted}}
	base.tasks = []ecstypes.Task{sharedTask("new", next)}
	base.tasks[0].TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
	fake := &missingTaskECS{isolationECS: base}
	plugin := isolationPlugin(t, fake)
	done, err := plugin.isolated(context.Background(), isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}, next)
	if err != nil || done {
		t.Fatalf("churn observation: done=%t err=%v", done, err)
	}
	done, err = plugin.isolated(context.Background(), isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}, next)
	if err != nil || !done {
		t.Fatalf("stable observation: done=%t err=%v", done, err)
	}
}

func TestNitroIsolationDoesNotCountAStaleSteadyState(t *testing.T) {
	fake := newIsolationECS()
	plugin := isolationPlugin(t, fake)
	next := testDefinitionARN(5)
	isolated := sharedTask("new", next)
	isolated.TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
	fake.current, fake.reads = next, -100
	fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateCompleted}}
	fake.tasks = []ecstypes.Task{sharedTask("old", testDefinitionARN(4)), isolated}
	target := isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}
	if done, err := plugin.isolated(context.Background(), target, next); err != nil || done {
		t.Fatalf("an old-revision task still running counted as done: done=%t err=%v", done, err)
	}
	fake.tasks = []ecstypes.Task{isolated}
	if done, err := plugin.isolated(context.Background(), target, next); err != nil || !done {
		t.Fatalf("isolated rollout not done: done=%t err=%v", done, err)
	}
}

func TestNitroIsolationWaitsForDesiredCapacity(t *testing.T) {
	fake := newIsolationECS()
	next := testDefinitionARN(5)
	fake.current, fake.desired = next, 2
	fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateCompleted, DesiredCount: 2, RunningCount: 1}}
	fake.tasks = []ecstypes.Task{sharedTask("new", next)}
	fake.tasks[0].TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
	plugin := isolationPlugin(t, fake)
	done, err := plugin.isolated(context.Background(), isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}, next)
	if err != nil || done {
		t.Fatalf("under-capacity rollout: done=%t err=%v", done, err)
	}
}

func TestNitroIsolationWaitsForTrustedExecutionSummary(t *testing.T) {
	fake := newIsolationECS()
	next := testDefinitionARN(5)
	fake.current = next
	fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateCompleted, DesiredCount: 1, RunningCount: 1}}
	fake.tasks = []ecstypes.Task{sharedTask("new", next)}
	plugin := isolationPlugin(t, fake)
	done, err := plugin.isolated(context.Background(), isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}, next)
	if err != nil || done {
		t.Fatalf("missing trusted execution summary: done=%t err=%v", done, err)
	}
	fake.tasks[0].TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
	done, err = plugin.isolated(context.Background(), isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}, next)
	if err != nil || !done {
		t.Fatalf("settled trusted execution summary: done=%t err=%v", done, err)
	}
}

func TestNitroIsolationRejectsDrainingSharedTask(t *testing.T) {
	fake := newIsolationECS()
	next := testDefinitionARN(5)
	fake.current = next
	fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateCompleted}}
	isolated := sharedTask("new", next)
	isolated.TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
	draining := sharedTask("old", testDefinitionARN(4))
	draining.DesiredStatus = awsdk.String(string(ecstypes.DesiredStatusStopped))
	draining.LastStatus = awsdk.String("DEACTIVATING")
	fake.tasks = []ecstypes.Task{isolated, draining}
	plugin := isolationPlugin(t, fake)
	done, err := plugin.isolated(context.Background(), isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}, next)
	if err != nil || done {
		t.Fatalf("draining shared task: done=%t err=%v", done, err)
	}
}

func TestNitroIsolationRejectsSharedTaskOnSecondPage(t *testing.T) {
	fake := newIsolationECS()
	next := testDefinitionARN(5)
	fake.current = next
	fake.deployments = []ecstypes.Deployment{{Status: awsdk.String("PRIMARY"), TaskDefinition: awsdk.String(next), RolloutState: ecstypes.DeploymentRolloutStateCompleted}}
	fake.tasks = make([]ecstypes.Task, 101)
	for index := range fake.tasks {
		fake.tasks[index] = sharedTask(fmt.Sprintf("task-%03d", index), next)
		fake.tasks[index].TrustedExecutionSummary = &ecstypes.TrustedExecutionSummary{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
	}
	fake.tasks[100].TrustedExecutionSummary.IsolationMode = ecstypes.IsolationModeShared
	plugin := isolationPlugin(t, paginatedIsolationECS{fake})
	done, err := plugin.isolated(context.Background(), isolationTarget{cluster: testCluster, service: testService, createdAt: testCreatedAt}, next)
	if err == nil || done || !strings.Contains(err.Error(), "task-100") {
		t.Fatalf("second-page shared task: done=%t err=%v", done, err)
	}
}

func TestNitroIsolationPrepareChecks(t *testing.T) {
	for _, test := range []struct {
		name  string
		setup func(*isolationECS)
		want  string
	}{
		{name: "rollout in progress", setup: func(fake *isolationECS) {
			fake.deployments[0].RolloutState = ecstypes.DeploymentRolloutStateInProgress
		}, want: "rollout in progress"},
		{name: "already isolated", setup: func(fake *isolationECS) {
			fake.definitions[testDefinitionARN(4)].TrustedExecutionConfiguration = &ecstypes.TrustedExecutionConfiguration{IsolationMode: ecstypes.IsolationModeIsolatedSandbox}
		}, want: "already satisfies workload isolation"},
		{name: "already confidential", setup: func(fake *isolationECS) {
			fake.definitions[testDefinitionARN(4)].TrustedExecutionConfiguration = &ecstypes.TrustedExecutionConfiguration{IsolationMode: ecstypes.IsolationModeConfidentialSandbox}
		}, want: "already satisfies workload isolation"},
		{name: "attestation policy", setup: func(fake *isolationECS) {
			fake.definitions[testDefinitionARN(4)].TrustedExecutionConfiguration = &ecstypes.TrustedExecutionConfiguration{IsolationMode: ecstypes.IsolationModeShared, AttestationPolicy: awsdk.String("policy")}
		}, want: "attestation policy"},
		{name: "bridge networking", setup: func(fake *isolationECS) {
			fake.definitions[testDefinitionARN(4)].NetworkMode = ecstypes.NetworkModeBridge
		}, want: "need awsvpc"},
		{name: "no Nitro", setup: func(fake *isolationECS) { fake.nitro = false }, want: "Nitro enabled"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := newIsolationECS()
			test.setup(fake)
			plugin := isolationPlugin(t, fake)
			proposal := isolationProposal(t)
			plan, err := plugin.Plan(context.Background(), proposal, nitroIsolationActionID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := plugin.Prepare(context.Background(), proposal, plan); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("prepare error = %v, want %q", err, test.want)
			}
		})
	}
}
