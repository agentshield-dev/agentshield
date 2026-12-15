package aws

import (
	"context"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentshield-dev/agentshield/pkg/classification"
	"github.com/agentshield-dev/agentshield/pkg/graph"
	awsdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

func demoClassifiers(t *testing.T) *classification.Engine {
	t.Helper()
	engine, err := classification.LoadFile(filepath.Join("testdata", "ecs", "classifiers.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func captureFixture(t *testing.T, name string, classifiers *classification.Engine) (Snapshot, *fixtureECS) {
	t.Helper()
	client := loadFixtureECS(t, name)
	snapshot, err := capture(context.Background(), captureConfig{
		ec2: loadFixtureEC2(t, name), ecs: client, classifiers: classifiers,
		partition: "aws", region: "us-west-2", sourceID: "aws/aws/123456789001/us-west-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot, client
}

func projectFixture(t *testing.T, snapshot Snapshot) graph.Input {
	t.Helper()
	result, err := Project(ProjectionContext{Partition: "aws", Region: "us-west-2", SourceID: "aws/aws/123456789001/us-west-2"}, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	compileCanonical(t, result.Input)
	return result.Input
}

func TestCaptureDemoSharedFixture(t *testing.T) {
	snapshot, _ := captureFixture(t, "demo-shared", demoClassifiers(t))
	if len(snapshot.ECSClusters) != 1 || snapshot.ECSClusters[0].Name != "agentshield-demo" {
		t.Fatalf("clusters = %#v", snapshot.ECSClusters)
	}
	if len(snapshot.Tasks) != 1 || len(snapshot.ECSServices) != 1 || len(snapshot.TaskDefinitions) != 1 || len(snapshot.Instances) != 1 {
		t.Fatalf("counts: tasks=%d services=%d task definitions=%d instances=%d", len(snapshot.Tasks), len(snapshot.ECSServices), len(snapshot.TaskDefinitions), len(snapshot.Instances))
	}
	task, service, definition := snapshot.Tasks[0], snapshot.ECSServices[0], snapshot.TaskDefinitions[0]
	// The demo's Terraform-registered SHARED revision has no
	// trustedExecutionConfiguration, and its task reports no summary.
	if task.IsolationMode != "SHARED" || definition.IsolationMode != "SHARED" {
		t.Fatalf("running mode = %q, configured mode = %q, want SHARED for both", task.IsolationMode, definition.IsolationMode)
	}
	if task.ServiceName() != "coding-agent" || task.HostInstanceID != snapshot.Instances[0].ID || task.HostInstanceID == "" {
		t.Fatalf("task = %#v", task)
	}
	if service.Key() != "agentshield-demo/coding-agent/2026-11-23T18:07:03.404Z" || service.RolloutState() != "COMPLETED" || !slices.Equal(service.CapacityProviders, []string{"agentshield-demo-nitro"}) {
		t.Fatalf("service = %#v", service)
	}
	if !slices.Equal(task.Classifications, []string{classification.UntrustedCode}) || !slices.Equal(service.Classifications, []string{classification.UntrustedCode}) {
		t.Fatalf("classifications: task=%v service=%v", task.Classifications, service.Classifications)
	}
	if definition.Key() != "agentshield-demo-coding-agent:2" || !strings.HasSuffix(definition.TaskRoleARN, ":role/agentshield-demo-coding-agent-task") {
		t.Fatalf("task definition = %#v", definition)
	}
	// FARGATE and FARGATE_SPOT are not used by the cluster, so only the
	// Nitro-enabled Managed Instances provider is kept.
	if len(snapshot.CapacityProviders) != 1 || snapshot.CapacityProviders[0].Name != "agentshield-demo-nitro" || !snapshot.CapacityProviders[0].NitroEnclavesEnabled {
		t.Fatalf("capacity providers = %#v", snapshot.CapacityProviders)
	}
	for _, item := range []string{task.EventID, service.EventID, definition.EventID, snapshot.ECSClusters[0].EventID, snapshot.CapacityProviders[0].EventID} {
		if item == "" {
			t.Fatal("an ECS observation has no event ID")
		}
	}
}

func TestProjectDemoSharedFixtureTopology(t *testing.T) {
	snapshot, _ := captureFixture(t, "demo-shared", demoClassifiers(t))
	input := projectFixture(t, snapshot)
	service := resourceByKind(t, input, "aws/ecs-service")
	task := resourceByKind(t, input, "aws/ecs-task")
	cluster := resourceByKind(t, input, "aws/ecs-cluster")
	provider := resourceByKind(t, input, "aws/ecs-capacity-provider")
	host := resourceByKind(t, input, "aws/ec2-instance")
	if service.Claim.ImmutableKey != "aws/ecs/us-west-2/service/agentshield-demo%2Fcoding-agent%2F2026-11-23T18%3A07%3A03%2E404Z" {
		t.Fatalf("service key = %q", service.Claim.ImmutableKey)
	}
	for _, check := range []struct {
		resource graph.ResourceAssertion
		key      string
		want     string
	}{
		{service, "aws/ecs-configured-isolation-mode", "SHARED"},
		{service, "aws/ecs-capacity-provider", "agentshield-demo-nitro"},
		{service, "aws/ecs-rollout-state", "COMPLETED"},
		{service, classification.AttributePrefix + classification.UntrustedCode, "true"},
		{task, "aws/ecs-isolation-mode", "SHARED"},
		{task, "aws/ecs-configured-isolation-mode", "SHARED"},
		{task, "aws/ecs-service-name", "coding-agent"},
		{provider, "aws/ecs-nitro-enclaves-enabled", "true"},
		{host, "aws/instance-type", "c6i.xlarge"},
	} {
		if got := check.resource.Attributes[check.key]; got != check.want {
			t.Errorf("%s %s = %q, want %q", check.resource.Kind, check.key, got, check.want)
		}
	}
	if !strings.HasSuffix(task.Attributes["aws/ecs-task-role-arn"], ":role/agentshield-demo-coding-agent-task") {
		t.Errorf("task role = %q", task.Attributes["aws/ecs-task-role-arn"])
	}
	definitionEvidence := snapshot.TaskDefinitions[0].EventID
	if !slices.Contains(service.EvidenceIDs, definitionEvidence) || !slices.Contains(task.EvidenceIDs, definitionEvidence) {
		t.Fatalf("task definition evidence missing: service=%v task=%v", service.EvidenceIDs, task.EvidenceIDs)
	}
	authoring, err := graph.DecodeResourceAuthoringContext(service.Attributes[graph.ResourceAuthoringContextAttribute])
	if err != nil {
		t.Fatal(err)
	}
	if authoring.Attributes["aws/ecs-configured-isolation-mode"] != "SHARED" || authoring.Attributes[classification.AttributePrefix+classification.UntrustedCode] != "true" {
		t.Fatalf("service authoring context = %#v", authoring.Attributes)
	}
	want := map[string]string{
		"aws.ecs.cluster-contains-service":           cluster.Claim.ImmutableKey + " contains " + service.Claim.ImmutableKey,
		"aws.ecs.cluster-contains-capacity-provider": cluster.Claim.ImmutableKey + " contains " + provider.Claim.ImmutableKey,
		"aws.ecs.service-instantiates-task":          service.Claim.ImmutableKey + " instantiates " + task.Claim.ImmutableKey,
		"aws.ecs.task-runs-on-instance":              task.Claim.ImmutableKey + " runs-on " + host.Claim.ImmutableKey,
	}
	got := map[string]string{}
	for _, relationship := range input.Relationships {
		if _, found := want[relationship.RuleID]; found {
			got[relationship.RuleID] = relationship.Subject.ImmutableKey + " " + string(relationship.Predicate) + " " + relationship.Object.ImmutableKey
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ECS edges = %#v, want %#v", got, want)
	}
}

func TestCaptureDemoIsolatedFixture(t *testing.T) {
	snapshot, _ := captureFixture(t, "demo-isolated", demoClassifiers(t))
	if len(snapshot.Tasks) != 1 || len(snapshot.TaskDefinitions) != 1 {
		t.Fatalf("tasks=%d task definitions=%d", len(snapshot.Tasks), len(snapshot.TaskDefinitions))
	}
	if snapshot.Tasks[0].IsolationMode != "ISOLATED_SANDBOX" || snapshot.TaskDefinitions[0].IsolationMode != "ISOLATED_SANDBOX" {
		t.Fatalf("task = %#v, definition = %#v", snapshot.Tasks[0], snapshot.TaskDefinitions[0])
	}
	input := projectFixture(t, snapshot)
	service := resourceByKind(t, input, "aws/ecs-service")
	if service.Attributes["aws/ecs-configured-isolation-mode"] != "ISOLATED_SANDBOX" {
		t.Fatalf("service attributes = %#v", service.Attributes)
	}
}

func TestCaptureAgentgatewayPOCFixture(t *testing.T) {
	snapshot, _ := captureFixture(t, "earlier-poc", nil)
	// Four hosts; one runs no tasks.
	if len(snapshot.Tasks) != 6 || len(snapshot.ECSServices) != 6 || len(snapshot.Instances) != 4 {
		t.Fatalf("tasks=%d services=%d instances=%d", len(snapshot.Tasks), len(snapshot.ECSServices), len(snapshot.Instances))
	}
	for _, instance := range snapshot.Instances {
		if instance.OperatorPrincipal != "ecs.amazonaws.com" {
			t.Errorf("instance %s operator = %q", instance.ID, instance.OperatorPrincipal)
		}
	}
	modes := map[string]int{}
	for _, task := range snapshot.Tasks {
		modes[task.IsolationMode]++
		if task.HostInstanceID == "" || task.ServiceName() == "" {
			t.Errorf("task %s has host %q service %q", task.ID, task.HostInstanceID, task.ServiceName())
		}
		if len(task.Classifications) != 0 {
			t.Errorf("task %s classified without classifiers: %v", task.ID, task.Classifications)
		}
	}
	if modes["SHARED"] == 0 || modes["CONFIDENTIAL_SANDBOX"] == 0 || modes[""] != 0 {
		t.Fatalf("running modes = %v", modes)
	}
	input := projectFixture(t, snapshot)
	edges := map[graph.Predicate]int{}
	for _, relationship := range input.Relationships {
		edges[relationship.Predicate]++
	}
	if edges[graph.PredicateInstantiates] != 6 || edges[graph.PredicateRunsOn] != 6 {
		t.Fatalf("edges = %v, want 6 instantiates and 6 runs-on", edges)
	}
}

func TestProjectECSFixtureDeterministicUnderShuffledInput(t *testing.T) {
	snapshot, _ := captureFixture(t, "earlier-poc", nil)
	want := projectFixture(t, snapshot)
	wantHash := compileCanonical(t, want)
	random := rand.New(rand.NewSource(7))
	for iteration := 0; iteration < 20; iteration++ {
		shuffled := snapshot
		shuffled.Tasks = shuffledCopy(random, snapshot.Tasks)
		shuffled.ECSServices = shuffledCopy(random, snapshot.ECSServices)
		shuffled.TaskDefinitions = shuffledCopy(random, snapshot.TaskDefinitions)
		shuffled.Instances = shuffledCopy(random, snapshot.Instances)
		shuffled.CapacityProviders = shuffledCopy(random, snapshot.CapacityProviders)
		if got := compileCanonical(t, projectFixture(t, shuffled)); got != wantHash {
			t.Fatalf("shuffle %d changed the projection", iteration)
		}
	}
}

func shuffledCopy[T any](random *rand.Rand, values []T) []T {
	result := slices.Clone(values)
	random.Shuffle(len(result), func(i, j int) { result[i], result[j] = result[j], result[i] })
	return result
}

func TestCaptureECSListsEveryCluster(t *testing.T) {
	client := loadFixtureECS(t, "demo-shared")
	snapshot, err := capture(context.Background(), captureConfig{
		ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source",
	})
	if err != nil {
		t.Fatal(err)
	}
	if client.listClustersCalls != 1 || !slices.Equal(client.describedClusters, []string{"arn:aws:ecs:us-west-2:123456789001:cluster/agentshield-demo"}) || len(snapshot.Tasks) != 1 {
		t.Fatalf("ListClusters calls=%d described=%v tasks=%d", client.listClustersCalls, client.describedClusters, len(snapshot.Tasks))
	}
}

func TestCaptureECSSkipsTasksThatStopBeforeDescribe(t *testing.T) {
	client := loadFixtureECS(t, "demo-shared")
	gone := "arn:aws:ecs:us-west-2:123456789001:task/agentshield-demo/gone"
	client.listedTaskARNs = []string{gone}
	client.taskFailures = []ecstypes.Failure{{Arn: awsdk.String(gone), Reason: awsdk.String("MISSING")}}
	snapshot, err := capture(context.Background(), captureConfig{ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source"})
	if err != nil || len(snapshot.Tasks) != 0 {
		t.Fatalf("tasks=%d err=%v", len(snapshot.Tasks), err)
	}
	client.taskFailures = []ecstypes.Failure{{Arn: awsdk.String(gone), Reason: awsdk.String("ACCESS_DENIED")}}
	if _, err := capture(context.Background(), captureConfig{ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source"}); err == nil || !strings.Contains(err.Error(), "ACCESS_DENIED") {
		t.Fatalf("non-MISSING failure error = %v", err)
	}
}

func TestCaptureECSKeepsTasksUntilTheyStopRunning(t *testing.T) {
	client := loadFixtureECS(t, "demo-shared")
	client.tasks = client.tasks[:1]
	client.tasks[0].DesiredStatus = awsdk.String(string(ecstypes.DesiredStatusStopped))
	client.tasks[0].LastStatus = awsdk.String("RUNNING")
	snapshot, err := capture(context.Background(), captureConfig{ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source"})
	if err != nil || len(snapshot.Tasks) != 1 {
		t.Fatalf("draining tasks=%d err=%v", len(snapshot.Tasks), err)
	}
	client.tasks[0].LastStatus = awsdk.String("DEACTIVATING")
	snapshot, err = capture(context.Background(), captureConfig{ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source"})
	if err != nil || len(snapshot.Tasks) != 1 {
		t.Fatalf("deactivating tasks=%d err=%v", len(snapshot.Tasks), err)
	}
	client.tasks[0].LastStatus = awsdk.String("STOPPED")
	snapshot, err = capture(context.Background(), captureConfig{ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source"})
	if err != nil || len(snapshot.Tasks) != 0 {
		t.Fatalf("stopped tasks=%d err=%v", len(snapshot.Tasks), err)
	}
}

func TestCaptureECSSkipsRecentlyStoppedTasks(t *testing.T) {
	client := loadFixtureECS(t, "demo-shared")
	client.tasks[0].DesiredStatus = awsdk.String(string(ecstypes.DesiredStatusStopped))
	client.tasks[0].LastStatus = awsdk.String("STOPPED")
	snapshot, err := capture(context.Background(), captureConfig{ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source"})
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Tasks) != 0 {
		t.Fatalf("tasks = %#v, want no stopped tasks", snapshot.Tasks)
	}
}

func TestCaptureECSRejectsUnexpectedCapacityProviderFailures(t *testing.T) {
	client := loadFixtureECS(t, "demo-shared")
	client.capacityProviderFailures = []ecstypes.Failure{{Arn: awsdk.String("agentshield-demo-nitro"), Reason: awsdk.String("ACCESS_DENIED")}}
	_, err := capture(context.Background(), captureConfig{ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source"})
	if err == nil || !strings.Contains(err.Error(), "ACCESS_DENIED") {
		t.Fatalf("capacity provider failure error = %v", err)
	}
}

func TestNormalizeECSServiceDeploymentOrderIsDeterministic(t *testing.T) {
	cluster := activeCluster("arn:aws:ecs:us-west-2:123456789001:cluster/agentshield-demo", nil)
	deployments := []ecstypes.Deployment{
		{Status: awsdk.String("ACTIVE"), TaskDefinition: awsdk.String("arn:aws:ecs:us-west-2:123456789001:task-definition/demo:1"), RolloutState: ecstypes.DeploymentRolloutStateFailed, DesiredCount: 2, RunningCount: 1},
		{Status: awsdk.String("ACTIVE"), TaskDefinition: awsdk.String("arn:aws:ecs:us-west-2:123456789001:task-definition/demo:1"), RolloutState: ecstypes.DeploymentRolloutStateInProgress, DesiredCount: 2, RunningCount: 2},
	}
	service := ecstypes.Service{
		ServiceArn: awsdk.String("arn:aws:ecs:us-west-2:123456789001:service/agentshield-demo/api"), ServiceName: awsdk.String("api"),
		CreatedAt: awsdk.Time(time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)), Status: awsdk.String("ACTIVE"), Deployments: deployments,
	}
	capture := ecsCapture{partition: "aws", region: "us-west-2", sourceID: "source"}
	first, err := capture.normalizeService(context.Background(), ECSCluster{Name: awsdk.ToString(cluster.ClusterName), ARN: awsdk.ToString(cluster.ClusterArn)}, service)
	if err != nil {
		t.Fatal(err)
	}
	service.Deployments = slices.Clone(deployments)
	slices.Reverse(service.Deployments)
	second, err := capture.normalizeService(context.Background(), ECSCluster{Name: awsdk.ToString(cluster.ClusterName), ARN: awsdk.ToString(cluster.ClusterArn)}, service)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != second.Revision {
		t.Fatalf("deployment order changed revision: %s != %s", first.Revision, second.Revision)
	}
}

func TestECSServiceIdentityDistinguishesRecreation(t *testing.T) {
	cluster := activeCluster("arn:aws:ecs:us-west-2:123456789001:cluster/agentshield-demo", nil)
	createdAt := time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)
	service := ecstypes.Service{
		ServiceArn:  awsdk.String("arn:aws:ecs:us-west-2:123456789001:service/agentshield-demo/api"),
		ServiceName: awsdk.String("api"), CreatedAt: awsdk.Time(createdAt),
	}
	capture := ecsCapture{partition: "aws", region: "us-west-2", sourceID: "source"}
	first, err := capture.normalizeService(context.Background(), ECSCluster{Name: awsdk.ToString(cluster.ClusterName), ARN: awsdk.ToString(cluster.ClusterArn)}, service)
	if err != nil {
		t.Fatal(err)
	}
	service.CreatedAt = awsdk.Time(createdAt.Add(time.Minute))
	second, err := capture.normalizeService(context.Background(), ECSCluster{Name: awsdk.ToString(cluster.ClusterName), ARN: awsdk.ToString(cluster.ClusterArn)}, service)
	if err != nil {
		t.Fatal(err)
	}
	scope := ProjectionContext{Partition: "aws", Region: "us-west-2"}
	if first.Key() == second.Key() || serviceClaim(scope, first) == serviceClaim(scope, second) {
		t.Fatalf("recreated service reused identity: first=%q second=%q", first.Key(), second.Key())
	}
}

func TestNormalizeTaskDefinitionIgnoresMutableStatus(t *testing.T) {
	capture := ecsCapture{partition: "aws", region: "us-west-2", sourceID: "source"}
	definition := ecstypes.TaskDefinition{TaskDefinitionArn: awsdk.String("arn:aws:ecs:us-west-2:123456789001:task-definition/demo:1"), Family: awsdk.String("demo"), Revision: 1, Status: ecstypes.TaskDefinitionStatusActive}
	active, err := capture.normalizeTaskDefinition(definition)
	if err != nil {
		t.Fatal(err)
	}
	definition.Status = ecstypes.TaskDefinitionStatusInactive
	inactive, err := capture.normalizeTaskDefinition(definition)
	if err != nil {
		t.Fatal(err)
	}
	if active.Revision != inactive.Revision {
		t.Fatalf("mutable status changed cached definition revision: %s != %s", active.Revision, inactive.Revision)
	}
}

func TestProjectECSTaskUsesTaskRoleOverride(t *testing.T) {
	task, err := normalizeTask(context.Background(), ecstypes.Task{
		TaskArn: awsdk.String("arn:aws:ecs:us-west-2:123456789001:task/agentshield-demo/task-1"), ClusterArn: awsdk.String("arn:aws:ecs:us-west-2:123456789001:cluster/agentshield-demo"),
		TaskDefinitionArn: awsdk.String("arn:aws:ecs:us-west-2:123456789001:task-definition/demo:1"), Overrides: &ecstypes.TaskOverride{TaskRoleArn: awsdk.String("  arn:aws:iam::123456789001:role/override  ")},
	}, nil, "aws", "us-west-2", "source", nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := Project(ProjectionContext{Partition: "aws", Region: "us-west-2", SourceID: "source"}, Snapshot{
		Tasks: []Task{task}, TaskDefinitions: []ECSTaskDefinition{{ARN: task.TaskDefinitionARN, TaskRoleARN: "arn:aws:iam::123456789001:role/default", EventID: "definition-event"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resource := resourceByKind(t, result.Input, "aws/ecs-task")
	if resource.Attributes["aws/ecs-task-role-arn"] != "arn:aws:iam::123456789001:role/override" {
		t.Fatalf("task role = %q", resource.Attributes["aws/ecs-task-role-arn"])
	}
}

func TestCaptureECSCachesTaskDefinitions(t *testing.T) {
	client := loadFixtureECS(t, "demo-shared")
	cache := map[string]ECSTaskDefinition{}
	config := captureConfig{ec2: loadFixtureEC2(t, "demo-shared"), ecs: client, partition: "aws", region: "us-west-2", sourceID: "source", taskDefinitions: cache}
	first, err := capture(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	second, err := capture(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if client.taskDefinitionCalls != 1 || len(cache) != 1 || !reflect.DeepEqual(first.TaskDefinitions, second.TaskDefinitions) {
		t.Fatalf("DescribeTaskDefinition calls=%d cache=%d", client.taskDefinitionCalls, len(cache))
	}
	cache["arn:aws:ecs:us-west-2:123456789001:task-definition/unused:1"] = ECSTaskDefinition{}
	if _, err := capture(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	if len(cache) != 1 {
		t.Fatalf("unreferenced task definitions were kept: %d", len(cache))
	}
}

func TestCaptureECSTasksWithNitroSandbox(t *testing.T) {
	classifiers, err := classification.New(classification.Config{Classifiers: map[string][]classification.Rule{
		classification.UntrustedCode: {{Name: "coding-agents", Match: `resource.metadata.tags["WorkloadType"] == "CodingAgent"`}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := ecsCapture{client: fakeECS{}, classifiers: classifiers, partition: "aws", region: "us-east-1", sourceID: "source"}.run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Tasks) != 1 {
		t.Fatalf("tasks = %#v", inventory.Tasks)
	}
	got := inventory.Tasks[0]
	if got.ID != "task-1" || got.Name != "agentshield-demo-shared" || got.OwnerID != "111111111111" || got.IsolationMode != "CONFIDENTIAL_SANDBOX" || got.AttestationPolicyStatus != "CONFIGURED" {
		t.Fatalf("task = %#v", got)
	}
	if len(got.NetworkInterfaceIDs) != 1 || got.NetworkInterfaceIDs[0] != "eni-1" || got.Revision == "" || got.EventID == "" {
		t.Fatalf("task delivery fields = %#v", got)
	}
	if !reflect.DeepEqual(got.Classifications, []string{classification.UntrustedCode}) {
		t.Fatalf("classifications = %v", got.Classifications)
	}
	projected, err := Project(ProjectionContext{Partition: "aws", Region: "us-east-1", SourceID: "source"}, Snapshot{
		NetworkInterfaces: []NetworkInterface{{ID: "eni-1", OwnerID: got.OwnerID, EventID: "eni-event"}},
		Tasks:             []Task{got},
	})
	if err != nil {
		t.Fatal(err)
	}
	if name := resourceByKind(t, projected.Input, "aws/ecs-task").DisplayName; name != got.Name {
		t.Fatalf("task display name = %q, want %q", name, got.Name)
	}
}

func TestCaptureECSDoesNotRequestTagsWithoutClassifiers(t *testing.T) {
	if _, err := (ecsCapture{client: tagsForbiddenECS{fakeECS{}}, partition: "aws", region: "us-east-1", sourceID: "source"}).run(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureManagedInstancesTaskDefaultsToSharedIsolation(t *testing.T) {
	inventory, err := ecsCapture{client: defaultSharedECS{fakeECS{}}, partition: "aws", region: "us-east-1", sourceID: "source"}.run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Tasks) != 1 || inventory.Tasks[0].IsolationMode != string(ecstypes.IsolationModeShared) {
		t.Fatalf("tasks = %#v, want one SHARED task", inventory.Tasks)
	}
}

func TestProjectECSTaskTopologyAndIsolation(t *testing.T) {
	result, err := Project(ProjectionContext{Partition: "aws", Region: "us-east-1", SourceID: "source"}, Snapshot{
		NetworkInterfaces: []NetworkInterface{{ID: "eni-1", OwnerID: "111111111111", EventID: "eni-event"}},
		Tasks: []Task{{
			ID: "task-1", OwnerID: "111111111111", ClusterARN: "arn:aws:ecs:us-east-1:111111111111:cluster/agents",
			NetworkInterfaceIDs: []string{"eni-1"}, CapacityProviderName: "managed", LaunchType: "MANAGED_INSTANCES", IsolationMode: "CONFIDENTIAL_SANDBOX",
			AttestationPolicyStatus: "CONFIGURED", Classifications: []string{classification.UntrustedCode, classification.SensitiveData}, EventID: "task-event",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resource := resourceByKind(t, result.Input, "aws/ecs-task")
	if resource.Attributes["aws/ecs-isolation-mode"] != "CONFIDENTIAL_SANDBOX" || resource.Attributes["aws/ecs-attestation-policy-status"] != "CONFIGURED" {
		t.Fatalf("task attributes = %#v", resource.Attributes)
	}
	if resource.Attributes[classification.AttributePrefix+classification.UntrustedCode] != "true" {
		t.Fatalf("task attributes = %#v", resource.Attributes)
	}
	authoring, err := graph.DecodeResourceAuthoringContext(resource.Attributes[graph.ResourceAuthoringContextAttribute])
	if err != nil {
		t.Fatal(err)
	}
	wantAuthoring := map[string]string{
		"aws/ecs-capacity-provider":                                   "managed",
		"aws/ecs-launch-type":                                         "MANAGED_INSTANCES",
		"aws/ecs-isolation-mode":                                      "CONFIDENTIAL_SANDBOX",
		"aws/ecs-attestation-policy-status":                           "CONFIGURED",
		classification.AttributePrefix + classification.UntrustedCode: "true",
		classification.AttributePrefix + classification.SensitiveData: "true",
	}
	if !reflect.DeepEqual(authoring.Attributes, wantAuthoring) || string(authoring.Context) != `{}` {
		t.Fatalf("task authoring context = %#v", authoring)
	}
	if len(result.Input.Relationships) != 1 || result.Input.Relationships[0].Predicate != graph.PredicateBackedBy || result.Input.Relationships[0].Object.ImmutableKey != "aws/ec2/us-east-1/network-interface/eni-1" {
		t.Fatalf("task relationships = %#v", result.Input.Relationships)
	}
	compileCanonical(t, result.Input)
}

func TestProjectECSDoesNotAssociateStandaloneTaskByGroup(t *testing.T) {
	result, err := Project(ProjectionContext{Partition: "aws", Region: "us-east-1", SourceID: "source"}, Snapshot{
		ECSServices: []ECSService{{
			Name: "api", ARN: "arn:aws:ecs:us-east-1:111111111111:service/agents/api", OwnerID: "111111111111",
			ClusterName: "agents", ClusterARN: "arn:aws:ecs:us-east-1:111111111111:cluster/agents", CreatedAt: "2026-12-08T12:00:00Z", EventID: "service-event",
		}},
		Tasks: []Task{{
			ID: "task-1", OwnerID: "111111111111", ClusterARN: "arn:aws:ecs:us-east-1:111111111111:cluster/agents",
			Group: "service:api", EventID: "task-event",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, relationship := range result.Input.Relationships {
		if relationship.RuleID == "aws.ecs.service-instantiates-task" {
			t.Fatalf("standalone task associated with service: %#v", relationship)
		}
	}
}

func TestECSIdentityKeysPreserveCaseAndEscape(t *testing.T) {
	normalize := IdentitySchemeDefinition().Normalize
	claim := ecsClaim(ProjectionContext{Partition: "aws", Region: "us-west-2"}, "123456789001", "service", "Demo_Cluster/Coding-Agent")
	if claim.ImmutableKey != "aws/ecs/us-west-2/service/Demo_Cluster%2FCoding-Agent" {
		t.Fatalf("service key = %q", claim.ImmutableKey)
	}
	normalized, err := normalize(claim)
	if err != nil || normalized.ImmutableKey != claim.ImmutableKey {
		t.Fatalf("normalized = %q, %v", normalized.ImmutableKey, err)
	}
	// Two services differing only by case keep distinct keys.
	lower, err := normalize(ecsClaim(ProjectionContext{Partition: "aws", Region: "us-west-2"}, "123456789001", "service", "demo_cluster/coding-agent"))
	if err != nil || lower.ImmutableKey == normalized.ImmutableKey {
		t.Fatalf("case-different services collide: %q, %v", lower.ImmutableKey, err)
	}
	// The scheme still lowercases EC2 IDs.
	ec2Claim, err := normalize(graph.IdentityClaim{Scheme: resourceScheme, AuthorityID: "123456789001", ImmutableKey: "AWS/EC2/US-WEST-2/instance/I-ABC"})
	if err != nil || ec2Claim.ImmutableKey != "aws/ec2/us-west-2/instance/i-abc" {
		t.Fatalf("EC2 key = %q, %v", ec2Claim.ImmutableKey, err)
	}
	for _, key := range []string{
		"aws/ecs/us-west-2/service/a/b",           // unescaped "/"
		"aws/ecs/us-west-2/service/a%2fb",         // non-canonical escape
		"aws/ecs/us-west-2/service/a%41",          // escaped safe byte
		"aws/ecs/us-west-2/service/a:b",           // unescaped ":"
		"aws/ecs/us-west-2/service/",              // empty
		"aws/ecs/us-west-2/task-definition/f%3A1", // not a resource type
		"aws/ecs/us-west-2/container/x",           // unknown type
	} {
		if _, err := normalize(graph.IdentityClaim{Scheme: resourceScheme, AuthorityID: "123456789001", ImmutableKey: key}); err == nil {
			t.Errorf("key %q was accepted", key)
		}
	}
}

// emptyECS answers every ECSAPI call with nothing, except DescribeClusters,
// which reports each requested cluster as ACTIVE. Fakes embed it and override
// what they need.
type emptyECS struct{}

func (emptyECS) ListClusters(context.Context, *ecs.ListClustersInput, ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	return &ecs.ListClustersOutput{}, nil
}

func (emptyECS) DescribeClusters(_ context.Context, input *ecs.DescribeClustersInput, _ ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error) {
	output := &ecs.DescribeClustersOutput{}
	for _, cluster := range input.Clusters {
		output.Clusters = append(output.Clusters, activeCluster(cluster, nil))
	}
	return output, nil
}

func (emptyECS) ListServices(context.Context, *ecs.ListServicesInput, ...func(*ecs.Options)) (*ecs.ListServicesOutput, error) {
	return &ecs.ListServicesOutput{}, nil
}

func (emptyECS) DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	return &ecs.DescribeServicesOutput{}, nil
}

func (emptyECS) ListTasks(context.Context, *ecs.ListTasksInput, ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	return &ecs.ListTasksOutput{}, nil
}

func (emptyECS) DescribeTasks(context.Context, *ecs.DescribeTasksInput, ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	return &ecs.DescribeTasksOutput{}, nil
}

func (emptyECS) DescribeTaskDefinition(context.Context, *ecs.DescribeTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
	return nil, context.Canceled
}

func (emptyECS) DescribeCapacityProviders(context.Context, *ecs.DescribeCapacityProvidersInput, ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error) {
	return &ecs.DescribeCapacityProvidersOutput{}, nil
}

func (emptyECS) DescribeContainerInstances(context.Context, *ecs.DescribeContainerInstancesInput, ...func(*ecs.Options)) (*ecs.DescribeContainerInstancesOutput, error) {
	return &ecs.DescribeContainerInstancesOutput{}, nil
}

// activeCluster turns a cluster name or ARN into an ACTIVE cluster. A bare
// name gets the fixtures' account and region.
func activeCluster(nameOrARN string, providers []string) ecstypes.Cluster {
	name := nameOrARN[strings.LastIndex(nameOrARN, "/")+1:]
	clusterARN := nameOrARN
	if !strings.HasPrefix(nameOrARN, "arn:") {
		clusterARN = "arn:aws:ecs:us-west-2:123456789001:cluster/" + name
	}
	return ecstypes.Cluster{ClusterArn: awsdk.String(clusterARN), ClusterName: awsdk.String(name), Status: awsdk.String("ACTIVE"), CapacityProviders: providers}
}

type fakeECS struct{ emptyECS }

type tagsForbiddenECS struct{ fakeECS }
type defaultSharedECS struct{ fakeECS }

func (client tagsForbiddenECS) DescribeTasks(ctx context.Context, input *ecs.DescribeTasksInput, options ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	if len(input.Include) != 0 {
		return nil, context.Canceled
	}
	return client.fakeECS.DescribeTasks(ctx, input, options...)
}

func (client defaultSharedECS) DescribeTasks(ctx context.Context, input *ecs.DescribeTasksInput, options ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	output, err := client.fakeECS.DescribeTasks(ctx, input, options...)
	if err != nil {
		return nil, err
	}
	output.Tasks[0].LaunchType = ecstypes.LaunchTypeManagedInstances
	output.Tasks[0].TrustedExecutionSummary = nil
	return output, nil
}

func (fakeECS) ListClusters(context.Context, *ecs.ListClustersInput, ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	return &ecs.ListClustersOutput{ClusterArns: []string{"arn:aws:ecs:us-east-1:111111111111:cluster/agents"}}, nil
}

func (fakeECS) ListTasks(_ context.Context, input *ecs.ListTasksInput, _ ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	if input.DesiredStatus != ecstypes.DesiredStatusRunning {
		return &ecs.ListTasksOutput{}, nil
	}
	return &ecs.ListTasksOutput{TaskArns: []string{"arn:aws:ecs:us-east-1:111111111111:task/agents/task-1"}}, nil
}

func (fakeECS) DescribeTasks(context.Context, *ecs.DescribeTasksInput, ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	return &ecs.DescribeTasksOutput{Tasks: []ecstypes.Task{{
		TaskArn:       awsdk.String("arn:aws:ecs:us-east-1:111111111111:task/agents/task-1"),
		ClusterArn:    awsdk.String("arn:aws:ecs:us-east-1:111111111111:cluster/agents"),
		DesiredStatus: awsdk.String(string(ecstypes.DesiredStatusRunning)),
		LastStatus:    awsdk.String("RUNNING"),
		Group:         awsdk.String("family:agentshield-demo-shared"),
		Attachments: []ecstypes.Attachment{{Type: awsdk.String("ElasticNetworkInterface"), Details: []ecstypes.KeyValuePair{{
			Name: awsdk.String("networkInterfaceId"), Value: awsdk.String("eni-1"),
		}}}},
		TrustedExecutionSummary: &ecstypes.TrustedExecutionSummary{
			IsolationMode: ecstypes.IsolationModeConfidentialSandbox, AttestationPolicyStatus: ecstypes.AttestationPolicyStatusConfigured,
		},
		Tags: []ecstypes.Tag{{Key: awsdk.String("WorkloadType"), Value: awsdk.String("CodingAgent")}},
	}}}, nil
}

// fixtureECS serves the redacted Describe* responses in testdata/ecs/<name>.
// It has no cluster capture, so clusters are derived from the tasks and use
// the capacity providers that name them.
type fixtureECS struct {
	services                 []ecstypes.Service
	tasks                    []ecstypes.Task
	taskDefinitions          []ecs.DescribeTaskDefinitionOutput
	capacityProviders        []ecstypes.CapacityProvider
	containerInstances       []ecstypes.ContainerInstance
	listedTaskARNs           []string
	taskFailures             []ecstypes.Failure
	capacityProviderFailures []ecstypes.Failure

	listClustersCalls   int
	describedClusters   []string
	taskDefinitionCalls int
}

func loadFixtureECS(t *testing.T, name string) *fixtureECS {
	t.Helper()
	client := &fixtureECS{}
	readFixture(t, name, "describe-services.json", &client.services)
	readFixture(t, name, "describe-tasks.json", &client.tasks)
	readFixture(t, name, "describe-task-definitions.json", &client.taskDefinitions)
	readFixture(t, name, "describe-capacity-providers.json", &client.capacityProviders)
	readFixture(t, name, "describe-container-instances.json", &client.containerInstances)
	return client
}

func readFixture(t *testing.T, name, file string, target any) {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "ecs", name, file))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(content, target); err != nil {
		t.Fatalf("decode %s/%s: %v", name, file, err)
	}
}

func (f *fixtureECS) ListClusters(context.Context, *ecs.ListClustersInput, ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	f.listClustersCalls++
	var arns []string
	for _, task := range f.tasks {
		arns = append(arns, awsdk.ToString(task.ClusterArn))
	}
	return &ecs.ListClustersOutput{ClusterArns: uniqueSorted(arns)}, nil
}

func (f *fixtureECS) DescribeClusters(_ context.Context, input *ecs.DescribeClustersInput, _ ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error) {
	output := &ecs.DescribeClustersOutput{}
	for _, requested := range input.Clusters {
		f.describedClusters = append(f.describedClusters, requested)
		cluster := activeCluster(requested, nil)
		found := false
		for _, task := range f.tasks {
			found = found || awsdk.ToString(task.ClusterArn) == awsdk.ToString(cluster.ClusterArn)
		}
		if !found {
			output.Failures = append(output.Failures, ecstypes.Failure{Arn: cluster.ClusterArn, Reason: awsdk.String("MISSING")})
			continue
		}
		for _, provider := range f.capacityProviders {
			if awsdk.ToString(provider.Cluster) == awsdk.ToString(cluster.ClusterName) {
				cluster.CapacityProviders = append(cluster.CapacityProviders, awsdk.ToString(provider.Name))
			}
		}
		output.Clusters = append(output.Clusters, cluster)
	}
	return output, nil
}

func (f *fixtureECS) ListServices(_ context.Context, input *ecs.ListServicesInput, _ ...func(*ecs.Options)) (*ecs.ListServicesOutput, error) {
	output := &ecs.ListServicesOutput{}
	for _, service := range f.services {
		if awsdk.ToString(service.ClusterArn) == awsdk.ToString(input.Cluster) {
			output.ServiceArns = append(output.ServiceArns, awsdk.ToString(service.ServiceArn))
		}
	}
	return output, nil
}

func (f *fixtureECS) DescribeServices(_ context.Context, input *ecs.DescribeServicesInput, _ ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	output := &ecs.DescribeServicesOutput{}
	for _, service := range f.services {
		if slices.Contains(input.Services, awsdk.ToString(service.ServiceArn)) {
			if len(input.Include) == 0 {
				service.Tags = nil
			}
			output.Services = append(output.Services, service)
		}
	}
	return output, nil
}

func (f *fixtureECS) ListTasks(_ context.Context, input *ecs.ListTasksInput, _ ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	if f.listedTaskARNs != nil {
		return &ecs.ListTasksOutput{TaskArns: slices.Clone(f.listedTaskARNs)}, nil
	}
	output := &ecs.ListTasksOutput{}
	for _, task := range f.tasks {
		if awsdk.ToString(task.ClusterArn) == awsdk.ToString(input.Cluster) &&
			(input.DesiredStatus == "" || strings.EqualFold(awsdk.ToString(task.DesiredStatus), string(input.DesiredStatus))) {
			output.TaskArns = append(output.TaskArns, awsdk.ToString(task.TaskArn))
		}
	}
	return output, nil
}

func (f *fixtureECS) DescribeTasks(_ context.Context, input *ecs.DescribeTasksInput, _ ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	output := &ecs.DescribeTasksOutput{Failures: f.taskFailures}
	for _, task := range f.tasks {
		if slices.Contains(input.Tasks, awsdk.ToString(task.TaskArn)) {
			if len(input.Include) == 0 {
				task.Tags = nil
			}
			output.Tasks = append(output.Tasks, task)
		}
	}
	return output, nil
}

func (f *fixtureECS) DescribeTaskDefinition(_ context.Context, input *ecs.DescribeTaskDefinitionInput, _ ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
	f.taskDefinitionCalls++
	for _, output := range f.taskDefinitions {
		if awsdk.ToString(output.TaskDefinition.TaskDefinitionArn) == awsdk.ToString(input.TaskDefinition) {
			return &ecs.DescribeTaskDefinitionOutput{TaskDefinition: output.TaskDefinition}, nil
		}
	}
	return nil, &ecstypes.ClientException{Message: awsdk.String("Unable to describe task definition.")}
}

func (f *fixtureECS) DescribeCapacityProviders(_ context.Context, input *ecs.DescribeCapacityProvidersInput, _ ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error) {
	// Like ECS, accept only a cluster name here.
	if strings.Contains(awsdk.ToString(input.Cluster), ":") {
		return nil, &ecstypes.ClientException{Message: awsdk.String("cluster name must match ^[a-zA-Z0-9\\-_]+$")}
	}
	return &ecs.DescribeCapacityProvidersOutput{CapacityProviders: f.capacityProviders, Failures: f.capacityProviderFailures}, nil
}

func (f *fixtureECS) DescribeContainerInstances(_ context.Context, input *ecs.DescribeContainerInstancesInput, _ ...func(*ecs.Options)) (*ecs.DescribeContainerInstancesOutput, error) {
	output := &ecs.DescribeContainerInstancesOutput{}
	for _, instance := range f.containerInstances {
		if slices.Contains(input.ContainerInstances, awsdk.ToString(instance.ContainerInstanceArn)) {
			output.ContainerInstances = append(output.ContainerInstances, instance)
		}
	}
	return output, nil
}

// fixtureEC2 returns the fixture's Managed Instances hosts only when the
// caller asks for managed resources, as EC2 does.
type fixtureEC2 struct {
	reservations []ec2types.Reservation
}

func loadFixtureEC2(t *testing.T, name string) *fixtureEC2 {
	t.Helper()
	client := &fixtureEC2{}
	readFixture(t, name, "describe-instances.json", &client.reservations)
	return client
}

func (f *fixtureEC2) DescribeInstances(_ context.Context, input *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	if !awsdk.ToBool(input.IncludeManagedResources) {
		return &ec2.DescribeInstancesOutput{}, nil
	}
	return &ec2.DescribeInstancesOutput{Reservations: f.reservations}, nil
}

func (f *fixtureEC2) DescribeNetworkInterfaces(context.Context, *ec2.DescribeNetworkInterfacesInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	return &ec2.DescribeNetworkInterfacesOutput{}, nil
}

func (f *fixtureEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{}, nil
}
