package evals

import (
	"context"
	"testing"
	"time"

	"github.com/agentshield-dev/agentshield/pkg/classification"
	"github.com/agentshield-dev/agentshield/pkg/detector"
	"github.com/agentshield-dev/agentshield/pkg/graph"
	"github.com/agentshield-dev/agentshield/pkg/reasoning"
	"github.com/agentshield-dev/agentshield/pkg/remediation"
	"github.com/agentshield-dev/agentshield/pkg/state"
	awsplugin "github.com/agentshield-dev/agentshield/plugins/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
)

func TestNitroIsolationExperience(t *testing.T) {
	classifiers, err := classification.LoadFile("nitro-classifiers.yaml")
	if err != nil {
		t.Fatal(err)
	}
	classes, err := classifiers.Classify(context.Background(), &classification.Resource{
		Kind: "aws/ecs-service", Name: "coding-agent", Metadata: &classification.Metadata{Tags: map[string]string{"WorkloadType": "CodingAgent"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	definitionARN := "arn:aws:ecs:us-east-1:111111111111:task-definition/coding-agent:1"
	projected, err := awsplugin.Project(awsplugin.ProjectionContext{Partition: "aws", Region: "us-east-1", SourceID: "aws/aws/111111111111/us-east-1"}, awsplugin.Snapshot{
		ECSServices: []awsplugin.ECSService{{
			Name: "coding-agent", ARN: "arn:aws:ecs:us-east-1:111111111111:service/agents/coding-agent", OwnerID: "111111111111",
			ClusterName: "agents", ClusterARN: "arn:aws:ecs:us-east-1:111111111111:cluster/agents", TaskDefinitionARN: definitionARN,
			Classifications: classes, EventID: "service-evidence",
		}},
		TaskDefinitions: []awsplugin.ECSTaskDefinition{{ARN: definitionARN, OwnerID: "111111111111", Family: "coding-agent", FamilyRevision: 1, IsolationMode: "SHARED"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	registry := graph.NewRegistry()
	if err := registry.Register(awsplugin.IdentitySchemeDefinition()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := graph.NewCompiler(registry).Compile(projected.Input)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := detector.New(detector.DefaultConfig(), detector.Ruleset{ID: "nitro-eval", Rules: []detector.Rule{{
		ID: "untrusted-code-requires-isolation", Revision: 1, InputVersion: detector.InputVersion,
		PluginID: awsplugin.PluginID, Type: "resource", Kind: "aws/ecs-service",
		Expression: `attributes["agentshield/classification/untrusted-code"] == "true" && attributes["aws/ecs-configured-isolation-mode"] == "SHARED"`,
		Risk:       detector.RiskHigh, Reasons: []string{"untrusted_code_requires_isolation"}, RemediationIntent: remediation.IntentWorkloadRequireIsolation,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Detect(context.Background(), graph.Snapshot{}, snapshot, time.Date(2026, time.November, 19, 12, 0, 0, 0, time.UTC))
	if err != nil || len(result.Signals) != 1 {
		t.Fatalf("signals = %#v, error = %v", result.Signals, err)
	}
	findings, err := reasoning.RuleFindings(reasoning.Evaluation{
		Window:      reasoning.ChangeWindow{Checkpoint: state.GraphCheckpoint{View: state.GraphView{Revision: 1, Snapshot: snapshot}}},
		RuleSignals: result.Signals,
	}, time.Date(2026, time.November, 19, 12, 0, 1, 0, time.UTC))
	if err != nil || len(findings) != 1 || len(findings[0].Remediations) != 1 {
		t.Fatalf("findings = %#v, error = %v", findings, err)
	}
	proposal := findings[0].Remediations[0]
	provider, err := awsplugin.New(awsplugin.Config{
		Partition: "aws", Region: "us-east-1", SourceID: "aws/aws/111111111111/us-east-1", EC2: evalEC2{}, ECS: evalECS{},
	})
	if err != nil {
		t.Fatal(err)
	}
	remediations, err := remediation.NewRegistry(remediation.Registration{ProviderID: "aws", SourceID: provider.SourceID(), Provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	candidates, err := remediations.Candidates(proposal)
	if err != nil || len(candidates) != 1 || candidates[0].Mode != remediation.ModeAdvisoryOnly {
		t.Fatalf("candidates = %#v, error = %v", candidates, err)
	}
	selected, action, err := remediations.Provider(proposal, candidates[0].ProviderID, candidates[0].SourceID, candidates[0].ActionID)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := selected.Plan(context.Background(), proposal, action.ID)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Mode != remediation.ModeAdvisoryOnly || plan.Advisory == "" {
		t.Fatalf("plan = %#v", plan)
	}
}

type evalEC2 struct{}

func (evalEC2) DescribeNetworkInterfaces(context.Context, *ec2.DescribeNetworkInterfacesInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	return &ec2.DescribeNetworkInterfacesOutput{}, nil
}

func (evalEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{}, nil
}

func (evalEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{}, nil
}

type evalECS struct{}

func (evalECS) ListClusters(context.Context, *ecs.ListClustersInput, ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	return &ecs.ListClustersOutput{}, nil
}

func (evalECS) DescribeClusters(context.Context, *ecs.DescribeClustersInput, ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error) {
	return &ecs.DescribeClustersOutput{}, nil
}

func (evalECS) ListServices(context.Context, *ecs.ListServicesInput, ...func(*ecs.Options)) (*ecs.ListServicesOutput, error) {
	return &ecs.ListServicesOutput{}, nil
}

func (evalECS) DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	return &ecs.DescribeServicesOutput{}, nil
}

func (evalECS) DescribeTaskDefinition(context.Context, *ecs.DescribeTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
	return &ecs.DescribeTaskDefinitionOutput{}, nil
}

func (evalECS) DescribeCapacityProviders(context.Context, *ecs.DescribeCapacityProvidersInput, ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error) {
	return &ecs.DescribeCapacityProvidersOutput{}, nil
}

func (evalECS) DescribeContainerInstances(context.Context, *ecs.DescribeContainerInstancesInput, ...func(*ecs.Options)) (*ecs.DescribeContainerInstancesOutput, error) {
	return &ecs.DescribeContainerInstancesOutput{}, nil
}

func (evalECS) ListTasks(context.Context, *ecs.ListTasksInput, ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	return &ecs.ListTasksOutput{}, nil
}

func (evalECS) DescribeTasks(context.Context, *ecs.DescribeTasksInput, ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	return &ecs.DescribeTasksOutput{}, nil
}
