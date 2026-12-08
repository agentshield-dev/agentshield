package aws

import (
	"context"
	"testing"

	"github.com/agentshield-dev/agentshield/pkg/remediation"
)

func TestNitroIsolationAdvisory(t *testing.T) {
	plugin, err := New(Config{Partition: "aws", Region: "us-east-1", SourceID: "aws/aws/111111111111/us-east-1", EC2: &failingEC2{}, ECS: fakeECS{}})
	if err != nil {
		t.Fatal(err)
	}
	suggestion := remediation.Suggestion{Intent: remediation.IntentWorkloadRequireIsolation, TargetEntityIDs: []string{"target"}, SupportingIDs: []string{"evidence"}}
	proposal, err := remediation.NewProposal("finding", "analysis", 1, suggestion, remediation.Target{
		EntityID: "target", Kind: "aws/ecs-service", Identity: serviceClaim(ProjectionContext{Partition: "aws", Region: "us-east-1"}, ECSService{Name: "coding-agent", ClusterName: "agents", CreatedAt: "2026-11-23T18:07:03.404Z", OwnerID: "111111111111"}),
	}, []string{"evidence"})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := plugin.Plan(context.Background(), proposal, nitroIsolationActionID)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Mode != remediation.ModeAdvisoryOnly || plan.Advisory == "" {
		t.Fatalf("plan = %#v", plan)
	}
}
