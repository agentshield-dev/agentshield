package aws

import (
	"github.com/agentshield-dev/agentshield/pkg/discovery"
	"github.com/agentshield-dev/agentshield/pkg/remediation"
)

// ResourceSettings describes the provider fields emitted by the AWS projector.
func ResourceSettings() []discovery.ResourceSettingDefinition {
	isolationValues := []discovery.ResourceSettingValue{
		{Value: "SHARED", Description: "The task shares its underlying EC2 instance with other tasks."},
		{Value: "ISOLATED_SANDBOX", Description: "The task runs in a Nitro Sandbox isolated from other tasks.", Satisfies: []remediation.Intent{remediation.IntentWorkloadRequireIsolation}},
		{Value: "CONFIDENTIAL_SANDBOX", Description: "The task runs in an isolated Nitro Sandbox with host confidentiality and cryptographic attestation.", Satisfies: []remediation.Intent{remediation.IntentWorkloadRequireIsolation}},
	}
	launchValues := []discovery.ResourceSettingValue{
		{Value: "EC2", Description: "The task uses customer-managed EC2 capacity."},
		{Value: "FARGATE", Description: "The task uses AWS Fargate capacity."},
		{Value: "EXTERNAL", Description: "The task uses external capacity."},
		{Value: "MANAGED_INSTANCES", Description: "The task uses ECS Managed Instances capacity."},
	}
	return []discovery.ResourceSettingDefinition{
		{PluginID: PluginID, ResourceKinds: []string{"aws/ecs-service", "aws/ecs-task"}, Attribute: "aws/ecs-configured-isolation-mode", Description: "Isolation mode configured by the service task definition; omitted Managed Instances configuration defaults to SHARED.", DefaultValue: "SHARED", Values: isolationValues},
		{PluginID: PluginID, ResourceKinds: []string{"aws/ecs-task"}, Attribute: "aws/ecs-isolation-mode", Description: "Isolation mode reported by the running task; a missing trusted execution summary on Managed Instances is normalized to SHARED.", DefaultValue: "SHARED", Values: isolationValues},
		{PluginID: PluginID, ResourceKinds: []string{"aws/ecs-task"}, Attribute: "aws/ecs-attestation-policy-status", Description: "Whether the running confidential task reports a configured attestation policy.", Values: []discovery.ResourceSettingValue{{Value: "CONFIGURED", Description: "An attestation policy is configured for the task."}}},
		{PluginID: PluginID, ResourceKinds: []string{"aws/ecs-service", "aws/ecs-task"}, Attribute: "aws/ecs-launch-type", Description: "Compute launch type reported by ECS.", Values: launchValues},
		{PluginID: PluginID, ResourceKinds: []string{"aws/ecs-capacity-provider"}, Attribute: "aws/ecs-nitro-enclaves-enabled", Description: "Whether the Managed Instances capacity provider enables EC2 Nitro Enclaves; this is separate from ECS task sandbox isolation.", DefaultValue: "false", Values: []discovery.ResourceSettingValue{{Value: "false", Description: "Nitro Enclaves are not enabled on capacity instances."}, {Value: "true", Description: "Nitro Enclaves are enabled on capacity instances."}}},
	}
}
