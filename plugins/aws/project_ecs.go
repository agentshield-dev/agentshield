package aws

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/agentshield-dev/agentshield/pkg/classification"
	"github.com/agentshield-dev/agentshield/pkg/graph"
	"github.com/agentshield-dev/agentshield/plugins/internal/projectkit"
)

// projectECS adds ECS clusters, capacity providers, services and tasks with
// their edges: cluster contains capacity provider and service, service
// instantiates task, task backed-by network interface and runs-on instance.
// Task definitions are not resources: their configured isolation mode and task
// role are projected onto the services and tasks that use them. An edge is
// emitted only when both ends are in the same snapshot.
func projectECS(scope ProjectionContext, snapshot Snapshot, interfaceIndex map[string]NetworkInterface, instanceIndex map[string]Instance, result *ProjectionResult) error {
	clusters := slices.Clone(snapshot.ECSClusters)
	providers := slices.Clone(snapshot.CapacityProviders)
	services := slices.Clone(snapshot.ECSServices)
	tasks := slices.Clone(snapshot.Tasks)
	slices.SortFunc(clusters, func(left, right ECSCluster) int { return strings.Compare(left.ARN, right.ARN) })
	slices.SortFunc(providers, func(left, right ECSCapacityProvider) int { return strings.Compare(left.Name, right.Name) })
	slices.SortFunc(services, func(left, right ECSService) int { return strings.Compare(left.ARN, right.ARN) })
	slices.SortFunc(tasks, func(left, right Task) int { return strings.Compare(left.ID, right.ID) })
	definitions := make(map[string]ECSTaskDefinition, len(snapshot.TaskDefinitions))
	for _, definition := range snapshot.TaskDefinitions {
		definitions[definition.ARN] = definition
	}
	clusterIndex := make(map[string]ECSCluster, len(clusters))
	for _, cluster := range clusters {
		if err := validateECS("cluster", cluster.Name, cluster.OwnerID, cluster.EventID); err != nil {
			return err
		}
		clusterIndex[cluster.ARN] = cluster
		attributes := stringAttributes(
			"aws/ecs-cluster-name", cluster.Name, "aws/ecs-cluster-arn", cluster.ARN, "aws/status", cluster.Status, "aws/region", scope.Region,
		)
		if len(cluster.CapacityProviders) > 0 {
			attributes["aws/ecs-capacity-providers"] = projectkit.MustCanonicalJSON(cluster.CapacityProviders)
		}
		result.Input.Resources = append(result.Input.Resources, graph.ResourceAssertion{
			Claim: clusterClaim(scope, cluster), Kind: "aws/ecs-cluster", DisplayName: cluster.Name, Attributes: attributes,
			PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.cluster", EvidenceIDs: []string{cluster.EventID},
		})
	}
	for _, provider := range providers {
		if err := validateECS("capacity provider", provider.Name, provider.OwnerID, provider.EventID); err != nil {
			return err
		}
		claim := capacityProviderClaim(scope, provider)
		attributes := stringAttributes(
			"aws/ecs-capacity-provider", provider.Name, "aws/ecs-capacity-provider-arn", provider.ARN,
			"aws/ecs-capacity-provider-type", provider.Type, "aws/ecs-cluster-name", provider.ClusterName,
			"aws/status", provider.Status, "aws/update-status", provider.UpdateStatus, "aws/region", scope.Region,
		)
		if provider.Type == "MANAGED_INSTANCES" {
			attributes["aws/ecs-nitro-enclaves-enabled"] = strconv.FormatBool(provider.NitroEnclavesEnabled)
		}
		result.Input.Resources = append(result.Input.Resources, graph.ResourceAssertion{
			Claim: claim, Kind: "aws/ecs-capacity-provider", DisplayName: provider.Name, Attributes: attributes,
			PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.capacity-provider", EvidenceIDs: []string{provider.EventID},
		})
		// Only a cluster-scoped provider (Managed Instances) belongs to one
		// cluster; FARGATE and FARGATE_SPOT are shared.
		for _, cluster := range clusters {
			if provider.ClusterName != "" && provider.ClusterName == cluster.Name {
				result.Input.Relationships = append(result.Input.Relationships, graph.RelationshipAssertion{
					Subject: clusterClaim(scope, cluster), Predicate: graph.PredicateContains, Object: claim, Qualifier: "ecs-capacity-provider",
					PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.cluster-contains-capacity-provider",
					EvidenceIDs: []string{cluster.EventID, provider.EventID},
				})
			}
		}
	}
	serviceIndex := make(map[string]ECSService, len(services))
	for _, service := range services {
		if err := validateECS("service", service.Name, service.OwnerID, service.EventID); err != nil {
			return err
		}
		if strings.TrimSpace(service.CreatedAt) == "" {
			return fmt.Errorf("AWS ECS service requires creation time")
		}
		for _, deployment := range service.Deployments {
			if deployment.ID != "" {
				serviceIndex[service.ClusterARN+"\x00"+service.Name+"\x00"+deployment.ID] = service
			}
		}
		claim := serviceClaim(scope, service)
		definition := definitions[service.TaskDefinitionARN]
		attributes := stringAttributes(
			"aws/ecs-service-name", service.Name, "aws/ecs-service-arn", service.ARN, "aws/ecs-cluster-arn", service.ClusterARN,
			"aws/ecs-created-at", service.CreatedAt,
			"aws/status", service.Status, "aws/ecs-task-definition-arn", service.TaskDefinitionARN,
			"aws/ecs-configured-isolation-mode", definition.IsolationMode, "aws/ecs-task-role-arn", definition.TaskRoleARN,
			"aws/ecs-launch-type", service.LaunchType, "aws/ecs-rollout-state", service.RolloutState(), "aws/region", scope.Region,
			"aws/ecs-desired-count", strconv.Itoa(int(service.DesiredCount)), "aws/ecs-running-count", strconv.Itoa(int(service.RunningCount)),
			"aws/ecs-pending-count", strconv.Itoa(int(service.PendingCount)), "aws/ecs-deployment-count", strconv.Itoa(len(service.Deployments)),
		)
		if len(service.CapacityProviders) == 1 {
			attributes["aws/ecs-capacity-provider"] = service.CapacityProviders[0]
		} else if len(service.CapacityProviders) > 1 {
			attributes["aws/ecs-capacity-providers"] = projectkit.MustCanonicalJSON(service.CapacityProviders)
		}
		addClassifications(attributes, service.Classifications)
		if err := addECSAuthoringContext(attributes); err != nil {
			return fmt.Errorf("project ECS service %s for rule authoring: %w", service.Key(), err)
		}
		evidenceIDs := []string{service.EventID}
		if definition.EventID != "" {
			evidenceIDs = append(evidenceIDs, definition.EventID)
		}
		result.Input.Resources = append(result.Input.Resources, graph.ResourceAssertion{
			Claim: claim, Kind: "aws/ecs-service", DisplayName: service.Name, Attributes: attributes,
			PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.service", EvidenceIDs: evidenceIDs,
		})
		if cluster, found := clusterIndex[service.ClusterARN]; found {
			result.Input.Relationships = append(result.Input.Relationships, graph.RelationshipAssertion{
				Subject: clusterClaim(scope, cluster), Predicate: graph.PredicateContains, Object: claim, Qualifier: "ecs-service",
				PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.cluster-contains-service",
				EvidenceIDs: []string{cluster.EventID, service.EventID},
			})
		}
	}
	for _, item := range tasks {
		if err := validateTask(item); err != nil {
			return err
		}
		claim := taskClaim(scope, item)
		definition := definitions[item.TaskDefinitionARN]
		taskRoleARN := firstNonempty(item.TaskRoleARN, definition.TaskRoleARN)
		attributes := stringAttributes(
			"aws/ecs-task-id", item.ID, "aws/ecs-cluster-arn", item.ClusterARN,
			"aws/ecs-task-definition-arn", item.TaskDefinitionARN, "aws/ecs-container-instance-arn", item.ContainerInstanceARN,
			"aws/availability-zone", item.AvailabilityZone, "aws/ecs-capacity-provider", item.CapacityProviderName,
			"aws/ecs-launch-type", item.LaunchType, "aws/desired-status", item.DesiredStatus,
			"aws/status", item.LastStatus, "aws/health-status", item.HealthStatus,
			"aws/ecs-isolation-mode", item.IsolationMode, "aws/ecs-attestation-policy-status", item.AttestationPolicyStatus,
			"aws/ecs-configured-isolation-mode", definition.IsolationMode, "aws/ecs-task-role-arn", taskRoleARN,
			"aws/ecs-service-name", item.ServiceName(), "aws/ecs-host-instance-id", item.HostInstanceID,
			"aws/region", scope.Region,
		)
		if item.Version > 0 {
			attributes["aws/ecs-version"] = strconv.FormatInt(item.Version, 10)
		}
		addClassifications(attributes, item.Classifications)
		if err := addECSAuthoringContext(attributes); err != nil {
			return fmt.Errorf("project ECS task %s for rule authoring: %w", item.ID, err)
		}
		var unresolved []string
		for _, interfaceID := range uniqueSorted(slices.Clone(item.NetworkInterfaceIDs)) {
			networkInterface, found := interfaceIndex[interfaceID]
			if !found {
				unresolved = append(unresolved, interfaceID)
				continue
			}
			result.Input.Relationships = append(result.Input.Relationships, graph.RelationshipAssertion{
				Subject: claim, Predicate: graph.PredicateBackedBy, Object: networkInterfaceClaim(scope, networkInterface), Qualifier: "network-interface",
				PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.task-backed-by-network-interface",
				EvidenceIDs: []string{item.EventID, networkInterface.EventID},
			})
		}
		if len(unresolved) > 0 {
			attributes["aws/unresolved-network-interface-ids"] = projectkit.MustCanonicalJSON(unresolved)
		}
		if service, found := serviceIndex[item.ClusterARN+"\x00"+item.ServiceName()+"\x00"+item.StartedBy]; found && item.ServiceName() != "" && item.StartedBy != "" {
			result.Input.Relationships = append(result.Input.Relationships, graph.RelationshipAssertion{
				Subject: serviceClaim(scope, service), Predicate: graph.PredicateInstantiates, Object: claim, Qualifier: "ecs-task",
				PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.service-instantiates-task",
				EvidenceIDs: []string{service.EventID, item.EventID},
			})
		}
		if host, found := instanceIndex[item.HostInstanceID]; found && item.HostInstanceID != "" {
			result.Input.Relationships = append(result.Input.Relationships, graph.RelationshipAssertion{
				Subject: claim, Predicate: graph.PredicateRunsOn, Object: instanceClaim(scope, host), Qualifier: "ecs-container-instance",
				PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.task-runs-on-instance",
				EvidenceIDs: []string{item.EventID, host.EventID},
			})
		}
		evidenceIDs := []string{item.EventID}
		if definition.EventID != "" {
			evidenceIDs = append(evidenceIDs, definition.EventID)
		}
		result.Input.Resources = append(result.Input.Resources, graph.ResourceAssertion{
			Claim: claim, Kind: "aws/ecs-task", DisplayName: firstNonempty(item.Name, item.ID), Attributes: attributes,
			PluginID: PluginID, SourceID: scope.SourceID, RuleID: "aws.ecs.task", EvidenceIDs: evidenceIDs,
		})
	}
	return nil
}

func addClassifications(attributes map[string]string, classifications []string) {
	for _, value := range classifications {
		attributes[classification.AttributePrefix+value] = "true"
	}
}

// ecsAuthoringKeys are the attributes a resource rule may read from an ECS
// service or task. Raw tags and payloads are never included.
var ecsAuthoringKeys = []string{
	"aws/ecs-capacity-provider",
	"aws/ecs-launch-type",
	"aws/ecs-isolation-mode",
	"aws/ecs-configured-isolation-mode",
	"aws/ecs-attestation-policy-status",
	classification.AttributePrefix + classification.UntrustedCode,
	classification.AttributePrefix + classification.SensitiveData,
}

func addECSAuthoringContext(attributes map[string]string) error {
	safe := make(map[string]string, len(ecsAuthoringKeys))
	for _, key := range ecsAuthoringKeys {
		if value := attributes[key]; value != "" {
			safe[key] = value
		}
	}
	context, err := graph.NewResourceAuthoringContext(map[string]any{}, safe)
	if err != nil {
		return err
	}
	attributes[graph.ResourceAuthoringContextAttribute] = projectkit.MustCanonicalJSON(context)
	return nil
}

func validateECS(what, name, ownerID, eventID string) error {
	if strings.TrimSpace(name) == "" || !validAccountID(ownerID) || strings.TrimSpace(eventID) == "" {
		return fmt.Errorf("AWS ECS %s requires name, owner account, and evidence event", what)
	}
	return nil
}
