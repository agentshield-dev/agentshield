package aws

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/agentshield-dev/agentshield/pkg/classification"
	awsdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

// ECSAPI is the subset of the ECS client used for inventory. Every call is
// read-only.
type ECSAPI interface {
	ListClusters(context.Context, *ecs.ListClustersInput, ...func(*ecs.Options)) (*ecs.ListClustersOutput, error)
	DescribeClusters(context.Context, *ecs.DescribeClustersInput, ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error)
	ListServices(context.Context, *ecs.ListServicesInput, ...func(*ecs.Options)) (*ecs.ListServicesOutput, error)
	DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error)
	ListTasks(context.Context, *ecs.ListTasksInput, ...func(*ecs.Options)) (*ecs.ListTasksOutput, error)
	DescribeTasks(context.Context, *ecs.DescribeTasksInput, ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error)
	DescribeTaskDefinition(context.Context, *ecs.DescribeTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error)
	DescribeCapacityProviders(context.Context, *ecs.DescribeCapacityProvidersInput, ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error)
	DescribeContainerInstances(context.Context, *ecs.DescribeContainerInstancesInput, ...func(*ecs.Options)) (*ecs.DescribeContainerInstancesOutput, error)
}

// failureMissing is the DescribeX failure reason for an object that was
// listed but is gone by the time it is described, such as a task that stopped
// in between. The next snapshot simply omits it.
const failureMissing = "MISSING"

// ecsCapture reads one coherent ECS inventory for a region.
type ecsCapture struct {
	client      ECSAPI
	classifiers *classification.Engine
	partition   string
	region      string
	sourceID    string
	// taskDefinitions caches normalized task definitions by ARN across polls.
	// A revision is immutable, so it is described once. May be nil.
	taskDefinitions map[string]ECSTaskDefinition
}

type ecsInventory struct {
	Clusters          []ECSCluster
	Services          []ECSService
	TaskDefinitions   []ECSTaskDefinition
	CapacityProviders []ECSCapacityProvider
	Tasks             []Task
}

func (c ecsCapture) run(ctx context.Context) (ecsInventory, error) {
	var result ecsInventory
	if c.client == nil {
		return result, nil
	}
	clusters, err := c.describeClusters(ctx)
	if err != nil {
		return ecsInventory{}, err
	}
	providers := map[string]ECSCapacityProvider{}
	definitionARNs := map[string]struct{}{}
	for _, cluster := range clusters {
		result.Clusters = append(result.Clusters, cluster)
		clusterProviders, err := c.describeCapacityProviders(ctx, cluster)
		if err != nil {
			return ecsInventory{}, err
		}
		for _, provider := range clusterProviders {
			providers[provider.Name] = provider
		}
		services, err := c.describeServices(ctx, cluster)
		if err != nil {
			return ecsInventory{}, err
		}
		for _, service := range services {
			definitionARNs[service.TaskDefinitionARN] = struct{}{}
			for _, deployment := range service.Deployments {
				definitionARNs[deployment.TaskDefinitionARN] = struct{}{}
			}
		}
		result.Services = append(result.Services, services...)
		tasks, err := c.describeTasks(ctx, cluster)
		if err != nil {
			return ecsInventory{}, err
		}
		for _, task := range tasks {
			definitionARNs[task.TaskDefinitionARN] = struct{}{}
		}
		result.Tasks = append(result.Tasks, tasks...)
	}
	for _, provider := range providers {
		result.CapacityProviders = append(result.CapacityProviders, provider)
	}
	delete(definitionARNs, "")
	result.TaskDefinitions, err = c.describeTaskDefinitions(ctx, definitionARNs)
	if err != nil {
		return ecsInventory{}, err
	}
	slices.SortFunc(result.Clusters, func(left, right ECSCluster) int { return strings.Compare(left.Name, right.Name) })
	slices.SortFunc(result.Services, func(left, right ECSService) int { return strings.Compare(left.Key(), right.Key()) })
	slices.SortFunc(result.TaskDefinitions, func(left, right ECSTaskDefinition) int { return strings.Compare(left.Key(), right.Key()) })
	slices.SortFunc(result.CapacityProviders, func(left, right ECSCapacityProvider) int { return strings.Compare(left.Name, right.Name) })
	slices.SortFunc(result.Tasks, func(left, right Task) int { return strings.Compare(left.ID, right.ID) })
	return result, nil
}

// describeClusters returns every active cluster in the region.
func (c ecsCapture) describeClusters(ctx context.Context) ([]ECSCluster, error) {
	var names []string
	paginator := ecs.NewListClustersPaginator(c.client, &ecs.ListClustersInput{MaxResults: awsdk.Int32(100)})
	for paginator.HasMorePages() {
		page, err := nextECSPage(ctx, paginator.NextPage)
		if err != nil {
			return nil, fmt.Errorf("list ECS clusters in %s: %w", c.region, err)
		}
		names = append(names, page.ClusterArns...)
	}
	var result []ECSCluster
	for start := 0; start < len(names); start += 100 {
		batch := names[start:min(start+100, len(names))]
		output, err := nextECSPage(ctx, func(ctx context.Context, options ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error) {
			return c.client.DescribeClusters(ctx, &ecs.DescribeClustersInput{Clusters: batch}, options...)
		})
		if err != nil {
			return nil, fmt.Errorf("describe ECS clusters in %s: %w", c.region, err)
		}
		for _, failure := range output.Failures {
			if !strings.EqualFold(awsdk.ToString(failure.Reason), failureMissing) {
				return nil, fmt.Errorf("describe ECS cluster %s in %s: %s", awsdk.ToString(failure.Arn), c.region, awsdk.ToString(failure.Reason))
			}
		}
		for _, value := range output.Clusters {
			if strings.EqualFold(awsdk.ToString(value.Status), "INACTIVE") {
				continue
			}
			item, err := c.normalizeCluster(value)
			if err != nil {
				return nil, err
			}
			result = append(result, item)
		}
	}
	return result, nil
}

func (c ecsCapture) normalizeCluster(value types.Cluster) (ECSCluster, error) {
	parsed, err := c.parseARN("cluster", awsdk.ToString(value.ClusterArn))
	if err != nil {
		return ECSCluster{}, err
	}
	item := ECSCluster{
		Name: awsdk.ToString(value.ClusterName), ARN: awsdk.ToString(value.ClusterArn), OwnerID: parsed.AccountID,
		Status: awsdk.ToString(value.Status), CapacityProviders: uniqueSorted(slices.Clone(value.CapacityProviders)),
	}
	if item.Name == "" {
		return ECSCluster{}, fmt.Errorf("ECS cluster %s has no name", item.ARN)
	}
	return item, finalize(&item, &item.Revision, &item.EventID, c.sourceID, clustersCollection(c.region), item.Name)
}

// describeCapacityProviders describes by cluster, because the API rejects
// capacityProviders and cluster together, and keeps the providers the cluster
// uses or owns.
func (c ecsCapture) describeCapacityProviders(ctx context.Context, cluster ECSCluster) ([]ECSCapacityProvider, error) {
	var result []ECSCapacityProvider
	var token *string
	for {
		output, err := nextECSPage(ctx, func(ctx context.Context, options ...func(*ecs.Options)) (*ecs.DescribeCapacityProvidersOutput, error) {
			// This API takes the cluster name; it rejects an ARN.
			return c.client.DescribeCapacityProviders(ctx, &ecs.DescribeCapacityProvidersInput{Cluster: &cluster.Name, NextToken: token}, options...)
		})
		if err != nil {
			return nil, fmt.Errorf("describe ECS capacity providers for cluster %s: %w", cluster.Name, err)
		}
		if err := unexpectedFailures("capacity providers", cluster.Name, output.Failures); err != nil {
			return nil, err
		}
		for _, value := range output.CapacityProviders {
			name := awsdk.ToString(value.Name)
			if awsdk.ToString(value.Cluster) != cluster.Name && !slices.Contains(cluster.CapacityProviders, name) {
				continue
			}
			parsed, err := c.parseARN("capacity-provider", awsdk.ToString(value.CapacityProviderArn))
			if err != nil {
				return nil, err
			}
			item := ECSCapacityProvider{
				Name: name, ARN: awsdk.ToString(value.CapacityProviderArn), OwnerID: parsed.AccountID,
				ClusterName: awsdk.ToString(value.Cluster), Status: string(value.Status), Type: string(value.Type), UpdateStatus: string(value.UpdateStatus),
			}
			if value.ManagedInstancesProvider != nil && value.ManagedInstancesProvider.InstanceLaunchTemplate != nil {
				item.NitroEnclavesEnabled = awsdk.ToBool(value.ManagedInstancesProvider.InstanceLaunchTemplate.NitroEnclavesEnabled)
			}
			if err := finalize(&item, &item.Revision, &item.EventID, c.sourceID, capacityProvidersCollection(c.region), item.Name); err != nil {
				return nil, err
			}
			result = append(result, item)
		}
		if token = output.NextToken; token == nil || *token == "" {
			return result, nil
		}
	}
}

func (c ecsCapture) describeServices(ctx context.Context, cluster ECSCluster) ([]ECSService, error) {
	var arns []string
	paginator := ecs.NewListServicesPaginator(c.client, &ecs.ListServicesInput{Cluster: &cluster.ARN, MaxResults: awsdk.Int32(100)})
	for paginator.HasMorePages() {
		page, err := nextECSPage(ctx, paginator.NextPage)
		if err != nil {
			return nil, fmt.Errorf("list ECS services in cluster %s: %w", cluster.Name, err)
		}
		arns = append(arns, page.ServiceArns...)
	}
	var result []ECSService
	for start := 0; start < len(arns); start += 10 {
		batch := arns[start:min(start+10, len(arns))]
		output, err := nextECSPage(ctx, func(ctx context.Context, options ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
			input := &ecs.DescribeServicesInput{Cluster: &cluster.ARN, Services: batch}
			if c.classifiers != nil {
				input.Include = []types.ServiceField{types.ServiceFieldTags}
			}
			return c.client.DescribeServices(ctx, input, options...)
		})
		if err != nil {
			return nil, fmt.Errorf("describe ECS services in cluster %s: %w", cluster.Name, err)
		}
		if err := unexpectedFailures("services", cluster.Name, output.Failures); err != nil {
			return nil, err
		}
		for _, value := range output.Services {
			if strings.EqualFold(awsdk.ToString(value.Status), "INACTIVE") {
				continue
			}
			item, err := c.normalizeService(ctx, cluster, value)
			if err != nil {
				return nil, err
			}
			result = append(result, item)
		}
	}
	return result, nil
}

func (c ecsCapture) normalizeService(ctx context.Context, cluster ECSCluster, value types.Service) (ECSService, error) {
	parsed, err := c.parseARN("service", awsdk.ToString(value.ServiceArn))
	if err != nil {
		return ECSService{}, err
	}
	createdAt := awsdk.ToTime(value.CreatedAt)
	if createdAt.IsZero() {
		return ECSService{}, fmt.Errorf("ECS service %s has no creation time", awsdk.ToString(value.ServiceArn))
	}
	item := ECSService{
		Name: awsdk.ToString(value.ServiceName), ARN: awsdk.ToString(value.ServiceArn), OwnerID: parsed.AccountID,
		ClusterName: cluster.Name, ClusterARN: cluster.ARN, CreatedAt: createdAt.UTC().Format(time.RFC3339Nano), Status: awsdk.ToString(value.Status),
		TaskDefinitionARN: awsdk.ToString(value.TaskDefinition), LaunchType: string(value.LaunchType),
		DesiredCount: value.DesiredCount, RunningCount: value.RunningCount, PendingCount: value.PendingCount,
	}
	if item.Name == "" {
		return ECSService{}, fmt.Errorf("ECS service %s has no name", item.ARN)
	}
	for _, strategy := range value.CapacityProviderStrategy {
		item.CapacityProviders = appendNonempty(item.CapacityProviders, awsdk.ToString(strategy.CapacityProvider))
	}
	item.CapacityProviders = uniqueSorted(item.CapacityProviders)
	for _, deployment := range value.Deployments {
		item.Deployments = append(item.Deployments, ECSDeployment{
			ID: awsdk.ToString(deployment.Id), Status: awsdk.ToString(deployment.Status), RolloutState: string(deployment.RolloutState),
			TaskDefinitionARN: awsdk.ToString(deployment.TaskDefinition),
			DesiredCount:      deployment.DesiredCount, RunningCount: deployment.RunningCount,
		})
	}
	slices.SortFunc(item.Deployments, func(left, right ECSDeployment) int {
		if (left.Status == "PRIMARY") != (right.Status == "PRIMARY") {
			if left.Status == "PRIMARY" {
				return -1
			}
			return 1
		}
		for _, comparison := range []int{
			strings.Compare(left.ID, right.ID),
			strings.Compare(left.TaskDefinitionARN, right.TaskDefinitionARN),
			strings.Compare(left.Status, right.Status),
			strings.Compare(left.RolloutState, right.RolloutState),
			cmp.Compare(left.DesiredCount, right.DesiredCount),
			cmp.Compare(left.RunningCount, right.RunningCount),
		} {
			if comparison != 0 {
				return comparison
			}
		}
		return 0
	})
	item.Classifications, err = c.classifiers.Classify(ctx, &classification.Resource{
		Kind: "aws/ecs-service", Name: item.Name, Namespace: item.ClusterARN,
		Metadata: &classification.Metadata{Tags: tagMap(value.Tags)},
	})
	if err != nil {
		return ECSService{}, fmt.Errorf("classify ECS service %s: %w", item.Key(), err)
	}
	return item, finalize(&item, &item.Revision, &item.EventID, c.sourceID, servicesCollection(c.region), item.Key())
}

func (c ecsCapture) describeTasks(ctx context.Context, cluster ECSCluster) ([]Task, error) {
	var arns []string
	for _, desiredStatus := range []types.DesiredStatus{types.DesiredStatusRunning, types.DesiredStatusStopped} {
		paginator := ecs.NewListTasksPaginator(c.client, &ecs.ListTasksInput{
			Cluster: &cluster.ARN, DesiredStatus: desiredStatus, MaxResults: awsdk.Int32(100),
		})
		for paginator.HasMorePages() {
			page, err := nextECSPage(ctx, paginator.NextPage)
			if err != nil {
				return nil, fmt.Errorf("list ECS tasks in cluster %s: %w", cluster.Name, err)
			}
			arns = append(arns, page.TaskArns...)
		}
	}
	arns = uniqueSorted(arns)
	var values []types.Task
	for start := 0; start < len(arns); start += 100 {
		batch := arns[start:min(start+100, len(arns))]
		output, err := nextECSPage(ctx, func(ctx context.Context, options ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
			input := &ecs.DescribeTasksInput{Cluster: &cluster.ARN, Tasks: batch}
			if c.classifiers != nil {
				input.Include = []types.TaskField{types.TaskFieldTags}
			}
			return c.client.DescribeTasks(ctx, input, options...)
		})
		if err != nil {
			return nil, fmt.Errorf("describe ECS tasks in cluster %s: %w", cluster.Name, err)
		}
		if err := unexpectedFailures("tasks", cluster.Name, output.Failures); err != nil {
			return nil, err
		}
		for _, value := range output.Tasks {
			if !strings.EqualFold(awsdk.ToString(value.LastStatus), string(types.DesiredStatusStopped)) {
				values = append(values, value)
			}
		}
	}
	hosts, err := c.describeHosts(ctx, cluster, values)
	if err != nil {
		return nil, err
	}
	result := make([]Task, 0, len(values))
	for _, value := range values {
		item, err := normalizeTask(ctx, value, c.classifiers, c.partition, c.region, c.sourceID, hosts)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, nil
}

// describeHosts maps container instance ARNs to EC2 instance IDs, so tasks can
// assert runs-on their host.
func (c ecsCapture) describeHosts(ctx context.Context, cluster ECSCluster, tasks []types.Task) (map[string]string, error) {
	var arns []string
	for _, task := range tasks {
		arns = appendNonempty(arns, awsdk.ToString(task.ContainerInstanceArn))
	}
	arns = uniqueSorted(arns)
	hosts := make(map[string]string, len(arns))
	for start := 0; start < len(arns); start += 100 {
		batch := arns[start:min(start+100, len(arns))]
		output, err := nextECSPage(ctx, func(ctx context.Context, options ...func(*ecs.Options)) (*ecs.DescribeContainerInstancesOutput, error) {
			return c.client.DescribeContainerInstances(ctx, &ecs.DescribeContainerInstancesInput{Cluster: &cluster.ARN, ContainerInstances: batch}, options...)
		})
		if err != nil {
			return nil, fmt.Errorf("describe ECS container instances in cluster %s: %w", cluster.Name, err)
		}
		if err := unexpectedFailures("container instances", cluster.Name, output.Failures); err != nil {
			return nil, err
		}
		for _, value := range output.ContainerInstances {
			if id := strings.TrimSpace(awsdk.ToString(value.Ec2InstanceId)); id != "" {
				hosts[awsdk.ToString(value.ContainerInstanceArn)] = id
			}
		}
	}
	return hosts, nil
}

// describeTaskDefinitions describes each referenced revision once, reusing the
// cache across polls, and drops cache entries no longer referenced.
func (c ecsCapture) describeTaskDefinitions(ctx context.Context, arns map[string]struct{}) ([]ECSTaskDefinition, error) {
	result := make([]ECSTaskDefinition, 0, len(arns))
	for definitionARN := range arns {
		if cached, found := c.taskDefinitions[definitionARN]; found {
			result = append(result, cached)
			continue
		}
		output, err := nextECSPage(ctx, func(ctx context.Context, options ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
			return c.client.DescribeTaskDefinition(ctx, &ecs.DescribeTaskDefinitionInput{TaskDefinition: awsdk.String(definitionARN)}, options...)
		})
		if err != nil {
			return nil, fmt.Errorf("describe ECS task definition %s: %w", definitionARN, err)
		}
		if output.TaskDefinition == nil {
			return nil, fmt.Errorf("describe ECS task definition %s returned no task definition", definitionARN)
		}
		item, err := c.normalizeTaskDefinition(*output.TaskDefinition)
		if err != nil {
			return nil, err
		}
		if c.taskDefinitions != nil {
			c.taskDefinitions[definitionARN] = item
		}
		result = append(result, item)
	}
	for definitionARN := range c.taskDefinitions {
		if _, found := arns[definitionARN]; !found {
			delete(c.taskDefinitions, definitionARN)
		}
	}
	return result, nil
}

func (c ecsCapture) normalizeTaskDefinition(value types.TaskDefinition) (ECSTaskDefinition, error) {
	parsed, err := c.parseARN("task-definition", awsdk.ToString(value.TaskDefinitionArn))
	if err != nil {
		return ECSTaskDefinition{}, err
	}
	item := ECSTaskDefinition{
		ARN: awsdk.ToString(value.TaskDefinitionArn), OwnerID: parsed.AccountID, Family: awsdk.ToString(value.Family),
		FamilyRevision: value.Revision, TaskRoleARN: awsdk.ToString(value.TaskRoleArn),
		ExecutionRoleARN: awsdk.ToString(value.ExecutionRoleArn), NetworkMode: string(value.NetworkMode),
	}
	if item.Family == "" || item.FamilyRevision <= 0 {
		return ECSTaskDefinition{}, fmt.Errorf("ECS task definition %s requires family and revision", item.ARN)
	}
	for _, compatibility := range value.RequiresCompatibilities {
		item.RequiresCompatibilities = append(item.RequiresCompatibilities, string(compatibility))
	}
	item.RequiresCompatibilities = uniqueSorted(item.RequiresCompatibilities)
	if value.TrustedExecutionConfiguration != nil {
		item.IsolationMode = string(value.TrustedExecutionConfiguration.IsolationMode)
		item.AttestationPolicyConfigured = strings.TrimSpace(awsdk.ToString(value.TrustedExecutionConfiguration.AttestationPolicy)) != ""
	} else if slices.Contains(item.RequiresCompatibilities, string(types.CompatibilityManagedInstances)) {
		// SHARED is the default, and SHARED task definitions usually omit the field.
		item.IsolationMode = string(types.IsolationModeShared)
	}
	return item, finalize(&item, &item.Revision, &item.EventID, c.sourceID, taskDefinitionsCollection(c.region), item.Key())
}

func (c ecsCapture) parseARN(resource, value string) (arn.ARN, error) {
	parsed, err := arn.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Partition != c.partition || parsed.Service != "ecs" || parsed.Region != c.region ||
		!validAccountID(parsed.AccountID) || !strings.HasPrefix(parsed.Resource, resource+"/") {
		return arn.ARN{}, fmt.Errorf("ECS %s in %s has invalid ARN %q", resource, c.region, value)
	}
	return parsed, nil
}

// unexpectedFailures ignores MISSING failures (the object went away between
// list and describe) and reports any other.
func unexpectedFailures(what, cluster string, failures []types.Failure) error {
	var errs []error
	for _, failure := range failures {
		if reason := awsdk.ToString(failure.Reason); reason != failureMissing {
			errs = append(errs, fmt.Errorf("%s: %s", awsdk.ToString(failure.Arn), reason))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("describe ECS %s in cluster %s: %w", what, cluster, errors.Join(errs...))
	}
	return nil
}

func nextECSPage[T any](ctx context.Context, fetch func(context.Context, ...func(*ecs.Options)) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, describeTimeout)
	defer cancel()
	return fetch(ctx)
}

func normalizeTask(ctx context.Context, value types.Task, classifiers *classification.Engine, partition, region, sourceID string, hosts map[string]string) (Task, error) {
	taskARN := strings.TrimSpace(awsdk.ToString(value.TaskArn))
	parsed, err := arn.Parse(taskARN)
	if err != nil || parsed.Partition != partition || parsed.Service != "ecs" || parsed.Region != region || !validAccountID(parsed.AccountID) {
		return Task{}, fmt.Errorf("ECS task in %s has invalid ARN %q", region, taskARN)
	}
	id := parsed.Resource[strings.LastIndex(parsed.Resource, "/")+1:]
	name := strings.TrimSpace(awsdk.ToString(value.Group))
	if _, suffix, found := strings.Cut(name, ":"); found {
		name = strings.TrimSpace(suffix)
	}
	item := Task{
		ID: id, Name: firstNonempty(name, id), OwnerID: parsed.AccountID, ClusterARN: strings.TrimSpace(awsdk.ToString(value.ClusterArn)),
		TaskDefinitionARN: awsdk.ToString(value.TaskDefinitionArn), ContainerInstanceARN: awsdk.ToString(value.ContainerInstanceArn),
		AvailabilityZone: awsdk.ToString(value.AvailabilityZone), CapacityProviderName: awsdk.ToString(value.CapacityProviderName),
		LaunchType: string(value.LaunchType), DesiredStatus: awsdk.ToString(value.DesiredStatus), LastStatus: awsdk.ToString(value.LastStatus),
		HealthStatus: string(value.HealthStatus), Version: value.Version, Group: awsdk.ToString(value.Group), StartedBy: awsdk.ToString(value.StartedBy),
		HostInstanceID: hosts[awsdk.ToString(value.ContainerInstanceArn)],
	}
	if value.Overrides != nil {
		item.TaskRoleARN = strings.TrimSpace(awsdk.ToString(value.Overrides.TaskRoleArn))
	}
	for _, attachment := range value.Attachments {
		if !strings.EqualFold(awsdk.ToString(attachment.Type), "ElasticNetworkInterface") {
			continue
		}
		for _, detail := range attachment.Details {
			if strings.EqualFold(awsdk.ToString(detail.Name), "networkInterfaceId") {
				item.NetworkInterfaceIDs = appendNonempty(item.NetworkInterfaceIDs, awsdk.ToString(detail.Value))
			}
		}
	}
	item.NetworkInterfaceIDs = uniqueSorted(item.NetworkInterfaceIDs)
	if value.TrustedExecutionSummary != nil {
		item.IsolationMode = string(value.TrustedExecutionSummary.IsolationMode)
		item.AttestationPolicyStatus = string(value.TrustedExecutionSummary.AttestationPolicyStatus)
	} else if value.LaunchType == types.LaunchTypeManagedInstances {
		// A task whose definition omits trustedExecutionConfiguration (the
		// normal SHARED case) reports no summary at all.
		item.IsolationMode = string(types.IsolationModeShared)
	}
	if strings.TrimSpace(item.ID) == "" || strings.TrimSpace(item.ClusterARN) == "" {
		return Task{}, fmt.Errorf("ECS task in %s requires task and cluster ARNs", region)
	}
	item.Classifications, err = classifiers.Classify(ctx, &classification.Resource{
		Kind: "aws/ecs-task", Name: item.Name, Namespace: item.ClusterARN,
		Metadata: &classification.Metadata{Tags: tagMap(value.Tags)},
	})
	if err != nil {
		return Task{}, fmt.Errorf("classify ECS task %s: %w", item.ID, err)
	}
	return item, finalize(&item, &item.Revision, &item.EventID, sourceID, tasksCollection(region), item.ID)
}

func tagMap(values []types.Tag) map[string]string {
	tags := make(map[string]string, len(values))
	for _, tag := range values {
		if key := strings.TrimSpace(awsdk.ToString(tag.Key)); key != "" {
			tags[key] = awsdk.ToString(tag.Value)
		}
	}
	return tags
}

// finalize sets the content revision and upsert event ID of an observation.
// It digests value before either is set; both fields are excluded from JSON.
func finalize(value any, revision, eventIDField *string, sourceID, collection, key string) error {
	digest, err := contentRevision(value)
	if err != nil {
		return err
	}
	*revision = digest
	*eventIDField = eventID(sourceID, collection, key, digest, "upsert")
	return nil
}
