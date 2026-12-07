package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"time"

	awsdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

func setServiceIsolation(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("set-service-isolation", flag.ContinueOnError)
	dir := flags.String("terraform-dir", "examples/ecs-nitro-demo/terraform", "directory holding the demo Terraform state")
	service := flags.String("service", "coding-agent", "ECS service name")
	mode := flags.String("mode", "", "target isolation mode: SHARED or ISOLATED_SANDBOX")
	timeout := flags.Duration("timeout", 15*time.Minute, "rollout timeout")
	if err := flags.Parse(args); err != nil {
		return err
	}
	target := types.IsolationMode(*mode)
	if target != types.IsolationModeShared && target != types.IsolationModeIsolatedSandbox {
		return errors.New("--mode must be SHARED or ISOLATED_SANDBOX")
	}
	outputs, err := readTerraformOutputs(ctx, *dir)
	if err != nil {
		return err
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(outputs.Region))
	if err != nil {
		return err
	}
	client := ecs.NewFromConfig(cfg)
	current, err := describeService(ctx, client, outputs.Cluster, *service)
	if err != nil {
		return err
	}
	definition, err := client.DescribeTaskDefinition(ctx, &ecs.DescribeTaskDefinitionInput{
		TaskDefinition: current.TaskDefinition,
		Include:        []types.TaskDefinitionField{types.TaskDefinitionFieldTags},
	})
	if err != nil {
		return fmt.Errorf("describe task definition: %w", err)
	}
	next := awsdk.ToString(current.TaskDefinition)
	if configuredIsolation(definition.TaskDefinition) != target {
		input := registrableCopy(definition.TaskDefinition, definition.Tags)
		input.TrustedExecutionConfiguration = &types.TrustedExecutionConfiguration{IsolationMode: target}
		registered, err := client.RegisterTaskDefinition(ctx, input)
		if err != nil {
			return fmt.Errorf("register task definition: %w", err)
		}
		next = awsdk.ToString(registered.TaskDefinition.TaskDefinitionArn)
		if _, err := client.UpdateService(ctx, &ecs.UpdateServiceInput{
			Cluster: &outputs.Cluster, Service: service, TaskDefinition: &next,
		}); err != nil {
			return fmt.Errorf("update service: %w", err)
		}
		fmt.Printf("updated %s to %s with %s\n", *service, shortID(&next), target)
	}
	return awaitServiceIsolation(ctx, client, outputs.Cluster, *service, next, target, *timeout)
}

func awaitServiceIsolation(ctx context.Context, client *ecs.Client, cluster, service, taskDefinition string, target types.IsolationMode, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		current, err := describeService(ctx, client, cluster, service)
		if err != nil {
			return err
		}
		tasks, err := serviceTasks(ctx, client, cluster, service)
		if err != nil && !errors.Is(err, errTaskListChanged) {
			return err
		}
		if errors.Is(err, errTaskListChanged) {
			tasks = nil
		}
		completed := false
		for _, deployment := range current.Deployments {
			if awsdk.ToString(deployment.Status) == "PRIMARY" {
				if deployment.RolloutState == types.DeploymentRolloutStateFailed {
					return fmt.Errorf("rollout failed: %s", awsdk.ToString(deployment.RolloutStateReason))
				}
				completed = deployment.RolloutState == types.DeploymentRolloutStateCompleted
			}
		}
		matching := len(tasks) > 0
		for _, task := range tasks {
			if awsdk.ToString(task.TaskDefinitionArn) != taskDefinition || taskIsolation(task) != target {
				matching = false
				break
			}
		}
		if completed && matching {
			fmt.Printf("%s runs %d task(s) with %s\n", service, len(tasks), target)
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("service did not reach the target isolation mode before the timeout")
		}
		if err := sleep(ctx, 5*time.Second); err != nil {
			return err
		}
	}
}

func registrableCopy(definition *types.TaskDefinition, tags []types.Tag) *ecs.RegisterTaskDefinitionInput {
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

func describeService(ctx context.Context, client *ecs.Client, cluster, service string) (types.Service, error) {
	output, err := client.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: &cluster, Services: []string{service}})
	if err != nil {
		return types.Service{}, fmt.Errorf("describe service: %w", err)
	}
	if len(output.Services) != 1 {
		return types.Service{}, fmt.Errorf("service %s not found in %s", service, cluster)
	}
	return output.Services[0], nil
}

type taskClient interface {
	ListTasks(context.Context, *ecs.ListTasksInput, ...func(*ecs.Options)) (*ecs.ListTasksOutput, error)
	DescribeTasks(context.Context, *ecs.DescribeTasksInput, ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error)
}

var errTaskListChanged = errors.New("task list changed during observation")

func serviceTasks(ctx context.Context, client taskClient, cluster, service string) ([]types.Task, error) {
	paginator := ecs.NewListTasksPaginator(client, &ecs.ListTasksInput{Cluster: &cluster, ServiceName: &service, DesiredStatus: types.DesiredStatusRunning})
	var arns []string
	for paginator.HasMorePages() {
		listed, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list tasks: %w", err)
		}
		arns = append(arns, listed.TaskArns...)
	}
	if len(arns) == 0 {
		return nil, nil
	}
	result := make([]types.Task, 0, len(arns))
	for start := 0; start < len(arns); start += 100 {
		batch := arns[start:min(start+100, len(arns))]
		output, err := client.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: &cluster, Tasks: batch})
		if err != nil {
			return nil, fmt.Errorf("describe tasks: %w", err)
		}
		if len(output.Failures) > 0 || len(output.Tasks) != len(batch) {
			return nil, errTaskListChanged
		}
		result = append(result, output.Tasks...)
	}
	return result, nil
}

func configuredIsolation(definition *types.TaskDefinition) types.IsolationMode {
	if definition.TrustedExecutionConfiguration == nil {
		return types.IsolationModeShared
	}
	return definition.TrustedExecutionConfiguration.IsolationMode
}

func taskIsolation(task types.Task) types.IsolationMode {
	if task.TrustedExecutionSummary == nil {
		return types.IsolationModeShared
	}
	return task.TrustedExecutionSummary.IsolationMode
}

func shortID(arn *string) string {
	value := awsdk.ToString(arn)
	for index := len(value) - 1; index >= 0; index-- {
		if value[index] == '/' {
			return value[index+1:]
		}
	}
	return value
}
