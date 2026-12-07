package main

import (
	"context"
	"errors"
	"testing"

	awsdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

func TestRegistrableCopyKeepsOnlyRegistrationFields(t *testing.T) {
	definition := &types.TaskDefinition{
		TaskDefinitionArn:       awsdk.String("arn:read-only"),
		Family:                  awsdk.String("coding-agent"),
		Revision:                7,
		Status:                  types.TaskDefinitionStatusActive,
		ContainerDefinitions:    []types.ContainerDefinition{{Name: awsdk.String("agent")}},
		RequiresCompatibilities: []types.Compatibility{types.CompatibilityEc2},
	}
	input := registrableCopy(definition, []types.Tag{{Key: awsdk.String("owner"), Value: awsdk.String("demo")}})
	if awsdk.ToString(input.Family) != "coding-agent" || len(input.ContainerDefinitions) != 1 || len(input.Tags) != 1 {
		t.Fatalf("registrable copy lost task definition fields: %#v", input)
	}
}

type paginatedTaskClient struct {
	lists     int
	describes int
}

func (client *paginatedTaskClient) ListTasks(_ context.Context, input *ecs.ListTasksInput, _ ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	client.lists++
	if input.NextToken == nil {
		arns := make([]string, 100)
		for index := range arns {
			arns[index] = "task"
		}
		return &ecs.ListTasksOutput{TaskArns: arns, NextToken: awsdk.String("next")}, nil
	}
	return &ecs.ListTasksOutput{TaskArns: []string{"gone"}}, nil
}

func (client *paginatedTaskClient) DescribeTasks(_ context.Context, input *ecs.DescribeTasksInput, _ ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	client.describes++
	if len(input.Tasks) > 100 {
		return nil, errors.New("describe batch exceeded 100")
	}
	if client.describes == 2 {
		return &ecs.DescribeTasksOutput{Failures: []types.Failure{{Arn: awsdk.String("gone"), Reason: awsdk.String("MISSING")}}}, nil
	}
	tasks := make([]types.Task, len(input.Tasks))
	return &ecs.DescribeTasksOutput{Tasks: tasks}, nil
}

func TestServiceTasksPaginatesAndRejectsIncompleteDescribe(t *testing.T) {
	client := &paginatedTaskClient{}
	if _, err := serviceTasks(context.Background(), client, "cluster", "service"); err == nil || client.lists != 2 || client.describes != 2 {
		t.Fatalf("lists=%d describes=%d err=%v", client.lists, client.describes, err)
	}
}
