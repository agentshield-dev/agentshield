package main

import (
	"testing"

	awsdk "github.com/aws/aws-sdk-go-v2/aws"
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
