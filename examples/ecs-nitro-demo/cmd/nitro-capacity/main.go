// Command nitro-capacity is the Case 1 demo helper for the ECS fields the
// Terraform AWS provider and the installed AWS CLI cannot handle. It is built
// on the SDK versions pinned in this module.
//
//	nitro-capacity describe --cluster NAME [--redact] [--out DIR]
//	nitro-capacity create-capacity-provider [--terraform-dir DIR]
//	nitro-capacity delete-capacity-provider [--terraform-dir DIR]
//	nitro-capacity set-service-isolation --mode SHARED|ISOLATED_SANDBOX [--terraform-dir DIR]
//
// create-capacity-provider and delete-capacity-provider read the cluster,
// subnets and roles from the demo's Terraform outputs.
//
// describe is read-only. It writes the raw DescribeServices,
// DescribeTaskDefinition, DescribeTasks (with tags), DescribeCapacityProviders,
// DescribeContainerInstances and DescribeInstances responses as JSON,
// including trustedExecutionSummary and trustedExecutionConfiguration.
// --redact replaces account IDs, resource IDs, addresses and host names with
// stable placeholders so the output can be committed as test data.
//
// Credentials come from the default chain; set AWS_PROFILE explicitly.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	awsdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "nitro-capacity:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nitro-capacity describe|create-capacity-provider|delete-capacity-provider|set-service-isolation [flags]")
	}
	switch args[0] {
	case "describe":
		return describe(ctx, args[1:])
	case "create-capacity-provider":
		return capacityCommand(ctx, args[1:], true)
	case "delete-capacity-provider":
		return capacityCommand(ctx, args[1:], false)
	case "set-service-isolation":
		return setServiceIsolation(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func describe(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("describe", flag.ContinueOnError)
	cluster := flags.String("cluster", "", "ECS cluster name")
	redact := flags.Bool("redact", false, "replace account IDs, resource IDs, addresses and host names")
	out := flags.String("out", "", "write one JSON file per call into this directory instead of stdout")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *cluster == "" {
		return errors.New("--cluster is required")
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	client := ecs.NewFromConfig(cfg)
	responses, err := capture(ctx, client, ec2.NewFromConfig(cfg), *cluster)
	if err != nil {
		return err
	}
	redactor := newRedactor()
	for _, name := range responses.order {
		content, err := json.MarshalIndent(responses.values[name], "", "  ")
		if err != nil {
			return err
		}
		if *redact {
			if content, err = sanitize(content); err != nil {
				return err
			}
			content = redactor.apply(content)
		}
		content = append(content, '\n')
		if *out == "" {
			fmt.Printf("== %s\n%s", name, content)
			continue
		}
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*out, name+".json"), content, 0o644); err != nil {
			return err
		}
	}
	return nil
}

type captured struct {
	order  []string
	values map[string]any
}

func (c *captured) add(name string, value any) {
	c.order = append(c.order, name)
	c.values[name] = value
}

func capture(ctx context.Context, client *ecs.Client, ec2Client *ec2.Client, cluster string) (*captured, error) {
	result := &captured{values: map[string]any{}}
	var serviceARNs []string
	services := ecs.NewListServicesPaginator(client, &ecs.ListServicesInput{Cluster: &cluster})
	for services.HasMorePages() {
		page, err := services.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list services: %w", err)
		}
		serviceARNs = append(serviceARNs, page.ServiceArns...)
	}
	var describedServices []types.Service
	for batch := range slices.Chunk(serviceARNs, 10) {
		output, err := client.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: &cluster, Services: batch, Include: []types.ServiceField{types.ServiceFieldTags}})
		if err != nil {
			return nil, fmt.Errorf("describe services: %w", err)
		}
		describedServices = append(describedServices, output.Services...)
	}
	result.add("describe-services", describedServices)

	definitions := map[string]bool{}
	for _, service := range describedServices {
		definitions[awsdk.ToString(service.TaskDefinition)] = true
	}
	var describedDefinitions []*ecs.DescribeTaskDefinitionOutput
	for _, arn := range sortedKeys(definitions) {
		output, err := client.DescribeTaskDefinition(ctx, &ecs.DescribeTaskDefinitionInput{TaskDefinition: &arn, Include: []types.TaskDefinitionField{types.TaskDefinitionFieldTags}})
		if err != nil {
			return nil, fmt.Errorf("describe task definition %s: %w", arn, err)
		}
		describedDefinitions = append(describedDefinitions, output)
	}
	result.add("describe-task-definitions", describedDefinitions)

	var taskARNs []string
	tasks := ecs.NewListTasksPaginator(client, &ecs.ListTasksInput{Cluster: &cluster, DesiredStatus: types.DesiredStatusRunning})
	for tasks.HasMorePages() {
		page, err := tasks.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list tasks: %w", err)
		}
		taskARNs = append(taskARNs, page.TaskArns...)
	}
	var describedTasks []types.Task
	for batch := range slices.Chunk(taskARNs, 100) {
		output, err := client.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: &cluster, Tasks: batch, Include: []types.TaskField{types.TaskFieldTags}})
		if err != nil {
			return nil, fmt.Errorf("describe tasks: %w", err)
		}
		describedTasks = append(describedTasks, output.Tasks...)
	}
	result.add("describe-tasks", describedTasks)

	// DescribeCapacityProviders rejects capacityProviders and cluster together,
	// so describe by cluster.
	providers, err := client.DescribeCapacityProviders(ctx, &ecs.DescribeCapacityProvidersInput{Cluster: &cluster, Include: []types.CapacityProviderField{types.CapacityProviderFieldTags}})
	if err != nil {
		return nil, fmt.Errorf("describe capacity providers: %w", err)
	}
	result.add("describe-capacity-providers", providers.CapacityProviders)

	var instanceARNs []string
	instances := ecs.NewListContainerInstancesPaginator(client, &ecs.ListContainerInstancesInput{Cluster: &cluster})
	for instances.HasMorePages() {
		page, err := instances.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list container instances: %w", err)
		}
		instanceARNs = append(instanceARNs, page.ContainerInstanceArns...)
	}
	var containerInstances []types.ContainerInstance
	var ec2IDs []string
	for batch := range slices.Chunk(instanceARNs, 100) {
		output, err := client.DescribeContainerInstances(ctx, &ecs.DescribeContainerInstancesInput{Cluster: &cluster, ContainerInstances: batch})
		if err != nil {
			return nil, fmt.Errorf("describe container instances: %w", err)
		}
		containerInstances = append(containerInstances, output.ContainerInstances...)
		for _, instance := range output.ContainerInstances {
			if id := awsdk.ToString(instance.Ec2InstanceId); id != "" {
				ec2IDs = append(ec2IDs, id)
			}
		}
	}
	result.add("describe-container-instances", containerInstances)

	// Managed Instances hosts are owned by ECS: an unfiltered DescribeInstances
	// does not list them, but a by-ID call does.
	if len(ec2IDs) > 0 {
		output, err := ec2Client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: ec2IDs})
		if err != nil {
			return nil, fmt.Errorf("describe instances: %w", err)
		}
		result.add("describe-instances", output.Reservations)
	}
	return result, nil
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// sanitize removes values that identifier rewriting cannot make safe:
// container environment values (POC task definitions keep secrets there),
// attestation policies, service event messages, and owner tags. Names stay so
// fixtures keep their shape.
func sanitize(content []byte) ([]byte, error) {
	var value any
	if err := json.Unmarshal(content, &value); err != nil {
		return nil, err
	}
	value = sanitizeValue(value)
	return json.MarshalIndent(value, "", "  ")
}

func sanitizeValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		delete(typed, "Events")
		for key, child := range typed {
			switch key {
			case "Environment":
				if entries, ok := child.([]any); ok {
					for _, entry := range entries {
						if pair, ok := entry.(map[string]any); ok {
							pair["Value"] = "REDACTED"
						}
					}
				}
			case "AttestationPolicy":
				if child != nil {
					typed[key] = "REDACTED"
				}
			default:
				typed[key] = sanitizeValue(child)
			}
		}
		if key, ok := typed["Key"].(string); ok && key == "owner" {
			typed["Value"] = "REDACTED"
		}
		return typed
	case []any:
		for index := range typed {
			typed[index] = sanitizeValue(typed[index])
		}
		return typed
	default:
		return value
	}
}

// redactor replaces sensitive identifiers with stable placeholders, so the
// same original value maps to the same placeholder across every file.
type redactor struct {
	rules []redactionRule
}

type redactionRule struct {
	pattern *regexp.Regexp
	replace func(string, int) string
	seen    map[string]string
}

func newRedactor() *redactor {
	hex := func(prefix string, width int) func(string, int) string {
		return func(_ string, index int) string {
			return fmt.Sprintf("%s%0*x", prefix, width, index)
		}
	}
	return &redactor{rules: []redactionRule{
		{pattern: regexp.MustCompile(`\b\d{12}\b`), replace: func(_ string, index int) string { return fmt.Sprintf("1234567890%02d", index) }},
		{pattern: regexp.MustCompile(`\beni-[0-9a-f]{8,17}\b`), replace: hex("eni-0", 16)},
		{pattern: regexp.MustCompile(`\bi-[0-9a-f]{8,17}\b`), replace: hex("i-0", 16)},
		{pattern: regexp.MustCompile(`\bsubnet-[0-9a-f]{8,17}\b`), replace: hex("subnet-0", 16)},
		{pattern: regexp.MustCompile(`\bsg-[0-9a-f]{8,17}\b`), replace: hex("sg-0", 16)},
		{pattern: regexp.MustCompile(`\bvpc-[0-9a-f]{8,17}\b`), replace: hex("vpc-0", 16)},
		{pattern: regexp.MustCompile(`\bami-[0-9a-f]{8,17}\b`), replace: hex("ami-0", 16)},
		{pattern: regexp.MustCompile(`\blt-[0-9a-f]{8,17}\b`), replace: hex("lt-0", 16)},
		{pattern: regexp.MustCompile(`\bip-\d+-\d+-\d+-\d+\b`), replace: func(_ string, index int) string { return fmt.Sprintf("ip-10-0-0-%d", index) }},
		{pattern: regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), replace: func(_ string, index int) string { return fmt.Sprintf("10.0.0.%d", index) }},
		{pattern: regexp.MustCompile(`\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b`), replace: func(_ string, index int) string { return fmt.Sprintf("02:00:00:00:00:%02x", index) }},
		{pattern: regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`), replace: func(_ string, index int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", index) }},
		{pattern: regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), replace: func(_ string, index int) string { return fmt.Sprintf("user%d@example.com", index) }},
		// Task and container-instance IDs are 32 hex characters.
		{pattern: regexp.MustCompile(`\b[0-9a-f]{32}\b`), replace: func(_ string, index int) string { return fmt.Sprintf("%032x", index) }},
	}}
}

func (r *redactor) apply(content []byte) []byte {
	text := string(content)
	for index := range r.rules {
		rule := &r.rules[index]
		if rule.seen == nil {
			rule.seen = map[string]string{}
		}
		text = rule.pattern.ReplaceAllStringFunc(text, func(match string) string {
			if replacement, ok := rule.seen[match]; ok {
				return replacement
			}
			replacement := rule.replace(match, len(rule.seen)+1)
			rule.seen[match] = replacement
			return replacement
		})
	}
	return []byte(text)
}
