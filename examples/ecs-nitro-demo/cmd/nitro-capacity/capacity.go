package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	awsdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

// terraformOutputs are the values cmd/nitro-capacity needs from the demo's
// Terraform state.
type terraformOutputs struct {
	Region                string
	Cluster               string
	CapacityProvider      string
	PrivateSubnets        []string
	InstancesSG           string
	InfrastructureRoleARN string
	InstanceProfileARN    string
}

func readTerraformOutputs(ctx context.Context, dir string) (terraformOutputs, error) {
	content, err := exec.CommandContext(ctx, "terraform", "-chdir="+dir, "output", "-json").Output()
	if err != nil {
		return terraformOutputs{}, fmt.Errorf("terraform output in %s: %w", dir, err)
	}
	var raw map[string]struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(content, &raw); err != nil {
		return terraformOutputs{}, err
	}
	var result terraformOutputs
	for name, target := range map[string]any{
		"region":                  &result.Region,
		"cluster":                 &result.Cluster,
		"capacity_provider":       &result.CapacityProvider,
		"private_subnets":         &result.PrivateSubnets,
		"sg_instances":            &result.InstancesSG,
		"infrastructure_role_arn": &result.InfrastructureRoleARN,
		"instance_profile_arn":    &result.InstanceProfileARN,
	} {
		value, ok := raw[name]
		if !ok {
			return terraformOutputs{}, fmt.Errorf("terraform output %q is missing; run terraform apply first", name)
		}
		if err := json.Unmarshal(value.Value, target); err != nil {
			return terraformOutputs{}, fmt.Errorf("terraform output %q: %w", name, err)
		}
	}
	return result, nil
}

func capacityCommand(ctx context.Context, args []string, create bool) error {
	flags := flag.NewFlagSet("capacity-provider", flag.ContinueOnError)
	dir := flags.String("terraform-dir", "examples/ecs-nitro-demo/terraform", "directory holding the demo Terraform state")
	timeout := flags.Duration("timeout", 10*time.Minute, "how long to wait for the capacity provider")
	if err := flags.Parse(args); err != nil {
		return err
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
	if create {
		return createCapacityProvider(ctx, client, outputs, *timeout)
	}
	return deleteCapacityProvider(ctx, client, outputs, *timeout)
}

// createCapacityProvider is idempotent: it creates the Nitro-enabled Managed
// Instances capacity provider if needed, waits for ACTIVE, and attaches it to
// the cluster as the default strategy.
func createCapacityProvider(ctx context.Context, client *ecs.Client, outputs terraformOutputs, timeout time.Duration) error {
	existing, err := findCapacityProvider(ctx, client, outputs)
	if err != nil {
		return err
	}
	if existing == nil || existing.Status == types.CapacityProviderStatusInactive {
		_, err := client.CreateCapacityProvider(ctx, &ecs.CreateCapacityProviderInput{
			Name:    &outputs.CapacityProvider,
			Cluster: &outputs.Cluster,
			ManagedInstancesProvider: &types.CreateManagedInstancesProviderConfiguration{
				InfrastructureRoleArn: &outputs.InfrastructureRoleARN,
				InstanceLaunchTemplate: &types.InstanceLaunchTemplate{
					Ec2InstanceProfileArn: &outputs.InstanceProfileARN,
					NetworkConfiguration: &types.ManagedInstancesNetworkConfiguration{
						Subnets:        outputs.PrivateSubnets,
						SecurityGroups: []string{outputs.InstancesSG},
					},
					NitroEnclavesEnabled: awsdk.Bool(true),
					InstanceRequirements: &types.InstanceRequirementsRequest{
						VCpuCount:            &types.VCpuCountRangeRequest{Min: awsdk.Int32(4), Max: awsdk.Int32(8)},
						MemoryMiB:            &types.MemoryMiBRequest{Min: awsdk.Int32(8192), Max: awsdk.Int32(32768)},
						BurstablePerformance: types.BurstablePerformanceExcluded,
						CpuManufacturers:     []types.CpuManufacturer{types.CpuManufacturerIntel},
						AllowedInstanceTypes: []string{"m6i.xlarge", "m7i.xlarge", "c6i.xlarge", "c7i.xlarge", "r6i.xlarge"},
					},
				},
				PropagateTags: types.PropagateMITagsCapacityProvider,
			},
			Tags: []types.Tag{
				// No "/" in keys: these propagate to the launched EC2 instances,
				// and that launch path rejects "/" in tag keys.
				{Key: awsdk.String("agentshield-demo"), Value: awsdk.String("ecs-nitro-case1")},
				{Key: awsdk.String("managed-by"), Value: awsdk.String("nitro-capacity")},
			},
		})
		if err != nil {
			return fmt.Errorf("create capacity provider: %w", err)
		}
		fmt.Println("created capacity provider", outputs.CapacityProvider)
	}
	deadline := time.Now().Add(timeout)
	for {
		provider, err := findCapacityProvider(ctx, client, outputs)
		if err != nil {
			return err
		}
		if provider != nil {
			fmt.Printf("%s status=%s update=%s %s\n", time.Now().Format(time.TimeOnly), provider.Status, provider.UpdateStatus, awsdk.ToString(provider.UpdateStatusReason))
			if provider.Status == types.CapacityProviderStatusActive {
				break
			}
		}
		if time.Now().After(deadline) {
			return errors.New("capacity provider did not become ACTIVE")
		}
		if err := sleep(ctx, 10*time.Second); err != nil {
			return err
		}
	}
	cluster, err := describeCluster(ctx, client, outputs.Cluster)
	if err != nil {
		return err
	}
	if slices.Contains(cluster.CapacityProviders, outputs.CapacityProvider) {
		fmt.Println("cluster already uses", outputs.CapacityProvider)
		return nil
	}
	// PutClusterCapacityProviders replaces the whole list, so keep the others.
	providers := append(slices.Clone(cluster.CapacityProviders), outputs.CapacityProvider)
	if _, err := client.PutClusterCapacityProviders(ctx, &ecs.PutClusterCapacityProvidersInput{
		Cluster:                         &outputs.Cluster,
		CapacityProviders:               providers,
		DefaultCapacityProviderStrategy: []types.CapacityProviderStrategyItem{{CapacityProvider: &outputs.CapacityProvider, Weight: 1}},
	}); err != nil {
		return fmt.Errorf("attach capacity provider: %w", err)
	}
	fmt.Println("cluster capacity providers:", strings.Join(providers, ", "))
	return nil
}

func deleteCapacityProvider(ctx context.Context, client *ecs.Client, outputs terraformOutputs, timeout time.Duration) error {
	cluster, err := describeCluster(ctx, client, outputs.Cluster)
	if err != nil {
		return err
	}
	if cluster.ActiveServicesCount > 0 {
		return fmt.Errorf("cluster %s still has %d active services; run terraform apply -var enable_services=false first", outputs.Cluster, cluster.ActiveServicesCount)
	}
	if slices.Contains(cluster.CapacityProviders, outputs.CapacityProvider) {
		remaining := slices.DeleteFunc(slices.Clone(cluster.CapacityProviders), func(name string) bool { return name == outputs.CapacityProvider })
		if _, err := client.PutClusterCapacityProviders(ctx, &ecs.PutClusterCapacityProvidersInput{
			Cluster: &outputs.Cluster, CapacityProviders: remaining, DefaultCapacityProviderStrategy: []types.CapacityProviderStrategyItem{},
		}); err != nil {
			return fmt.Errorf("detach capacity provider: %w", err)
		}
		fmt.Println("detached", outputs.CapacityProvider, "from", outputs.Cluster)
	}
	provider, err := findCapacityProvider(ctx, client, outputs)
	if err != nil {
		return err
	}
	if provider == nil || provider.Status == types.CapacityProviderStatusInactive {
		fmt.Println("capacity provider already gone")
		return nil
	}
	if _, err := client.DeleteCapacityProvider(ctx, &ecs.DeleteCapacityProviderInput{CapacityProvider: &outputs.CapacityProvider, Cluster: &outputs.Cluster}); err != nil {
		return fmt.Errorf("delete capacity provider: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		provider, err := findCapacityProvider(ctx, client, outputs)
		if err != nil {
			return err
		}
		if provider == nil || provider.Status == types.CapacityProviderStatusInactive {
			fmt.Println("capacity provider deleted")
			return nil
		}
		fmt.Printf("%s status=%s update=%s\n", time.Now().Format(time.TimeOnly), provider.Status, provider.UpdateStatus)
		if time.Now().After(deadline) {
			return errors.New("capacity provider was not deleted in time")
		}
		if err := sleep(ctx, 10*time.Second); err != nil {
			return err
		}
	}
}

// findCapacityProvider describes by cluster and filters by name, because
// DescribeCapacityProviders rejects capacityProviders and cluster together.
func findCapacityProvider(ctx context.Context, client *ecs.Client, outputs terraformOutputs) (*types.CapacityProvider, error) {
	input := &ecs.DescribeCapacityProvidersInput{Cluster: &outputs.Cluster}
	for {
		output, err := client.DescribeCapacityProviders(ctx, input)
		if err != nil {
			return nil, fmt.Errorf("describe capacity providers: %w", err)
		}
		for _, provider := range output.CapacityProviders {
			if awsdk.ToString(provider.Name) == outputs.CapacityProvider {
				return &provider, nil
			}
		}
		if output.NextToken == nil {
			return nil, nil
		}
		input.NextToken = output.NextToken
	}
}

func describeCluster(ctx context.Context, client *ecs.Client, name string) (types.Cluster, error) {
	output, err := client.DescribeClusters(ctx, &ecs.DescribeClustersInput{Clusters: []string{name}})
	if err != nil {
		return types.Cluster{}, fmt.Errorf("describe cluster: %w", err)
	}
	if len(output.Clusters) != 1 {
		return types.Cluster{}, fmt.Errorf("cluster %s not found", name)
	}
	return output.Clusters[0], nil
}

func sleep(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
