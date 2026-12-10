package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentgatewayplugin "github.com/agentshield-dev/agentshield/plugins/agentgateway"
	ciliumplugin "github.com/agentshield-dev/agentshield/plugins/cilium"
	falcoplugin "github.com/agentshield-dev/agentshield/plugins/falco"
	gcpplugin "github.com/agentshield-dev/agentshield/plugins/gcp"
	istioplugin "github.com/agentshield-dev/agentshield/plugins/istio"
	kgatewayplugin "github.com/agentshield-dev/agentshield/plugins/kgateway"
	kubernetesplugin "github.com/agentshield-dev/agentshield/plugins/kubernetes"
	"sigs.k8s.io/yaml"
)

type awsDiscoveryConfig struct {
	AssumeRoleARNs    []string
	Regions           []string
	PollInterval      time.Duration
	EventsQueueURL    string
	FirehoseStreamARN string
	FirehoseAccessKey string
}

type discoveryFile struct {
	Discovery struct {
		AWS        *awsFileConfig        `json:"aws,omitempty"`
		GCP        *gcpFileConfig        `json:"gcp,omitempty"`
		Kubernetes *kubernetesFileConfig `json:"kubernetes,omitempty"`
	} `json:"discovery"`
	Classifiers *struct {
		File string `json:"file"`
	} `json:"classifiers,omitempty"`
}

type awsFileConfig struct {
	AssumeRoleARNs    []string `json:"assumeRoleArns,omitempty"`
	Regions           []string `json:"regions,omitempty"`
	PollInterval      string   `json:"pollInterval,omitempty"`
	EventsQueueURL    string   `json:"eventsQueueURL,omitempty"`
	FirehoseStreamARN string   `json:"firehoseStreamARN,omitempty"`
}

type gcpFileConfig struct {
	Project      string `json:"project,omitempty"`
	Region       string `json:"region,omitempty"`
	PollInterval string `json:"pollInterval,omitempty"`
}

type kubernetesFileConfig struct {
	Kubeconfig   string                  `json:"kubeconfig,omitempty"`
	ClusterID    string                  `json:"clusterID,omitempty"`
	NetworkID    string                  `json:"networkID,omitempty"`
	SourceID     string                  `json:"sourceID,omitempty"`
	Istio        *istioFileConfig        `json:"istio,omitempty"`
	Agentgateway *kubernetesConsumerFile `json:"agentgateway,omitempty"`
	Kgateway     *kgatewayFileConfig     `json:"kgateway,omitempty"`
	Cilium       *kubernetesConsumerFile `json:"cilium,omitempty"`
	Falco        *kubernetesConsumerFile `json:"falco,omitempty"`
}

type kubernetesConsumerFile struct {
	ClusterID string `json:"clusterID,omitempty"`
	SourceID  string `json:"sourceID,omitempty"`
}

type istioFileConfig struct {
	ClusterID     string `json:"clusterID,omitempty"`
	NetworkID     string `json:"networkID,omitempty"`
	SourceID      string `json:"sourceID,omitempty"`
	RootNamespace string `json:"rootNamespace,omitempty"`
}

type kgatewayFileConfig struct {
	ClusterID       string `json:"clusterID,omitempty"`
	NetworkID       string `json:"networkID,omitempty"`
	SourceID        string `json:"sourceID,omitempty"`
	ControllerNames string `json:"controllerNames,omitempty"`
}

func loadDiscoveryFile(path string, config *options) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config file: %w", err)
	}
	var file discoveryFile
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return fmt.Errorf("decode config file: %w", err)
	}
	base := filepath.Dir(path)
	if file.Classifiers != nil {
		config.classifiersFile = relativeTo(base, file.Classifiers.File)
	}
	if file.Discovery.AWS != nil {
		awsConfig := file.Discovery.AWS
		pollInterval := time.Duration(0)
		if strings.TrimSpace(awsConfig.PollInterval) != "" {
			pollInterval, err = time.ParseDuration(awsConfig.PollInterval)
			if err != nil || pollInterval <= 0 {
				return fmt.Errorf("discovery.aws.pollInterval must be a positive duration: %q", awsConfig.PollInterval)
			}
		}
		config.awsDiscovery = &awsDiscoveryConfig{
			AssumeRoleARNs: cleanStrings(awsConfig.AssumeRoleARNs), Regions: cleanStrings(awsConfig.Regions),
			PollInterval: pollInterval, EventsQueueURL: strings.TrimSpace(awsConfig.EventsQueueURL), FirehoseStreamARN: strings.TrimSpace(awsConfig.FirehoseStreamARN),
			FirehoseAccessKey: os.Getenv("AGENTSHIELD_AWS_FIREHOSE_ACCESS_KEY"),
		}
	}
	if file.Discovery.GCP != nil {
		gcpConfig := file.Discovery.GCP
		config.gcp = gcpplugin.CLIConfig{
			Project: strings.TrimSpace(gcpConfig.Project), Region: strings.TrimSpace(gcpConfig.Region),
			PollInterval: valueOr(gcpConfig.PollInterval, config.gcp.PollInterval),
		}
	}
	if file.Discovery.Kubernetes != nil {
		applyKubernetesFile(base, file.Discovery.Kubernetes, config)
	}
	return nil
}

func applyKubernetesFile(base string, file *kubernetesFileConfig, config *options) {
	config.kubernetesEnabled = true
	config.kubernetes = kubernetesplugin.CLIConfig{
		Kubeconfig: relativeTo(base, file.Kubeconfig), ClusterID: valueOr(file.ClusterID, "local"),
		NetworkID: file.NetworkID, SourceID: valueOr(file.SourceID, "kubernetes/local"),
	}
	if file.Istio != nil {
		config.istioEnabled = true
		config.istio = istioplugin.CLIConfig{
			ClusterID: valueOr(file.Istio.ClusterID, config.kubernetes.ClusterID), NetworkID: file.Istio.NetworkID,
			SourceID: valueOr(file.Istio.SourceID, config.kubernetes.SourceID), RootNamespace: valueOr(file.Istio.RootNamespace, "istio-system"),
		}
	}
	if file.Agentgateway != nil {
		config.agentgatewayEnabled = true
		config.agentgateway = agentgatewayplugin.CLIConfig{ClusterID: valueOr(file.Agentgateway.ClusterID, config.kubernetes.ClusterID), SourceID: valueOr(file.Agentgateway.SourceID, config.kubernetes.SourceID)}
	}
	if file.Kgateway != nil {
		config.kgatewayEnabled = true
		config.kgateway = kgatewayplugin.CLIConfig{
			ClusterID: valueOr(file.Kgateway.ClusterID, config.kubernetes.ClusterID), NetworkID: file.Kgateway.NetworkID,
			SourceID: valueOr(file.Kgateway.SourceID, config.kubernetes.SourceID), ControllerNames: valueOr(file.Kgateway.ControllerNames, kgatewayplugin.DefaultControllerName),
		}
	}
	if file.Cilium != nil {
		config.ciliumEnabled = true
		config.cilium = ciliumplugin.CLIConfig{ClusterID: valueOr(file.Cilium.ClusterID, config.kubernetes.ClusterID), SourceID: valueOr(file.Cilium.SourceID, config.kubernetes.SourceID)}
	}
	if file.Falco != nil {
		config.falcoEnabled = true
		config.falco = falcoplugin.CLIConfig{ClusterID: valueOr(file.Falco.ClusterID, config.kubernetes.ClusterID), SourceID: valueOr(file.Falco.SourceID, config.kubernetes.SourceID)}
	}
}

func relativeTo(base, path string) string {
	path = strings.TrimSpace(path)
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

func valueOr(value, fallback string) string {
	if value = strings.TrimSpace(value); value != "" {
		return value
	}
	return fallback
}

func cleanStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	cleaned := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, found := seen[value]; found {
			continue
		}
		seen[value] = struct{}{}
		cleaned = append(cleaned, value)
	}
	return cleaned
}
