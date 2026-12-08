package aws

import (
	"strconv"
	"strings"
)

// NetworkInterface is the normalized ENI observation published to the
// network-interfaces collection. Fields tagged json:"-" are delivery metadata
// excluded from the content digest.
type NetworkInterface struct {
	ID                   string   `json:"id"`
	OwnerID              string   `json:"ownerId"`
	VPCID                string   `json:"vpcId,omitempty"`
	SubnetID             string   `json:"subnetId,omitempty"`
	AvailabilityZone     string   `json:"availabilityZone,omitempty"`
	InterfaceType        string   `json:"interfaceType,omitempty"`
	Status               string   `json:"status,omitempty"`
	RequesterManaged     bool     `json:"requesterManaged,omitempty"`
	AttachmentInstanceID string   `json:"attachmentInstanceId,omitempty"`
	SecurityGroupIDs     []string `json:"securityGroupIds,omitempty"`
	Addresses            []string `json:"addresses,omitempty"`
	Revision             string   `json:"-"`
	EventID              string   `json:"-"`
}

// Instance is the normalized EC2 instance observation.
type Instance struct {
	ID               string `json:"id"`
	OwnerID          string `json:"ownerId"`
	VPCID            string `json:"vpcId,omitempty"`
	SubnetID         string `json:"subnetId,omitempty"`
	AvailabilityZone string `json:"availabilityZone,omitempty"`
	InstanceType     string `json:"instanceType,omitempty"`
	State            string `json:"state,omitempty"`
	// OperatorPrincipal is the AWS service that manages the instance, such as
	// ecs.amazonaws.com for ECS Managed Instances hosts.
	OperatorPrincipal string `json:"operatorPrincipal,omitempty"`
	Revision          string `json:"-"`
	EventID           string `json:"-"`
}

// Task is the normalized ECS task observation.
type Task struct {
	ID                      string   `json:"id"`
	Name                    string   `json:"name,omitempty"`
	OwnerID                 string   `json:"ownerId"`
	ClusterARN              string   `json:"clusterArn"`
	TaskDefinitionARN       string   `json:"taskDefinitionArn,omitempty"`
	TaskRoleARN             string   `json:"taskRoleArn,omitempty"`
	ContainerInstanceARN    string   `json:"containerInstanceArn,omitempty"`
	AvailabilityZone        string   `json:"availabilityZone,omitempty"`
	CapacityProviderName    string   `json:"capacityProviderName,omitempty"`
	LaunchType              string   `json:"launchType,omitempty"`
	DesiredStatus           string   `json:"desiredStatus,omitempty"`
	LastStatus              string   `json:"lastStatus,omitempty"`
	HealthStatus            string   `json:"healthStatus,omitempty"`
	NetworkInterfaceIDs     []string `json:"networkInterfaceIds,omitempty"`
	IsolationMode           string   `json:"isolationMode,omitempty"`
	AttestationPolicyStatus string   `json:"attestationPolicyStatus,omitempty"`
	Classifications         []string `json:"classifications,omitempty"`
	Version                 int64    `json:"version,omitempty"`
	// Group is "service:<name>" for tasks a service started.
	Group     string `json:"group,omitempty"`
	StartedBy string `json:"startedBy,omitempty"`
	// HostInstanceID is the EC2 instance behind ContainerInstanceARN.
	HostInstanceID string `json:"hostInstanceId,omitempty"`
	Revision       string `json:"-"`
	EventID        string `json:"-"`
}

// ServiceName returns the name of the service that started the task, or "".
func (t Task) ServiceName() string {
	name, found := strings.CutPrefix(t.Group, "service:")
	if !found {
		return ""
	}
	return name
}

// ECSCluster is the normalized ECS cluster observation.
type ECSCluster struct {
	Name              string   `json:"name"`
	ARN               string   `json:"arn"`
	OwnerID           string   `json:"ownerId"`
	Status            string   `json:"status,omitempty"`
	CapacityProviders []string `json:"capacityProviders,omitempty"`
	Revision          string   `json:"-"`
	EventID           string   `json:"-"`
}

// ECSService is the normalized ECS service observation. Classifications come
// from the service's tags; the raw tags are not kept.
type ECSService struct {
	Name              string          `json:"name"`
	ARN               string          `json:"arn"`
	OwnerID           string          `json:"ownerId"`
	ClusterName       string          `json:"clusterName"`
	ClusterARN        string          `json:"clusterArn"`
	CreatedAt         string          `json:"createdAt"`
	Status            string          `json:"status,omitempty"`
	TaskDefinitionARN string          `json:"taskDefinitionArn,omitempty"`
	LaunchType        string          `json:"launchType,omitempty"`
	CapacityProviders []string        `json:"capacityProviders,omitempty"`
	DesiredCount      int32           `json:"desiredCount"`
	RunningCount      int32           `json:"runningCount"`
	PendingCount      int32           `json:"pendingCount"`
	Deployments       []ECSDeployment `json:"deployments,omitempty"`
	Classifications   []string        `json:"classifications,omitempty"`
	Revision          string          `json:"-"`
	EventID           string          `json:"-"`
}

// Key is <cluster-name>/<service-name>/<created-at>, unique in a region.
func (s ECSService) Key() string { return s.ClusterName + "/" + s.Name + "/" + s.CreatedAt }

// RolloutState is the PRIMARY deployment's rollout state, or "".
func (s ECSService) RolloutState() string {
	for _, deployment := range s.Deployments {
		if deployment.Status == "PRIMARY" {
			return deployment.RolloutState
		}
	}
	return ""
}

// ECSDeployment is one deployment of a service.
type ECSDeployment struct {
	ID                string `json:"id"`
	Status            string `json:"status"`
	RolloutState      string `json:"rolloutState,omitempty"`
	TaskDefinitionARN string `json:"taskDefinitionArn"`
	DesiredCount      int32  `json:"desiredCount"`
	RunningCount      int32  `json:"runningCount"`
}

// ECSTaskDefinition is one task definition revision in use by a service or
// task. IsolationMode is the configured mode: SHARED when a Managed Instances
// definition omits trustedExecutionConfiguration, "" for other launch types.
type ECSTaskDefinition struct {
	ARN                         string   `json:"arn"`
	OwnerID                     string   `json:"ownerId"`
	Family                      string   `json:"family"`
	FamilyRevision              int32    `json:"revision"`
	RequiresCompatibilities     []string `json:"requiresCompatibilities,omitempty"`
	NetworkMode                 string   `json:"networkMode,omitempty"`
	TaskRoleARN                 string   `json:"taskRoleArn,omitempty"`
	ExecutionRoleARN            string   `json:"executionRoleArn,omitempty"`
	IsolationMode               string   `json:"isolationMode,omitempty"`
	AttestationPolicyConfigured bool     `json:"attestationPolicyConfigured,omitempty"`
	Revision                    string   `json:"-"`
	EventID                     string   `json:"-"`
}

// Key is <family>:<revision>.
func (d ECSTaskDefinition) Key() string { return d.Family + ":" + strconv.Itoa(int(d.FamilyRevision)) }

// ECSCapacityProvider is the normalized ECS capacity provider observation.
type ECSCapacityProvider struct {
	Name                 string `json:"name"`
	ARN                  string `json:"arn"`
	OwnerID              string `json:"ownerId"`
	ClusterName          string `json:"clusterName,omitempty"`
	Status               string `json:"status,omitempty"`
	Type                 string `json:"type,omitempty"`
	UpdateStatus         string `json:"updateStatus,omitempty"`
	NitroEnclavesEnabled bool   `json:"nitroEnclavesEnabled,omitempty"`
	Revision             string `json:"-"`
	EventID              string `json:"-"`
}

// SecurityGroup is the normalized security group observation with its
// ingress and egress rules.
type SecurityGroup struct {
	ID       string `json:"id"`
	OwnerID  string `json:"ownerId"`
	VPCID    string `json:"vpcId,omitempty"`
	Name     string `json:"name,omitempty"`
	Ingress  []Rule `json:"ingress"`
	Egress   []Rule `json:"egress"`
	Revision string `json:"-"`
	EventID  string `json:"-"`
}

// Rule is one normalized security group permission. Lists are sorted so
// equivalent provider responses digest identically.
type Rule struct {
	Protocol         string   `json:"protocol"`
	FromPort         *int32   `json:"fromPort,omitempty"`
	ToPort           *int32   `json:"toPort,omitempty"`
	IPv4Ranges       []string `json:"ipv4Ranges,omitempty"`
	IPv6Ranges       []string `json:"ipv6Ranges,omitempty"`
	PrefixListIDs    []string `json:"prefixListIds,omitempty"`
	SecurityGroupIDs []string `json:"securityGroupIds,omitempty"`
}

// Snapshot is one coherent, fully paginated read of the configured AWS APIs. The
// projector only ever sees a complete snapshot.
type Snapshot struct {
	NetworkInterfaces []NetworkInterface
	Instances         []Instance
	SecurityGroups    []SecurityGroup
	Tasks             []Task
	ECSClusters       []ECSCluster
	ECSServices       []ECSService
	TaskDefinitions   []ECSTaskDefinition
	CapacityProviders []ECSCapacityProvider
}
