package cilium

import "github.com/agentshield-dev/agentshield/pkg/discovery"

// ResourceSettings describes the provider fields emitted by the Cilium projector.
func ResourceSettings() []discovery.ResourceSettingDefinition {
	return []discovery.ResourceSettingDefinition{
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/pod"}, Attribute: "cilium/policy-enabled", Description: "Network-policy directions realized by the Cilium endpoint.", Values: []discovery.ResourceSettingValue{{Value: "both", Description: "Ingress and egress policy are enabled."}, {Value: "ingress", Description: "Only ingress policy is enabled."}, {Value: "egress", Description: "Only egress policy is enabled."}, {Value: "none", Description: "Network policy is disabled."}, {Value: "disabled", Description: "Network policy is disabled."}}},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/ciliumnetworkpolicy", "kubernetes/ciliumclusterwidenetworkpolicy"}, Attribute: "cilium/scope", Description: "Scope of the projected Cilium policy.", Values: []discovery.ResourceSettingValue{{Value: "namespace", Description: "The policy selects endpoints in its namespace."}, {Value: "cluster", Description: "The policy can select endpoints across the cluster."}}},
	}
}
