package kubernetes

import "github.com/agentshield-dev/agentshield/pkg/discovery"

// ResourceSettings describes the provider fields emitted by the Kubernetes projector.
func ResourceSettings() []discovery.ResourceSettingDefinition {
	return []discovery.ResourceSettingDefinition{
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/service"}, Attribute: "kubernetes/service-type", Description: "How Kubernetes exposes the Service.", DefaultValue: "ClusterIP", Values: []discovery.ResourceSettingValue{{Value: "ClusterIP", Description: "The Service is reachable on a cluster-internal virtual IP."}, {Value: "NodePort", Description: "The Service is exposed on a port of each node."}, {Value: "LoadBalancer", Description: "The Service requests an external load balancer."}, {Value: "ExternalName", Description: "The Service aliases an external DNS name."}}},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/service"}, Attribute: "kubernetes/external-traffic-policy", Description: "How externally arriving Service traffic is routed across nodes.", DefaultValue: "Cluster", Values: []discovery.ResourceSettingValue{{Value: "Cluster", Description: "Traffic may be forwarded to endpoints on any node."}, {Value: "Local", Description: "Traffic is sent only to node-local endpoints and preserves the client address."}}},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/service"}, Attribute: "kubernetes/internal-traffic-policy", Description: "How cluster-internal Service traffic is routed across nodes.", DefaultValue: "Cluster", Values: []discovery.ResourceSettingValue{{Value: "Cluster", Description: "Traffic may be forwarded to endpoints on any node."}, {Value: "Local", Description: "Traffic is sent only to node-local endpoints."}}},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/service"}, Attribute: "kubernetes/ip-family-policy", Description: "Whether the Service requests one or two IP families.", DefaultValue: "SingleStack", Values: []discovery.ResourceSettingValue{{Value: "SingleStack", Description: "The Service uses one IP family."}, {Value: "PreferDualStack", Description: "The Service uses two IP families when the cluster supports them."}, {Value: "RequireDualStack", Description: "The Service requires two IP families."}}},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/networkpolicy"}, Attribute: "kubernetes/policy-types", Description: "JSON list of ingress and egress directions governed by the NetworkPolicy."},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/rolebinding", "kubernetes/clusterrolebinding"}, Attribute: "kubernetes/rbac-role-ref-kind", Description: "Whether the binding references a namespaced Role or cluster-wide ClusterRole.", Values: []discovery.ResourceSettingValue{{Value: "Role", Description: "The binding references a namespaced Role."}, {Value: "ClusterRole", Description: "The binding references a ClusterRole."}}},
	}
}
