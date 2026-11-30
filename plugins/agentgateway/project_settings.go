package agentgateway

import "github.com/agentshield-dev/agentshield/pkg/discovery"

// ResourceSettings describes the provider fields emitted by the agentgateway projector.
func ResourceSettings() []discovery.ResourceSettingDefinition {
	conditions := []discovery.ResourceSettingValue{{Value: "true", Description: "The controller reports the condition as true."}, {Value: "false", Description: "The controller reports the condition as false."}, {Value: "unknown", Description: "The controller has not established the condition."}}
	return []discovery.ResourceSettingDefinition{
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/gatewayclass", "kubernetes/gateway", "kubernetes/httproute"}, Attribute: "agentgateway/accepted", Description: "Whether agentgateway accepted the Gateway API resource.", Values: conditions},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/gateway"}, Attribute: "agentgateway/programmed", Description: "Whether agentgateway reports the Gateway as programmed.", Values: conditions},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/httproute"}, Attribute: "agentgateway/resolved-refs", Description: "Whether references used by the HTTPRoute were resolved.", Values: conditions},
		{PluginID: PluginID, ResourceKinds: []string{"kubernetes/gateway"}, Attribute: "agentgateway/class-source", Description: "Whether the Gateway class association came from observed status or configured intent.", Values: []discovery.ResourceSettingValue{{Value: "observed", Description: "The association is reported in observed controller state."}, {Value: "configured", Description: "The association comes only from the Gateway specification."}}},
	}
}
