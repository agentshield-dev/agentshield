package detector

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentshield-dev/agentshield/pkg/graph"
	"github.com/agentshield-dev/agentshield/pkg/telemetry"
)

func TestResourceRuleEvaluatesProjectedClusterRoleBinding(t *testing.T) {
	projected := func(id string) graph.Resource {
		return resourceWithAuthoringContext(t, id, "kubernetes/clusterrolebinding", map[string]string{
			"kubernetes/rbac-role-ref-kind": "ClusterRole",
			"kubernetes/rbac-role-ref-name": "cluster-admin",
		})
	}
	target, other := projected("binding-target"), projected("binding-other")
	engine, err := New(DefaultConfig(), DefaultRuleset())
	if err != nil {
		t.Fatal(err)
	}
	rule := Rule{
		ID: "clusterrolebinding/target/cluster-admin", Revision: 1, InputVersion: InputVersion, PluginID: "*", ScopeResourceID: target.ID,
		Type: "resource", Kind: target.Kind, Expression: "'kubernetes/rbac-role-ref-kind' in attributes && 'kubernetes/rbac-role-ref-name' in attributes && attributes['kubernetes/rbac-role-ref-kind'] == 'ClusterRole' && attributes['kubernetes/rbac-role-ref-name'] == 'cluster-admin'",
		Risk: RiskHigh, Reasons: []string{"cluster_admin_binding"},
	}
	if err := engine.SetResourceRules([]ResourceRule{{Rule: rule, Mode: RuleModeActive}}); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Detect(context.Background(), graph.Snapshot{}, graph.Snapshot{Resources: []graph.Resource{target, other}}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var authored []InvestigationSignal
	for _, signal := range result.Signals {
		if signal.RuleID != "" {
			authored = append(authored, signal)
		}
	}
	if len(authored) != 1 || authored[0].RuleID != rule.ID || !slices.Equal(authored[0].AnchorIDs, []string{target.ID}) {
		t.Fatalf("authored signals=%#v, want only the scoped ClusterRoleBinding", authored)
	}
	if !slices.Equal(result.EvaluatedResourceIDs, []string{"binding-other", "binding-target"}) {
		t.Fatalf("evaluated resources=%v", result.EvaluatedResourceIDs)
	}
}

func TestResourceEventsIgnoreOpaqueSourceRevision(t *testing.T) {
	attributes := map[string]string{"kubernetes/service-type": "LoadBalancer"}
	before := resourceWithAuthoringContext(t, "service", "kubernetes/service", attributes, strings.Repeat("a", 64))
	after := resourceWithAuthoringContext(t, "service", "kubernetes/service", attributes, strings.Repeat("b", 64))
	if events := Events(graph.Snapshot{Resources: []graph.Resource{before}}, graph.Snapshot{Resources: []graph.Resource{after}}, time.Time{}); len(events) != 0 {
		t.Fatalf("opaque source revision emitted model-visible events: %#v", events)
	}
}

func TestResourceEventsIncludeRemovedContextsForReconciliation(t *testing.T) {
	resource := resourceWithAuthoringContext(t, "service", "aws/ecs-service", map[string]string{"aws/ecs-isolation-mode": "SHARED"})
	events := Events(graph.Snapshot{Resources: []graph.Resource{resource}}, graph.Snapshot{}, time.Time{})
	if len(events) != 1 || !events[0].Removed || !slices.Equal(events[0].SubjectIDs, []string{"service"}) {
		t.Fatalf("removed resource events=%#v", events)
	}
}

func TestEventsEmitOnlyNewEdgesWithDestinationClassAndRole(t *testing.T) {
	resource := func(id, kind, key string, attributes map[string]string) graph.Resource {
		return graph.Resource{ID: id, Kind: kind, Identity: graph.IdentityClaim{ImmutableKey: key}, Assertions: []graph.ResourceAssertion{{Attributes: attributes}}}
	}
	edge := func(object, leaseExpiry string) graph.Relationship {
		return graph.Relationship{ID: "edge-" + object, SubjectID: "pod", Predicate: graph.PredicateCommunicates, ObjectID: object, Assertions: []graph.RelationshipAssertion{{
			Predicate: graph.PredicateCommunicates, Properties: map[string]string{"telemetry/lease-expires-at": leaseExpiry},
			PluginID: "telemetry", SourceID: "runtime", RuleID: "telemetry.communication-edge-lease",
		}}}
	}
	resources := []graph.Resource{
		resourceWithAuthoringContext(t, "deployment", "kubernetes/deployment", nil),
		resource("pod", "kubernetes/pod", "pod", nil),
		resource("api-service", "kubernetes/service", "service", map[string]string{"network/role": graph.NetworkRoleControlPlaneAPI, "network/addresses": `["ip/34.1.2.3"]`}),
		resource("api", "network/destination", "ip/34.1.2.3", nil),
		resource("known", "network/destination", "ip/1.1.1.1", nil),
		resource("internet", "network/destination", "ip/8.8.8.8", nil),
	}
	instantiates := graph.Relationship{ID: "instantiates", SubjectID: "deployment", Predicate: graph.PredicateInstantiates, ObjectID: "pod"}
	previous := graph.Snapshot{Resources: resources, Relationships: []graph.Relationship{instantiates, edge("known", "t1")}}
	current := graph.Snapshot{Resources: resources, Relationships: []graph.Relationship{instantiates, edge("known", "t2"), edge("api", "t2"), edge("internet", "t2")}}

	inputs := map[string]Input{}
	for _, event := range Events(previous, current, time.Unix(100, 0)) {
		if event.Kind != string(graph.PredicateCommunicates) {
			continue
		}
		for _, object := range []string{"api", "known", "internet"} {
			if slices.Contains(event.AnchorIDs, object) {
				inputs[object] = event.Input
			}
		}
	}
	want := map[string]Input{
		"api":      {DestinationIPClass: "public", DestinationRole: graph.NetworkRoleControlPlaneAPI, DestinationResourceID: "api"},
		"internet": {DestinationIPClass: "public", DestinationResourceID: "internet"},
	}
	if len(inputs) != len(want) || !reflect.DeepEqual(inputs["api"], want["api"]) || !reflect.DeepEqual(inputs["internet"], want["internet"]) {
		t.Fatalf("inputs=%#v, want only new edges %#v", inputs, want)
	}

	rule := Rule{
		ID: "new-public", Revision: 1, InputVersion: InputVersion, PluginID: "*", ScopeResourceID: "deployment",
		Type: "relationship", Kind: string(graph.PredicateCommunicates),
		Expression: "destination_ip_class == 'public' && destination_role == '' && destination_resource_id == 'internet'", Risk: RiskMedium, Reasons: []string{"new_public_destination"},
	}
	engine, err := New(DefaultConfig(), Ruleset{ID: "edges", Rules: []Rule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Detect(context.Background(), previous, current, time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	var ruleSignals []InvestigationSignal
	for _, signal := range result.Signals {
		if signal.RuleID != "" {
			ruleSignals = append(ruleSignals, signal)
		}
	}
	if len(ruleSignals) != 1 || ruleSignals[0].RuleID != "new-public" || !slices.Contains(ruleSignals[0].AnchorIDs, "internet") {
		t.Fatalf("rule signals=%#v, want only the new unknown public edge", ruleSignals)
	}
}

func TestWorkloadShellRuleFiresOncePerNewPodProcessSeries(t *testing.T) {
	shellClaim, err := graph.ProcessClassClaim("cluster-a", graph.ProcessClassShell)
	if err != nil {
		t.Fatal(err)
	}
	resources := []graph.Resource{
		resourceWithAuthoringContext(t, "deployment", "kubernetes/deployment", nil), {ID: "other-deployment", Kind: "kubernetes/deployment"},
		{ID: "replicaset", Kind: "kubernetes/replicaset"},
		{ID: "pod", Kind: "kubernetes/pod"}, {ID: "other-pod", Kind: "kubernetes/pod"}, {ID: "shell", Kind: "process/class", Identity: shellClaim},
	}
	relationships := []graph.Relationship{
		{ID: "instantiates-replicaset", SubjectID: "deployment", Predicate: graph.PredicateInstantiates, ObjectID: "replicaset"},
		{ID: "instantiates-pod", SubjectID: "replicaset", Predicate: graph.PredicateInstantiates, ObjectID: "pod"},
		{ID: "other-instantiates", SubjectID: "other-deployment", Predicate: graph.PredicateInstantiates, ObjectID: "other-pod"},
		{ID: "owner-cycle", SubjectID: "replicaset", Predicate: graph.PredicateInstantiates, ObjectID: "deployment"},
	}
	shell := func(id, pod, firstSeen string, count uint64) graph.TelemetryEvent {
		return graph.TelemetryEvent{
			ID: id, Kind: telemetry.EventKindProcessExec, SubjectID: pod, ObjectID: "shell", Operation: "spawn-shell", Outcome: "observed", Count: count,
			Properties: map[string]string{"telemetry/first-seen": firstSeen}, PluginID: "falco", SourceID: "cluster-a/falco",
		}
	}
	rule := Rule{
		ID: "deployment-no-shell", Revision: 1, InputVersion: InputVersion, PluginID: "falco", ScopeResourceID: "deployment",
		Type: "telemetry", Kind: telemetry.EventKindProcessExec, Expression: "operation == 'spawn-shell' && process_class == 'shell'", Risk: RiskHigh, Reasons: []string{"workload_spawned_shell"},
	}
	edgeRule := Rule{
		ID: "deployment-executes-shell", Revision: 1, InputVersion: InputVersion, PluginID: "falco", ScopeResourceID: "deployment",
		Type: "relationship", Kind: string(graph.PredicateExecutes), Expression: "process_class == 'shell'", Risk: RiskHigh, Reasons: []string{"workload_executes_shell"},
	}
	engine, err := New(DefaultConfig(), Ruleset{ID: "shell", Rules: []Rule{rule, edgeRule}})
	if err != nil {
		t.Fatal(err)
	}
	executes := func(pod string) graph.Relationship {
		return graph.Relationship{ID: "executes-" + pod, SubjectID: pod, Predicate: graph.PredicateExecutes, ObjectID: "shell", Assertions: []graph.RelationshipAssertion{{
			Predicate: graph.PredicateExecutes, PluginID: "falco", SourceID: "cluster-a/falco", RuleID: "telemetry.process-execution-lease",
		}}}
	}
	empty := graph.Snapshot{Resources: resources, Relationships: relationships}
	first := graph.Snapshot{
		Resources: resources, Relationships: append(slices.Clone(relationships), executes("pod")),
		Telemetry: []graph.TelemetryEvent{shell("a", "pod", "2026-10-15T12:00:00Z", 1)},
	}
	result, err := engine.Detect(context.Background(), empty, first, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	fired := map[string]int{}
	for _, signal := range result.Signals {
		if signal.RuleID == "" {
			if slices.Contains(signal.Reasons, "new_communication_pair") {
				t.Fatalf("builtin novelty labeled process execution as communication: %#v", signal)
			}
			continue
		}
		if !slices.Contains(signal.AnchorIDs, "deployment") {
			t.Fatalf("rule signal is not anchored to the Deployment: %#v", signal)
		}
		fired[signal.RuleID]++
	}
	if len(fired) != 2 || fired[rule.ID] != 1 || fired[edgeRule.ID] != 1 {
		t.Fatalf("signals=%#v, want one telemetry and one relationship shell signal", result.Signals)
	}
	for _, event := range Events(empty, first, time.Time{}) {
		if !slices.Equal(event.SubjectIDs, []string{"deployment", "pod"}) || !slices.Contains(event.AnchorIDs, "shell") {
			t.Fatalf("event subjects=%v anchors=%v, want the Pod and its Deployment as subjects", event.SubjectIDs, event.AnchorIDs)
		}
	}

	repeated := graph.Snapshot{Resources: resources, Relationships: append(slices.Clone(relationships), executes("pod"), executes("other-pod")), Telemetry: []graph.TelemetryEvent{
		shell("a2", "pod", "2026-10-15T12:00:00Z", 2), shell("b", "other-pod", "2026-10-15T12:01:00Z", 1),
	}}
	result, err = engine.Detect(context.Background(), first, repeated, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, signal := range result.Signals {
		if signal.RuleID != "" {
			t.Fatalf("repeat shell or another Deployment's shell signaled: %#v", signal)
		}
	}

	if _, err := New(DefaultConfig(), Ruleset{ID: "invalid", Rules: []Rule{{
		ID: "role", Revision: 1, InputVersion: InputVersion, PluginID: "falco", Type: "telemetry", Kind: telemetry.EventKindProcessExec,
		Expression: "destination_role == ''", Risk: RiskLow, Reasons: []string{"role"},
	}}}); err == nil {
		t.Fatal("process execution selector declared a network destination role")
	}
	if _, err := New(DefaultConfig(), Ruleset{ID: "invalid", Rules: []Rule{{
		ID: "class", Revision: 1, InputVersion: InputVersion, PluginID: "cilium", Type: "telemetry", Kind: telemetry.EventKindNetworkFlow,
		Expression: "process_class == 'shell'", Risk: RiskLow, Reasons: []string{"class"},
	}}}); err == nil {
		t.Fatal("network flow selector declared a process class")
	}
	if !strings.Contains(CELSelectorDescription(), "`relationship:executes`") || !strings.Contains(CELExpressionDescription(), "`shell` (an interactive shell") {
		t.Fatalf("authoring contract omits process classes:\n%s\n%s", CELSelectorDescription(), CELExpressionDescription())
	}
}

func TestEventsAttachAuthoringControllersToPodActivity(t *testing.T) {
	for _, test := range []struct {
		name      string
		kind      string
		projected bool
		want      bool
	}{
		{name: "projected deployment", kind: "kubernetes/deployment", projected: true, want: true},
		{name: "projected custom controller", kind: "kubernetes/job", projected: true, want: true},
		{name: "unprojected deployment", kind: "kubernetes/deployment"},
	} {
		t.Run(test.name, func(t *testing.T) {
			controller := graph.Resource{ID: "controller", Kind: test.kind}
			if test.projected {
				controller = resourceWithAuthoringContext(t, "controller", test.kind, nil)
			}
			snapshot := graph.Snapshot{
				Resources:     []graph.Resource{controller, {ID: "pod", Kind: "kubernetes/pod"}, {ID: "destination", Kind: "kubernetes/service"}},
				Relationships: []graph.Relationship{{SubjectID: "controller", Predicate: graph.PredicateInstantiates, ObjectID: "pod"}},
				Telemetry:     []graph.TelemetryEvent{{ID: "request", Kind: telemetry.EventKindActiveProbe, SubjectID: "pod", ObjectID: "destination", Properties: map[string]string{"telemetry/first-seen": "2026-10-15T12:00:00Z"}}},
			}
			events := Events(graph.Snapshot{}, snapshot, time.Time{})
			found := false
			for _, event := range events {
				found = found || slices.Contains(event.SubjectIDs, "controller")
			}
			if found != test.want {
				t.Fatalf("controller attached=%t, want %t: %#v", found, test.want, events)
			}
		})
	}
}

func TestResourceRuleUsesProviderNeutralGovernance(t *testing.T) {
	rule := Rule{
		ID: "deployment-without-ingress-governance", Revision: 1, InputVersion: InputVersion, PluginID: "*", ScopeResourceID: "deployment",
		Type: "resource", Kind: "kubernetes/deployment",
		Expression: "!governance_truncated && !governance.exists(g, g.domain == 'network-access' && g.effect == 'restrict' && g.direction in ['ingress', 'bidirectional'])",
		Risk:       RiskMedium, Reasons: []string{"missing_ingress_governance"},
	}
	engine, err := New(DefaultConfig(), Ruleset{ID: "governance"})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		plugin    string
		domain    graph.SecurityDomain
		direction string
		service   bool
		direct    bool
		l4        bool
		want      int
	}{
		{name: "Kubernetes NetworkPolicy", plugin: "kubernetes", domain: graph.SecurityDomainNetworkAccess, direction: "ingress"},
		{name: "CiliumNetworkPolicy", plugin: "cilium", domain: graph.SecurityDomainNetworkAccess, direction: "ingress"},
		{name: "bidirectional network policy", plugin: "cilium", domain: graph.SecurityDomainNetworkAccess, direction: "bidirectional"},
		{name: "Istio L4 AuthorizationPolicy", plugin: "istio", domain: graph.SecurityDomainAuthorization, direction: "ingress", l4: true},
		{name: "Istio L7 AuthorizationPolicy", plugin: "istio", domain: graph.SecurityDomainAuthorization, direction: "ingress", want: 1},
		{name: "egress network policy", plugin: "cilium", domain: graph.SecurityDomainNetworkAccess, direction: "egress", want: 1},
		{name: "no governance", want: 1},
		{name: "Service exposed Pod", plugin: "cilium", domain: graph.SecurityDomainNetworkAccess, direction: "ingress", service: true},
		{name: "directly governed arbitrary resource", plugin: "vendor", domain: graph.SecurityDomainNetworkAccess, direction: "ingress", direct: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			resource := resourceWithAuthoringContext(t, "deployment", "kubernetes/deployment", nil)
			resources := []graph.Resource{resource, {ID: "pod", Kind: "kubernetes/pod"}, {ID: "policy", Kind: "policy"}}
			relationships := []graph.Relationship{{SubjectID: "deployment", Predicate: graph.PredicateInstantiates, ObjectID: "pod"}}
			if test.service {
				resource = resourceWithAuthoringContext(t, "service", "kubernetes/service", nil)
				resources[0] = resource
				relationships = []graph.Relationship{{SubjectID: "service", Predicate: graph.PredicateExposes, ObjectID: "pod"}}
				rule.ScopeResourceID = "service"
				rule.Kind = "kubernetes/service"
			} else if test.direct {
				resource = resourceWithAuthoringContext(t, "resource", "vendor/resource", nil)
				resources[0] = resource
				relationships = nil
				rule.ScopeResourceID = "resource"
				rule.Kind = "vendor/resource"
			} else {
				rule.ScopeResourceID = "deployment"
				rule.Kind = "kubernetes/deployment"
			}
			if test.plugin != "" {
				effect := "restrict"
				if test.domain == graph.SecurityDomainAuthorization {
					effect = "allow"
				}
				subjectID := "pod"
				if test.direct {
					subjectID = "resource"
				}
				assertions := []graph.RelationshipAssertion{{PluginID: test.plugin, SourceID: "cluster", RuleID: "policy", Properties: semanticAttributes(t, graph.SecuritySemantics{
					Version: graph.SecuritySemanticsV1, Class: graph.SecurityClassGovernance, Domain: test.domain,
					State: graph.SecurityStateDeclared, Effect: effect, Scope: "workload", Direction: test.direction, Coverage: "complete",
				})}}
				if test.l4 {
					assertions = append(assertions, graph.RelationshipAssertion{PluginID: test.plugin, SourceID: "cluster", RuleID: "network-access", Properties: semanticAttributes(t, graph.SecuritySemantics{
						Version: graph.SecuritySemanticsV1, Class: graph.SecurityClassGovernance, Domain: graph.SecurityDomainNetworkAccess,
						State: graph.SecurityStateDeclared, Effect: "restrict", Scope: "workload", Direction: "ingress", Coverage: "partial", Protocols: []string{"TCP"},
					})})
				}
				relationships = append(relationships, graph.Relationship{
					SubjectID: subjectID, Predicate: graph.PredicateGovernedBy, ObjectID: "policy",
					Assertions: assertions,
				})
			}
			if err := engine.SetResourceRules([]ResourceRule{{Rule: rule, Mode: RuleModeActive}}); err != nil {
				t.Fatal(err)
			}
			result, err := engine.Detect(context.Background(), graph.Snapshot{}, graph.Snapshot{Resources: resources, Relationships: relationships}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			var matches int
			for _, signal := range result.Signals {
				if signal.RuleID == rule.ID {
					matches++
				}
			}
			if matches != test.want {
				t.Fatalf("rule matches=%d, want %d; signals=%#v", matches, test.want, result.Signals)
			}
		})
	}
}

func resourceWithAuthoringContext(t *testing.T, id, kind string, attributes map[string]string, sourceRevision ...string) graph.Resource {
	t.Helper()
	context, err := graph.NewResourceAuthoringContext(map[string]any{}, attributes)
	if err != nil {
		t.Fatal(err)
	}
	if len(sourceRevision) > 0 {
		context.SourceRevisionSHA256 = sourceRevision[0]
	}
	encoded, err := json.Marshal(context)
	if err != nil {
		t.Fatal(err)
	}
	return graph.Resource{ID: id, Kind: kind, Assertions: []graph.ResourceAssertion{{
		PluginID: "kubernetes", SourceID: "cluster", Attributes: map[string]string{graph.ResourceAuthoringContextAttribute: string(encoded)},
	}}}
}
