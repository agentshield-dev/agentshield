package reasoning

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentshield-dev/agentshield/pkg/detector"

	"github.com/agentshield-dev/agentshield/pkg/graph"
	"github.com/agentshield-dev/agentshield/pkg/remediation"
	"github.com/agentshield-dev/agentshield/pkg/state"
)

func TestFindingSinkPersistsPromotedFindingRemediations(t *testing.T) {
	packet := Packet{
		AnalysisID: "analysis", HydratedGraphRevision: remediationTestGraphRevision,
		Resources: []Resource{{
			ID: "target", Kind: "kubernetes/pod", ResourceContextSHA256: remediationTestResourceContextSHA256, Identity: graph.IdentityClaim{
				Scheme: graph.IdentityScheme{Group: "kubernetes.io", Version: "v1", Kind: "Object"}, AuthorityID: "cluster", ImmutableKey: "v1/pod/uid",
			},
		}},
		Telemetry: []Telemetry{{ID: "fact", SubjectID: "target", EvidenceIDs: []string{"evidence"}}},
		Signals:   []detector.InvestigationSignal{{ID: "signal", Risk: detector.RiskHigh}},
	}
	response := Response{Assessment: Assessment{
		Decision: "candidate_finding", Category: "new_exposure", Severity: "high", ModelUncertainty: "low", Summary: "Unexpected ingress",
		AffectedEntityIDs: []string{"target"}, SignalIDs: []string{"signal"},
		Claims: []Claim{{Mode: "observed", SupportingIDs: []string{"signal", "fact", "evidence"}}},
		RemediationSuggestions: []remediation.Suggestion{
			{Intent: remediation.IntentNetworkDeclareIngressIsolation, TargetEntityIDs: []string{"target"}, SupportingIDs: []string{"signal", "fact", "evidence"}},
			{Intent: remediation.IntentTransportRequireMutualTLS, TargetEntityIDs: []string{"target"}, SupportingIDs: []string{"signal", "fact", "evidence"}},
		},
	}}
	promotion := Promote(packet, response)
	store := &recordingFindingStore{}
	createdAt := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	sink, err := NewFindingSink(store, func() time.Time { return createdAt })
	if err != nil {
		t.Fatal(err)
	}
	evaluation := Evaluation{Analysis: AnalysisRun{Outcome: AnalysisOutcome{
		Validation: "accepted", EffectivePacket: packet, Response: response, Promotion: promotion,
	}}}
	if err := sink.RecordReasoningEvaluation(context.Background(), evaluation); err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 || store.finding.ID != promotion.FindingID || store.finding.Summary != "Unexpected ingress" || store.finding.CreatedAt != createdAt || len(store.finding.Remediations) != 2 {
		t.Fatalf("stored finding = %#v, calls = %d", store.finding, store.calls)
	}
	if store.finding.Remediations[0].Intent != remediation.IntentNetworkDeclareIngressIsolation || store.finding.Remediations[1].Intent != remediation.IntentTransportRequireMutualTLS {
		t.Fatalf("stored remediations = %#v", store.finding.Remediations)
	}
}

func TestRuleFindingPreservesFindingWithoutFenceableContext(t *testing.T) {
	evaluation := Evaluation{
		Window: ChangeWindow{Checkpoint: state.GraphCheckpoint{ThroughSequence: 9, View: state.GraphView{Revision: remediationTestGraphRevision, Snapshot: graph.Snapshot{Resources: []graph.Resource{{
			ID: "service", Kind: "aws/ecs-service", Identity: graph.IdentityClaim{Scheme: graph.IdentityScheme{Group: "aws.amazon.com", Version: "v1", Kind: "Resource"}, AuthorityID: "account", ImmutableKey: "service"},
		}}}}}},
		RuleSignals: []detector.InvestigationSignal{{ID: "signal", Risk: detector.RiskHigh, RuleID: "rule", RuleRevision: 1, RuleType: "resource", AnchorIDs: []string{"service"}, RemediationIntent: remediation.IntentWorkloadRequireIsolation}},
	}
	findings, err := RuleFindings(evaluation, time.Now())
	if err != nil || len(findings) != 1 || len(findings[0].Remediations) != 0 {
		t.Fatalf("findings=%#v err=%v", findings, err)
	}
}

func resourceRuleAssertion(t *testing.T, evidenceIDs ...string) graph.ResourceAssertion {
	t.Helper()
	authoringContext, err := graph.NewResourceAuthoringContext(map[string]any{"isolation": "SHARED"}, map[string]string{"classification": "untrusted-code"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(authoringContext)
	if err != nil {
		t.Fatal(err)
	}
	return graph.ResourceAssertion{EvidenceIDs: evidenceIDs, Attributes: map[string]string{graph.ResourceAuthoringContextAttribute: string(encoded)}}
}

func TestFindingSinkPersistsPromotedFindingWithoutRemediations(t *testing.T) {
	packet := Packet{
		AnalysisID: "analysis", HydratedGraphRevision: remediationTestGraphRevision,
		Resources: []Resource{{ID: "target", Kind: "kubernetes/pod", Identity: graph.IdentityClaim{
			Scheme: graph.IdentityScheme{Group: "kubernetes.io", Version: "v1", Kind: "Object"}, AuthorityID: "cluster", ImmutableKey: "v1/pod/uid",
		}}},
		Telemetry: []Telemetry{{ID: "fact", SubjectID: "target", EvidenceIDs: []string{"evidence"}}},
		Signals:   []detector.InvestigationSignal{{ID: "signal", Risk: detector.RiskHigh}},
	}
	response := Response{Assessment: Assessment{
		Decision: "candidate_finding", Category: "new_exposure", Severity: "high", ModelUncertainty: "low", Summary: "Unexpected ingress",
		AffectedEntityIDs: []string{"target"}, SignalIDs: []string{"signal"},
		Claims: []Claim{{Mode: "observed", SupportingIDs: []string{"signal", "fact", "evidence"}}},
		RemediationSuggestions: []remediation.Suggestion{{
			Intent: remediation.IntentNetworkDeclareIngressIsolation, TargetEntityIDs: []string{"target"}, SupportingIDs: []string{"signal", "fact", "evidence"},
		}},
	}}
	promotion := Promote(packet, response)
	store := &recordingFindingStore{}
	sink, err := NewFindingSink(store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	evaluation := Evaluation{Analysis: AnalysisRun{Outcome: AnalysisOutcome{
		Validation: "accepted", EffectivePacket: packet, Response: response, Promotion: promotion,
	}}}
	if err := sink.RecordReasoningEvaluation(context.Background(), evaluation); err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 || store.finding.ID != promotion.FindingID || len(store.finding.Remediations) != 0 {
		t.Fatalf("stored finding = %#v, calls = %d", store.finding, store.calls)
	}
}

func TestFindingSinkInvalidatesFindingsTouchedByContribution(t *testing.T) {
	store := &recordingFindingStore{}
	invalidatedAt := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	sink, err := NewFindingSink(store, func() time.Time { return invalidatedAt })
	if err != nil {
		t.Fatal(err)
	}
	evaluation := Evaluation{Window: ChangeWindow{
		Checkpoint: state.GraphCheckpoint{ThroughSequence: 9, View: state.GraphView{Revision: remediationTestGraphRevision}},
		Events: []state.ContributionChangeEvent{{Added: []state.AssertionChange{{Entity: state.EntityLocator{
			EntityType: "relationship", SubjectID: "target", ObjectID: "policy",
		}}}}},
	}, DetectionError: "rule runtime error"}
	if err := sink.RecordReasoningEvaluation(context.Background(), evaluation); err != nil {
		t.Fatal(err)
	}
	if store.invalidationCalls != 1 || store.invalidationSequence != 9 || store.invalidationGraphRevision != remediationTestGraphRevision || store.invalidatedAt != invalidatedAt || len(store.invalidatedEntityIDs) != 2 || store.invalidatedEntityIDs[0] != "policy" || store.invalidatedEntityIDs[1] != "target" || store.reconcileRuleEpisodes {
		t.Fatalf("invalidation = %#v", store)
	}
}

func TestFindingSinkRebaseInvalidatesAndReconcilesPosture(t *testing.T) {
	store := &recordingFindingStore{}
	invalidatedAt := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	sink, err := NewFindingSink(store, func() time.Time { return invalidatedAt })
	if err != nil {
		t.Fatal(err)
	}
	evaluation := Evaluation{
		Window:               ChangeWindow{Checkpoint: state.GraphCheckpoint{ThroughSequence: 9, View: state.GraphView{Revision: remediationTestGraphRevision}}},
		Rebased:              true,
		DetectionOmitted:     map[string]int{"signals": 1},
		EvaluatedResourceIDs: []string{"resource"},
		RuleSignals: []detector.InvestigationSignal{{
			ID: "signal", Risk: detector.RiskHigh, RuleID: "rule", RuleRevision: 1, RuleType: "resource", AnchorIDs: []string{"resource"},
		}},
	}
	if err := sink.RecordReasoningEvaluation(context.Background(), evaluation); err != nil {
		t.Fatal(err)
	}
	if store.invalidationCalls != 1 || store.invalidationGraphRevision != remediationTestGraphRevision || store.invalidationSequence != 9 || !slices.Equal(store.invalidatedEntityIDs, []string{"resource"}) ||
		store.ruleInvalidationCalls != 1 || store.calls != 1 || store.finding.Lifecycle != state.FindingLifecyclePosture || !store.reconcileRuleEpisodes || store.closeAllRuleEpisodes {
		t.Fatalf("invalidation = %#v", store)
	}
}

func TestFindingSinkValidatesRuleFindingsBeforeInvalidation(t *testing.T) {
	store := &recordingFindingStore{}
	sink, err := NewFindingSink(store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	evaluation := Evaluation{
		Window:               ChangeWindow{Checkpoint: state.GraphCheckpoint{ThroughSequence: 9, View: state.GraphView{Revision: remediationTestGraphRevision}}},
		EvaluatedResourceIDs: []string{"missing"},
		RuleSignals: []detector.InvestigationSignal{{
			ID: "signal", RuleID: strings.Repeat("r", 129), RuleRevision: 1, RuleType: "resource", AnchorIDs: []string{"missing"},
		}},
	}
	if err := sink.RecordReasoningEvaluation(context.Background(), evaluation); err == nil {
		t.Fatal("invalid rule finding succeeded")
	}
	if store.ruleInvalidationCalls != 0 || store.calls != 0 {
		t.Fatalf("evaluation partially persisted: %#v", store)
	}
}

func TestRuleFindingsSeparateResourcePostureByTarget(t *testing.T) {
	evaluation := Evaluation{
		Window: ChangeWindow{Checkpoint: state.GraphCheckpoint{ThroughSequence: 9, View: state.GraphView{Revision: remediationTestGraphRevision}}},
		RuleSignals: []detector.InvestigationSignal{
			{ID: "a", Risk: detector.RiskHigh, RuleID: "rule", RuleRevision: 1, RuleType: "resource", AnchorIDs: []string{"resource-a"}},
			{ID: "b", Risk: detector.RiskHigh, RuleID: "rule", RuleRevision: 1, RuleType: "resource", AnchorIDs: []string{"resource-b"}},
		},
	}
	findings, err := RuleFindings(evaluation, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 || !slices.Equal(findings[0].AffectedEntityIDs, []string{"resource-a"}) || !slices.Equal(findings[1].AffectedEntityIDs, []string{"resource-b"}) {
		t.Fatalf("resource findings = %#v", findings)
	}
}

func TestFindingSinkPersistsActiveRuleMatchesWithoutAgent(t *testing.T) {
	store := &recordingFindingStore{}
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	sink, err := NewFindingSink(store, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	rule := func(id, ruleID string, risk detector.Risk, anchors ...string) detector.InvestigationSignal {
		return detector.InvestigationSignal{ID: id, Risk: risk, Reasons: []string{"resource_rule_match"}, AnchorIDs: anchors, RuleID: ruleID, RuleTitle: "Untrusted code requires isolation", RuleRevision: 2, RuleType: "resource"}
	}
	evaluation := Evaluation{
		Window: ChangeWindow{Checkpoint: state.GraphCheckpoint{ThroughSequence: 9, View: state.GraphView{Revision: remediationTestGraphRevision}}},
		RuleSignals: []detector.InvestigationSignal{
			rule("signal-b", "deployment/checkout/rule-1", detector.RiskMedium, "checkout"),
			rule("signal-a", "deployment/checkout/rule-1", detector.RiskHigh, "checkout"),
		},
		Investigation: InvestigationBelowThreshold,
	}
	if err := sink.RecordReasoningEvaluation(context.Background(), evaluation); err != nil {
		t.Fatal(err)
	}
	finding := store.finding
	if store.calls != 1 || finding.Origin != state.FindingOriginDetectionRule || finding.DetectionRuleID != "deployment/checkout/rule-1" ||
		finding.DetectionRuleRevision != 2 || finding.Lifecycle != state.FindingLifecyclePosture || finding.Severity != "high" || finding.Category != "detection_rule_match" ||
		finding.Summary != "Untrusted code requires isolation" || !slices.Equal(finding.SignalIDs, []string{"signal-a", "signal-b"}) ||
		!slices.Equal(finding.AffectedEntityIDs, []string{"checkout"}) {
		t.Fatalf("rule finding = %#v calls=%d", finding, store.calls)
	}
	if err := finding.Validate(); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(evaluation.RuleSignals)
	again, err := RuleFindings(evaluation, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 1 || again[0].ID != finding.ID || again[0].Summary != finding.Summary {
		t.Fatalf("rule finding is not stable under reordering: %#v", again)
	}
	evaluation.RuleSignals = []detector.InvestigationSignal{rule("telemetry", "shell", detector.RiskHigh, "checkout")}
	evaluation.RuleSignals[0].RuleType = "telemetry"
	occurrences, err := RuleFindings(evaluation, now)
	if err != nil || len(occurrences) != 1 || occurrences[0].Lifecycle != state.FindingLifecycleOccurrence {
		t.Fatalf("telemetry rule findings = %#v err=%v", occurrences, err)
	}
	evaluation.RuleSignals = nil
	evaluation.ShadowSignals = []detector.InvestigationSignal{{ID: "shadow", Risk: detector.RiskCritical, Reasons: []string{"draft"}, RuleID: "draft", RuleRevision: 1, RuleMode: detector.RuleModeShadow}}
	evaluation.Signals = []detector.InvestigationSignal{{ID: "novelty", Risk: detector.RiskCritical, Reasons: []string{"new_public_exposure"}}}
	findings, err := RuleFindings(evaluation, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("shadow and novelty signals created rule findings: %#v", findings)
	}
}

func TestFindingSinkBuildsRuleRemediationFromGraphIdentity(t *testing.T) {
	store := &recordingFindingStore{}
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	sink, err := NewFindingSink(store, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	identity := graph.IdentityClaim{
		Scheme:       graph.IdentityScheme{Group: "aws.amazon.com", Version: "v1", Kind: "ECSService"},
		AuthorityID:  "arn:aws:ecs:us-west-2:123456789012:cluster/agentshield-demo",
		ImmutableKey: "service/coding-agent",
	}
	evaluation := Evaluation{
		Window: ChangeWindow{Checkpoint: state.GraphCheckpoint{ThroughSequence: 9, View: state.GraphView{
			Revision: remediationTestGraphRevision,
			Snapshot: graph.Snapshot{Resources: []graph.Resource{{
				ID: "service", Kind: "aws/ecs-service", Identity: identity,
				Assertions: []graph.ResourceAssertion{resourceRuleAssertion(t, "aws:service")},
			}}},
		}}},
		RuleSignals: []detector.InvestigationSignal{{
			ID: "signal", Risk: detector.RiskHigh, Reasons: []string{"untrusted_code_requires_isolation"},
			AnchorIDs: []string{"service"}, RuleID: "untrusted-code-isolation", RuleRevision: 1,
			RuleType:          "resource",
			RemediationIntent: remediation.IntentWorkloadRequireIsolation,
		}},
	}
	if err := sink.RecordReasoningEvaluation(context.Background(), evaluation); err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 || len(store.finding.Remediations) != 1 {
		t.Fatalf("stored finding = %#v, calls = %d", store.finding, store.calls)
	}
	proposal := store.finding.Remediations[0]
	if proposal.Intent != remediation.IntentWorkloadRequireIsolation || proposal.Target.EntityID != "service" || proposal.Target.Identity != identity ||
		proposal.Target.ResourceContextSHA256 == "" ||
		!slices.Equal(proposal.SupportingIDs, []string{"aws:service", "signal"}) || !slices.Equal(proposal.EvidenceIDs, []string{"aws:service"}) {
		t.Fatalf("proposal = %#v", proposal)
	}
	if err := store.finding.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRuleFindingBoundsRemediationEvidence(t *testing.T) {
	assertion := resourceRuleAssertion(t)
	for index := range remediation.MaxSupportingIDs + 20 {
		assertion.EvidenceIDs = append(assertion.EvidenceIDs, fmt.Sprintf("evidence-%03d", index))
	}
	evaluation := Evaluation{
		Window: ChangeWindow{Checkpoint: state.GraphCheckpoint{ThroughSequence: 9, View: state.GraphView{Revision: remediationTestGraphRevision, Snapshot: graph.Snapshot{Resources: []graph.Resource{{
			ID: "service", Kind: "aws/ecs-service", Identity: graph.IdentityClaim{Scheme: graph.IdentityScheme{Group: "aws.amazon.com", Version: "v1", Kind: "Resource"}, AuthorityID: "account", ImmutableKey: "service"}, Assertions: []graph.ResourceAssertion{assertion},
		}}}}}},
		RuleSignals: []detector.InvestigationSignal{{ID: "signal", Risk: detector.RiskHigh, RuleID: "rule", RuleRevision: 1, RuleType: "resource", AnchorIDs: []string{"service"}, RemediationIntent: remediation.IntentWorkloadRequireIsolation}},
	}
	findings, err := RuleFindings(evaluation, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || len(findings[0].Remediations) != 1 || len(findings[0].Remediations[0].SupportingIDs) != remediation.MaxSupportingIDs {
		t.Fatalf("bounded finding = %#v", findings)
	}
}

type recordingFindingStore struct {
	finding                   state.Finding
	calls                     int
	invalidationCalls         int
	invalidationGraphRevision uint64
	invalidationSequence      uint64
	invalidatedEntityIDs      []string
	invalidatedAt             time.Time
	ruleInvalidationCalls     int
	ruleInvalidatedEntityIDs  []string
	reconcileRuleEpisodes     bool
	closeAllRuleEpisodes      bool
}

func (store *recordingFindingStore) PutFinding(_ context.Context, finding state.Finding) error {
	store.calls++
	store.finding = finding
	return nil
}

func (store *recordingFindingStore) InvalidateFindings(_ context.Context, graphRevision uint64, sequence uint64, entityIDs []string, invalidatedAt time.Time) error {
	store.invalidationCalls++
	store.invalidationGraphRevision = graphRevision
	store.invalidationSequence = sequence
	store.invalidatedEntityIDs = append([]string(nil), entityIDs...)
	store.invalidatedAt = invalidatedAt
	return nil
}

func (store *recordingFindingStore) ReconcileResourceRuleFindings(ctx context.Context, _ uint64, _ uint64, entityIDs []string, findings []state.Finding, _ time.Time) error {
	store.ruleInvalidationCalls++
	store.ruleInvalidatedEntityIDs = append([]string(nil), entityIDs...)
	for _, finding := range findings {
		if err := store.PutFinding(ctx, finding); err != nil {
			return err
		}
	}
	return nil
}

func (store *recordingFindingStore) ReconcileReasoningFindings(ctx context.Context, reconciliation state.ReasoningFindingReconciliation) error {
	store.reconcileRuleEpisodes = reconciliation.ReconcileRuleEpisodes
	store.closeAllRuleEpisodes = reconciliation.CloseAllRuleEpisodes
	if reconciliation.Invalidate {
		store.invalidationCalls++
		store.invalidationGraphRevision = reconciliation.Cursor.GraphRevision
		store.invalidationSequence = reconciliation.Cursor.ThroughSequence
		store.invalidatedEntityIDs = append([]string(nil), reconciliation.AffectedEntityIDs...)
		store.invalidatedAt = reconciliation.InvalidatedAt
	}
	if len(reconciliation.EvaluatedResourceIDs) > 0 || len(reconciliation.RuleFindings) > 0 {
		store.ruleInvalidationCalls++
		store.ruleInvalidatedEntityIDs = append([]string(nil), reconciliation.EvaluatedResourceIDs...)
	}
	for _, finding := range reconciliation.RuleFindings {
		if err := store.PutFinding(ctx, finding); err != nil {
			return err
		}
	}
	if reconciliation.InvestigationFinding != nil {
		return store.PutFinding(ctx, *reconciliation.InvestigationFinding)
	}
	return nil
}
