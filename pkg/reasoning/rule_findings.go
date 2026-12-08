package reasoning

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/agentshield-dev/agentshield/pkg/detector"
	"github.com/agentshield-dev/agentshield/pkg/graph"
	"github.com/agentshield-dev/agentshield/pkg/remediation"
	"github.com/agentshield-dev/agentshield/pkg/state"
)

const (
	ruleFindingIDDomain   = "detector.rule-match"
	ruleFindingCategory   = "detection_rule_match"
	ruleFindingAnalysisID = "detection-window:sha256:"
)

// RuleFindings turns the active rule signals of an evaluated window into findings.
// An active rule is operator-approved or operator-activated,
// so its match is a finding without agentic investigation. Shadow and built-in
// novelty signals never produce rule findings.
func RuleFindings(evaluation Evaluation, createdAt time.Time) ([]state.Finding, error) {
	if len(evaluation.RuleSignals) == 0 {
		return nil, nil
	}
	type ruleKey struct {
		id       string
		revision uint64
		targetID string
	}
	groups := make(map[ruleKey][]detector.InvestigationSignal)
	for _, signal := range evaluation.RuleSignals {
		if signal.RuleID == "" || signal.RuleMode == detector.RuleModeShadow {
			continue
		}
		key := ruleKey{id: signal.RuleID, revision: signal.RuleRevision}
		if signal.RuleType == "resource" {
			if len(signal.AnchorIDs) != 1 {
				return nil, fmt.Errorf("resource rule signal %s requires exactly one anchor", signal.ID)
			}
			key.targetID = signal.AnchorIDs[0]
		}
		groups[key] = append(groups[key], signal)
	}
	checkpoint := evaluation.Window.Checkpoint
	windowDigest := sha256.Sum256([]byte(strconv.FormatUint(checkpoint.View.Revision, 10) + "\x00" + strconv.FormatUint(checkpoint.ThroughSequence, 10)))
	findings := make([]state.Finding, 0, len(groups))
	for key, signals := range groups {
		signalIDs := make([]string, 0, len(signals))
		reasons := make(map[string]struct{})
		affected := make(map[string]struct{})
		risk := detector.RiskLow
		for _, signal := range signals {
			signalIDs = append(signalIDs, signal.ID)
			for _, reason := range signal.Reasons {
				reasons[reason] = struct{}{}
			}
			for _, anchor := range signal.AnchorIDs {
				affected[anchor] = struct{}{}
			}
			if signal.Risk.Rank() > risk.Rank() {
				risk = signal.Risk
			}
		}
		slices.Sort(signalIDs)
		signalIDs = slices.Compact(signalIDs)
		reasonList := sortedKeys(reasons)
		identity := []string{ruleFindingIDDomain, key.id, strconv.FormatUint(key.revision, 10)}
		if key.targetID != "" {
			identity = append(identity, key.targetID)
		}
		identity = append(identity, strconv.FormatUint(checkpoint.View.Revision, 10))
		digest := sha256.Sum256([]byte(strings.Join(append(identity, signalIDs...), "\x00")))
		summary := signals[0].RuleTitle
		if summary == "" {
			summary = ruleFindingSummary(reasonList)
		}
		finding := state.Finding{
			ID: "finding:sha256:" + hex.EncodeToString(digest[:]), Origin: state.FindingOriginDetectionRule,
			AnalysisID: ruleFindingAnalysisID + hex.EncodeToString(windowDigest[:]), GraphRevision: checkpoint.View.Revision,
			Category: ruleFindingCategory, Severity: string(risk),
			Summary:         summary,
			DetectionRuleID: key.id, DetectionRuleRevision: key.revision,
			SignalIDs: signalIDs, AffectedEntityIDs: sortedKeys(affected), Remediations: []remediation.Proposal{},
			Status: state.FindingStatusActive, CreatedAt: createdAt,
		}
		if signals[0].RuleType == "resource" {
			finding.Lifecycle = state.FindingLifecyclePosture
		} else {
			finding.Lifecycle = state.FindingLifecycleOccurrence
		}
		intent := signals[0].RemediationIntent
		if intent != "" {
			resource, found := resourceByID(checkpoint.View.Snapshot.Resources, key.targetID)
			if !found {
				return nil, fmt.Errorf("remediation target %s is missing from graph revision %d", key.targetID, checkpoint.View.Revision)
			}
			resourceContextSHA256, found := graph.ResourceAuthoringContextSHA256(resource)
			if !found {
				return nil, fmt.Errorf("remediation target %s has no unambiguous resource authoring context", key.targetID)
			}
			evidenceIDs := resourceEvidenceIDs(resource)
			if len(signalIDs) >= remediation.MaxSupportingIDs {
				findings = append(findings, finding)
				continue
			}
			evidenceIDs = evidenceIDs[:min(len(evidenceIDs), remediation.MaxSupportingIDs-len(signalIDs))]
			supportingIDs := append(slices.Clone(signalIDs), evidenceIDs...)
			proposal, err := remediation.NewProposal(finding.ID, finding.AnalysisID, finding.GraphRevision, remediation.Suggestion{
				Intent: intent, TargetEntityIDs: []string{resource.ID}, SupportingIDs: supportingIDs,
			}, remediation.Target{EntityID: resource.ID, Identity: resource.Identity, Kind: resource.Kind, ResourceContextSHA256: resourceContextSHA256}, evidenceIDs)
			if err == nil {
				finding.Remediations = append(finding.Remediations, proposal)
			}
		}
		if err := finding.Validate(); err != nil {
			return nil, fmt.Errorf("validate rule finding: %w", err)
		}
		findings = append(findings, finding)
	}
	slices.SortFunc(findings, func(left, right state.Finding) int { return strings.Compare(left.ID, right.ID) })
	return findings, nil
}

func ruleFindingSummary(reasons []string) string {
	labels := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		runes := []rune(strings.ReplaceAll(reason, "_", " "))
		runes[0] = unicode.ToUpper(runes[0])
		labels = append(labels, string(runes))
	}
	return strings.Join(labels, "; ") + "."
}

func resourceByID(resources []graph.Resource, id string) (graph.Resource, bool) {
	for _, resource := range resources {
		if resource.ID == id {
			return resource, true
		}
	}
	return graph.Resource{}, false
}

func resourceEvidenceIDs(resource graph.Resource) []string {
	var result []string
	for _, assertion := range resource.Assertions {
		result = append(result, assertion.EvidenceIDs...)
	}
	slices.Sort(result)
	return slices.Compact(result)
}

func sortedKeys(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	slices.Sort(result)
	return result
}
