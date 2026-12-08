package reasoning

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/agentshield-dev/agentshield/pkg/remediation"
	"github.com/agentshield-dev/agentshield/pkg/state"
)

// FindingStore persists findings and invalidates stale ones. *state.Store
// implements it.
type FindingStore interface {
	PutFinding(context.Context, state.Finding) error
	InvalidateFindings(context.Context, uint64, uint64, []string, time.Time) error
	ReconcileReasoningFindings(context.Context, state.ReasoningFindingReconciliation) error
}

// FindingSink is the production [ResultSink]. It turns each recorded
// [Evaluation] into finding invalidations and at most one new finding.
type FindingSink struct {
	store FindingStore
	clock func() time.Time
}

// NewFindingSink returns a sink writing to store. A nil clock uses time.Now.
func NewFindingSink(store FindingStore, clock func() time.Time) (*FindingSink, error) {
	if store == nil {
		return nil, errors.New("finding store is required")
	}
	if clock == nil {
		clock = time.Now
	}
	return &FindingSink{store: store, clock: clock}, nil
}

// RecordReasoningEvaluation applies one evaluation in this order:
//
//  1. A rebase reconciles resource-rule posture against the current snapshot.
//  2. Active findings from a different revision that name an entity
//     touched by the window's changes are invalidated. Unrelated graph churn
//     leaves findings active.
//  3. A promoted, accepted outcome is persisted as an active finding with
//     every hydrated remediation proposal, including a finding with none.
//
// Invalidated findings remain stored for audit and cannot launch remediation.
// Finding IDs are deterministic, and the finding changes advance the evaluation's
// consumer cursor in the same transaction. This sink must run after every other
// sink whose writes belong to that cursor position.
func (sink *FindingSink) RecordReasoningEvaluation(ctx context.Context, evaluation Evaluation) error {
	now := sink.clock().UTC()
	findings, err := RuleFindings(evaluation, now)
	if err != nil {
		return err
	}
	var investigation *state.Finding
	if !evaluation.Rebased {
		investigation, err = sink.investigationFinding(evaluation.Analysis.Outcome, now)
		if err != nil {
			return err
		}
	}
	checkpoint := evaluation.Window.Checkpoint
	affectedEntityIDs := []string{}
	if evaluation.Rebased {
		if len(evaluation.DetectionOmitted) == 0 {
			affectedEntityIDs = nil
		} else {
			affectedEntityIDs = slices.Clone(evaluation.EvaluatedResourceIDs)
		}
	} else if len(evaluation.Window.Events) > 0 {
		affectedEntityIDs = changedEntityIDs(evaluation.Window.Events)
	}
	return sink.store.ReconcileReasoningFindings(ctx, state.ReasoningFindingReconciliation{
		Cursor: state.ReasoningCursor{
			ConsumerID: evaluation.ConsumerID, ThroughSequence: checkpoint.ThroughSequence,
			GraphRevision: checkpoint.View.Revision, UpdatedAt: now,
		},
		Invalidate: evaluation.Rebased || len(evaluation.Window.Events) > 0, AffectedEntityIDs: affectedEntityIDs,
		EvaluatedResourceIDs: evaluation.EvaluatedResourceIDs, RuleFindings: findings,
		ReconcileRuleEpisodes: evaluation.DetectionError == "",
		CloseAllRuleEpisodes:  evaluation.Rebased && evaluation.DetectionError == "" && len(evaluation.DetectionOmitted) == 0,
		InvestigationFinding:  investigation, InvalidatedAt: now,
	})
}

// RecordInvestigation persists the finding promoted by an agentic investigation and
// returns its ID, or an empty ID when the outcome did not promote a finding.
func (sink *FindingSink) RecordInvestigation(ctx context.Context, outcome AnalysisOutcome) (string, error) {
	now := sink.clock().UTC()
	finding, err := sink.investigationFinding(outcome, now)
	if err != nil || finding == nil {
		return "", err
	}
	return finding.ID, sink.store.PutFinding(ctx, *finding)
}

func (sink *FindingSink) investigationFinding(outcome AnalysisOutcome, now time.Time) (*state.Finding, error) {
	promotion := outcome.Promotion
	if outcome.Validation != ValidationAccepted || promotion.Status != PromotionPromoted || promotion.FindingID == "" {
		return nil, nil
	}
	var remediations = outcome.Promotion.Remediations
	var proposals = make([]remediation.Proposal, 0, len(remediations))
	if len(remediations) > 0 {
		hydrated, err := NewRemediationProposals(outcome)
		if err != nil {
			return nil, err
		}
		proposals = append(proposals, hydrated...)
	}
	assessment := outcome.Response.Assessment
	return &state.Finding{
		ID: promotion.FindingID, Origin: state.FindingOriginAgenticInvestigation, AnalysisID: outcome.EffectivePacket.AnalysisID,
		GraphRevision: outcome.EffectivePacket.HydratedGraphRevision,
		Category:      assessment.Category, Severity: assessment.Severity,
		ModelUncertainty: assessment.ModelUncertainty, Summary: assessment.Summary,
		SignalIDs: append([]string(nil), promotion.SignalIDs...), AffectedEntityIDs: append([]string(nil), assessment.AffectedEntityIDs...),
		Remediations: proposals, Status: state.FindingStatusActive, CreatedAt: now,
	}, nil
}

func changedEntityIDs(events []state.ContributionChangeEvent) []string {
	ids := make(map[string]struct{})
	for _, event := range events {
		for _, changes := range [][]state.AssertionChange{event.Added, event.Retracted} {
			for _, change := range changes {
				for _, id := range []string{change.Entity.ID, change.Entity.ResourceID, change.Entity.SubjectID, change.Entity.ObjectID} {
					if id != "" {
						ids[id] = struct{}{}
					}
				}
			}
		}
	}
	result := make([]string, 0, len(ids))
	for id := range ids {
		result = append(result, id)
	}
	slices.Sort(result)
	return result
}
