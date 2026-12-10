package state

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	RemediationExecutionExecuting = "executing"
	RemediationExecutionApplied   = "applied"
	RemediationExecutionFailed    = "failed"
)

// RemediationExecution is the durable at-most-once record for one proposal.
type RemediationExecution struct {
	ProposalID  string     `json:"proposalId"`
	FindingID   string     `json:"findingId"`
	PlanID      string     `json:"planId"`
	Status      string     `json:"status"`
	ResultID    string     `json:"resultId,omitempty"`
	ProviderID  string     `json:"providerId"`
	SourceID    string     `json:"sourceId"`
	ActionID    string     `json:"actionId"`
	StartedAt   time.Time  `json:"startedAt"`
	CompletedAt *time.Time `json:"completedAt,omitempty"`
}

// Validate checks the execution identity and status-dependent fields.
func (execution RemediationExecution) Validate() error {
	for _, value := range []string{
		execution.ProposalID, execution.FindingID, execution.PlanID,
		execution.ProviderID, execution.SourceID, execution.ActionID,
	} {
		if strings.TrimSpace(value) == "" {
			return errors.New("remediation execution requires proposal, finding, plan, provider, source, and action IDs")
		}
	}
	if execution.StartedAt.IsZero() {
		return errors.New("remediation execution requires a start time")
	}
	switch execution.Status {
	case RemediationExecutionExecuting:
		if execution.ResultID != "" || execution.CompletedAt != nil {
			return errors.New("executing remediation cannot have a result or completion time")
		}
	case RemediationExecutionApplied:
		if execution.ResultID == "" || execution.CompletedAt == nil {
			return errors.New("applied remediation requires a result and completion time")
		}
	case RemediationExecutionFailed:
		if execution.ResultID != "" || execution.CompletedAt == nil {
			return errors.New("failed remediation requires no result and a completion time")
		}
	default:
		return errors.New("remediation execution status is invalid")
	}
	return nil
}

// BeginRemediationExecution claims a proposal before any provider write.
func (s *Store) BeginRemediationExecution(ctx context.Context, execution RemediationExecution) (bool, error) {
	execution.Status = RemediationExecutionExecuting
	execution.StartedAt = execution.StartedAt.UTC()
	execution.ResultID = ""
	execution.CompletedAt = nil
	if err := execution.Validate(); err != nil {
		return false, err
	}
	command, err := s.pool.Exec(ctx, `
		WITH finding AS (
			SELECT detection_rule_id, detection_rule_revision, lifecycle, remediations
			FROM findings
			WHERE finding_id=$2 AND status='active'
			FOR UPDATE
		), target AS (
			SELECT finding.detection_rule_id, finding.detection_rule_revision, finding.lifecycle,
				proposal.value->'target'->>'entityId' AS entity_id,
				proposal.value->'target'->>'resourceContextSha256' AS context_sha256,
				proposal.value->>'intent' AS remediation_intent
			FROM finding
			CROSS JOIN LATERAL jsonb_array_elements(finding.remediations) AS proposal(value)
			WHERE proposal.value->>'id'=$1
		)
		INSERT INTO remediation_executions (
			proposal_id, finding_id, plan_id, status, provider_id, source_id, action_id, started_at,
			detection_rule_id, detection_rule_revision, target_entity_id, target_context_sha256, remediation_intent,
			episode_active, provider_write_active
		)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,
			target.detection_rule_id, target.detection_rule_revision, target.entity_id,
			NULLIF(target.context_sha256, ''), NULLIF(target.remediation_intent, ''),
			target.detection_rule_id IS NOT NULL AND target.lifecycle='posture', true
		FROM target
		ON CONFLICT DO NOTHING`,
		execution.ProposalID, execution.FindingID, execution.PlanID, execution.Status,
		execution.ProviderID, execution.SourceID, execution.ActionID, execution.StartedAt,
	)
	if err != nil {
		return false, fmt.Errorf("begin remediation execution: %w", err)
	}
	return command.RowsAffected() == 1, nil
}

// FinishRemediationExecution records the terminal outcome of a claimed execution.
func (s *Store) FinishRemediationExecution(ctx context.Context, proposalID, status, resultID string, completedAt time.Time) error {
	if status != RemediationExecutionApplied && status != RemediationExecutionFailed {
		return errors.New("remediation completion status is invalid")
	}
	proposalID = strings.TrimSpace(proposalID)
	if proposalID == "" || completedAt.IsZero() {
		return errors.New("remediation completion is invalid")
	}
	if status == RemediationExecutionApplied && strings.TrimSpace(resultID) == "" || status == RemediationExecutionFailed && resultID != "" {
		return errors.New("remediation completion is invalid")
	}
	command, err := s.pool.Exec(ctx, `
		UPDATE remediation_executions AS execution
		SET status=$2, result_id=NULLIF($3, ''), completed_at=$4, provider_write_active=false
		WHERE execution.proposal_id=$1 AND execution.status='executing'`, proposalID, status, resultID, completedAt.UTC())
	if err != nil {
		return fmt.Errorf("finish remediation execution: %w", err)
	}
	if command.RowsAffected() == 1 {
		return nil
	}
	existing, found, err := s.GetRemediationExecution(ctx, proposalID)
	if err != nil {
		return err
	}
	if !found || existing.Status != status || existing.ResultID != resultID {
		return fmt.Errorf("remediation proposal %q is not executing", proposalID)
	}
	return nil
}

// GetRemediationExecution returns the durable execution for a proposal.
func (s *Store) GetRemediationExecution(ctx context.Context, proposalID string) (RemediationExecution, bool, error) {
	proposalID = strings.TrimSpace(proposalID)
	if proposalID == "" {
		return RemediationExecution{}, false, errors.New("remediation proposal ID is required")
	}
	var execution RemediationExecution
	err := s.pool.QueryRow(ctx, `
		WITH requested AS (
			SELECT finding.detection_rule_id, finding.detection_rule_revision,
				proposal.value->'target'->>'entityId' AS target_entity_id,
				proposal.value->'target'->>'resourceContextSha256' AS target_context_sha256,
				proposal.value->>'intent' AS remediation_intent
			FROM findings AS finding
			CROSS JOIN LATERAL jsonb_array_elements(finding.remediations) AS proposal(value)
			WHERE proposal.value->>'id'=$1
		)
		SELECT execution.proposal_id, execution.finding_id, execution.plan_id, execution.status,
			COALESCE(execution.result_id, ''), execution.provider_id, execution.source_id,
			execution.action_id, execution.started_at, execution.completed_at
		FROM remediation_executions AS execution
		WHERE execution.proposal_id=$1
			OR execution.episode_active AND EXISTS (
				SELECT 1 FROM requested
				WHERE requested.detection_rule_id = execution.detection_rule_id
					AND requested.detection_rule_revision = execution.detection_rule_revision
					AND requested.target_entity_id = execution.target_entity_id
			)
			OR execution.detection_rule_id IS NULL AND execution.target_context_sha256 IS NOT NULL AND EXISTS (
				SELECT 1 FROM requested
				WHERE requested.detection_rule_id IS NULL
					AND requested.target_entity_id = execution.target_entity_id
					AND requested.target_context_sha256 = execution.target_context_sha256
					AND requested.remediation_intent = execution.remediation_intent
			)
		ORDER BY (execution.proposal_id=$1) DESC
		LIMIT 1`, proposalID).Scan(
		&execution.ProposalID, &execution.FindingID, &execution.PlanID, &execution.Status, &execution.ResultID,
		&execution.ProviderID, &execution.SourceID, &execution.ActionID, &execution.StartedAt, &execution.CompletedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationExecution{}, false, nil
	}
	if err != nil {
		return RemediationExecution{}, false, fmt.Errorf("read remediation execution: %w", err)
	}
	execution.StartedAt = execution.StartedAt.UTC()
	if execution.CompletedAt != nil {
		completedAt := execution.CompletedAt.UTC()
		execution.CompletedAt = &completedAt
	}
	if err := execution.Validate(); err != nil {
		return RemediationExecution{}, false, fmt.Errorf("validate stored remediation execution: %w", err)
	}
	return execution, true, nil
}
