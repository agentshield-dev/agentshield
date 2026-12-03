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
		INSERT INTO remediation_executions (
			proposal_id, finding_id, plan_id, status, provider_id, source_id, action_id, started_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (proposal_id) DO NOTHING`,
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
		UPDATE remediation_executions
		SET status=$2, result_id=NULLIF($3, ''), completed_at=$4
		WHERE proposal_id=$1 AND status='executing'`, proposalID, status, resultID, completedAt.UTC())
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
		SELECT proposal_id, finding_id, plan_id, status, COALESCE(result_id, ''), provider_id, source_id, action_id, started_at, completed_at
		FROM remediation_executions
		WHERE proposal_id=$1`, proposalID).Scan(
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
