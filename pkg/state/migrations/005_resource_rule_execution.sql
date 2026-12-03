ALTER TABLE resource_rule_jobs
    ADD COLUMN execution_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN execution_changed_by text CHECK (execution_changed_by IS NULL OR length(execution_changed_by) BETWEEN 1 AND 128),
    ADD COLUMN execution_changed_at timestamptz;

UPDATE resource_rule_jobs
SET execution_enabled = true,
    execution_changed_by = reviewed_by,
    execution_changed_at = reviewed_at
WHERE review_status = 'approved';

ALTER TABLE resource_rule_jobs
    ADD CONSTRAINT resource_rule_jobs_execution_requires_approval
        CHECK (NOT execution_enabled OR review_status = 'approved'),
    ADD CONSTRAINT resource_rule_jobs_execution_audit_consistent
        CHECK ((execution_changed_by IS NULL) = (execution_changed_at IS NULL));
