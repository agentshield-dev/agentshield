ALTER TABLE resource_rule_jobs
    DROP CONSTRAINT resource_rule_jobs_status_check,
    DROP CONSTRAINT resource_rule_jobs_check1,
    DROP CONSTRAINT resource_rule_jobs_review_requires_proposal;

ALTER TABLE resource_rule_jobs
    ADD CONSTRAINT resource_rule_jobs_status_check
        CHECK (status IN ('queued', 'running', 'retryable', 'completed', 'abstained', 'failed')),
    ADD CONSTRAINT resource_rule_jobs_completed_at_consistent
        CHECK ((status IN ('completed', 'abstained')) = (completed_at IS NOT NULL)),
    ADD CONSTRAINT resource_rule_jobs_review_requires_proposal
        CHECK (review_status = 'pending' OR status IN ('completed', 'abstained'));

UPDATE resource_rule_jobs
SET status = 'abstained', updated_at = now()
WHERE status = 'completed'
  AND CASE
      WHEN jsonb_typeof(proposal->'rules') = 'array' THEN jsonb_array_length(proposal->'rules')
      ELSE 0
  END = 0;
