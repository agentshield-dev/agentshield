DROP INDEX resource_rule_jobs_context_idx;

CREATE INDEX resource_rule_jobs_context_idx
    ON resource_rule_jobs (resource_id, context_sha256);
