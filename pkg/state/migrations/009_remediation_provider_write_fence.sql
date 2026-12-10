ALTER TABLE remediation_executions
    ADD COLUMN provider_write_active boolean NOT NULL DEFAULT false;

WITH ranked AS (
    SELECT proposal_id,
        row_number() OVER (
            PARTITION BY detection_rule_id, detection_rule_revision, target_entity_id
            ORDER BY started_at DESC, proposal_id DESC
        ) AS position
    FROM remediation_executions
    WHERE status = 'executing' AND detection_rule_id IS NOT NULL
)
UPDATE remediation_executions AS execution
SET provider_write_active = ranked.position = 1
FROM ranked
WHERE execution.proposal_id = ranked.proposal_id;

UPDATE remediation_executions
SET provider_write_active = true
WHERE status = 'executing' AND detection_rule_id IS NULL;

CREATE UNIQUE INDEX remediation_executions_active_provider_write
    ON remediation_executions (
        detection_rule_id, detection_rule_revision, target_entity_id
    )
    WHERE provider_write_active;
