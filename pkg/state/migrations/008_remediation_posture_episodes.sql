ALTER TABLE remediation_executions
    ADD COLUMN detection_rule_id text,
    ADD COLUMN detection_rule_revision bigint,
    ADD COLUMN target_entity_id text,
    ADD COLUMN episode_active boolean NOT NULL DEFAULT false;

UPDATE remediation_executions AS execution
SET detection_rule_id = finding.detection_rule_id,
    detection_rule_revision = finding.detection_rule_revision,
    target_entity_id = proposal.value->'target'->>'entityId'
FROM findings AS finding
CROSS JOIN LATERAL jsonb_array_elements(finding.remediations) AS proposal(value)
WHERE execution.finding_id = finding.finding_id
    AND proposal.value->>'id' = execution.proposal_id;

ALTER TABLE remediation_executions
    ALTER COLUMN target_entity_id SET NOT NULL,
    ADD CHECK (target_entity_id <> ''),
    ADD CHECK ((detection_rule_id IS NULL) = (detection_rule_revision IS NULL));

WITH ranked AS (
    SELECT execution.proposal_id,
        row_number() OVER (
            PARTITION BY execution.detection_rule_id, execution.detection_rule_revision,
                execution.target_entity_id
            ORDER BY execution.started_at DESC, execution.proposal_id DESC
        ) AS position
    FROM remediation_executions AS execution
    JOIN findings AS finding ON finding.finding_id = execution.finding_id
    WHERE finding.origin = 'detection_rule'
        AND finding.lifecycle = 'posture'
        AND finding.status = 'active'
)
UPDATE remediation_executions AS execution
SET episode_active = ranked.position = 1
FROM ranked
WHERE execution.proposal_id = ranked.proposal_id;

CREATE UNIQUE INDEX remediation_executions_active_episode
    ON remediation_executions (
        detection_rule_id, detection_rule_revision, target_entity_id
    )
    WHERE episode_active;
