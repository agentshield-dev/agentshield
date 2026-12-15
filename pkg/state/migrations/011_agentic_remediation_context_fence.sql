ALTER TABLE remediation_executions
    ADD COLUMN target_context_sha256 text,
    ADD COLUMN remediation_intent text,
    ADD CHECK (remediation_intent IS NULL OR remediation_intent <> ''),
    ADD CHECK (target_context_sha256 IS NULL OR target_context_sha256 ~ '^[0-9a-f]{64}$');

UPDATE remediation_executions AS execution
SET target_context_sha256 = proposal.value->'target'->>'resourceContextSha256',
    remediation_intent = proposal.value->>'intent'
FROM findings AS finding
CROSS JOIN LATERAL jsonb_array_elements(finding.remediations) AS proposal(value)
WHERE execution.finding_id = finding.finding_id
    AND proposal.value->>'id' = execution.proposal_id
    AND proposal.value->'target'->>'resourceContextSha256' <> '';

WITH ranked AS (
    SELECT proposal_id,
        row_number() OVER (
            PARTITION BY target_entity_id, target_context_sha256, remediation_intent
            ORDER BY started_at DESC, proposal_id DESC
        ) AS position
    FROM remediation_executions
    WHERE detection_rule_id IS NULL AND target_context_sha256 IS NOT NULL
)
UPDATE remediation_executions AS execution
SET target_context_sha256 = NULL
FROM ranked
WHERE execution.proposal_id = ranked.proposal_id AND ranked.position > 1;

CREATE UNIQUE INDEX remediation_executions_agentic_context
    ON remediation_executions (target_entity_id, target_context_sha256, remediation_intent)
    WHERE detection_rule_id IS NULL AND target_context_sha256 IS NOT NULL;
