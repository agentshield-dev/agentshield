ALTER TABLE findings
    ADD COLUMN lifecycle text NOT NULL DEFAULT 'posture' CHECK (lifecycle IN ('posture', 'occurrence'));

UPDATE findings
SET lifecycle = 'occurrence'
WHERE origin = 'detection_rule';

UPDATE findings AS finding
SET lifecycle = 'posture'
FROM detector_rule_revisions AS rule
WHERE finding.origin = 'detection_rule'
    AND finding.detection_rule_id = rule.rule_id
    AND finding.detection_rule_revision = rule.revision
    AND rule.definition->>'type' = 'resource';

ALTER TABLE detection_signals
    ADD COLUMN rule_type text CHECK (rule_type IN ('resource', 'relationship', 'telemetry'));

UPDATE detection_signals AS signal
SET rule_type = rule.definition->>'type'
FROM detector_rule_revisions AS rule
WHERE signal.rule_id = rule.rule_id
    AND signal.rule_revision = rule.revision;

CREATE TABLE remediation_executions (
    proposal_id text PRIMARY KEY CHECK (proposal_id <> ''),
    finding_id text NOT NULL REFERENCES findings(finding_id),
    plan_id text NOT NULL UNIQUE CHECK (plan_id <> ''),
    status text NOT NULL CHECK (status IN ('executing', 'applied', 'failed')),
    result_id text CHECK (result_id IS NULL OR result_id <> ''),
    provider_id text NOT NULL CHECK (provider_id <> ''),
    source_id text NOT NULL CHECK (source_id <> ''),
    action_id text NOT NULL CHECK (action_id <> ''),
    started_at timestamptz NOT NULL,
    completed_at timestamptz,
    CHECK (
        (status = 'executing' AND result_id IS NULL AND completed_at IS NULL)
        OR (status = 'applied' AND result_id IS NOT NULL AND completed_at IS NOT NULL)
        OR (status = 'failed' AND result_id IS NULL AND completed_at IS NOT NULL)
    )
);
