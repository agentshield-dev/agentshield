CREATE TEMP TABLE migration_010_losing_rule_owners ON COMMIT DROP AS
WITH owners AS (
    SELECT DISTINCT job.job_id, job.resource_id, selected.rule_id
    FROM resource_rule_jobs AS job
    CROSS JOIN LATERAL jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(job.proposal->'approvedRuleIds') = 'array'
            THEN job.proposal->'approvedRuleIds'
            ELSE '[]'::jsonb
        END
    ) AS selected(rule_id)
    WHERE job.status = 'completed' AND job.review_status = 'approved' AND job.execution_enabled
), ranked AS (
    SELECT job_id, resource_id, rule_id,
        row_number() OVER (PARTITION BY rule_id ORDER BY job_id) AS position
    FROM owners
)
SELECT losing.job_id, losing.resource_id, losing.rule_id,
    NOT EXISTS (
        SELECT 1
        FROM ranked AS winner
        WHERE winner.rule_id = losing.rule_id AND winner.position = 1
            AND winner.resource_id = losing.resource_id
    ) AS retire_posture
FROM ranked AS losing
WHERE losing.position > 1;

WITH normalized AS (
    SELECT job.job_id,
        COALESCE(
            jsonb_agg(to_jsonb(selected.rule_id) ORDER BY selected.ordinality)
                FILTER (WHERE losing.rule_id IS NULL),
            '[]'::jsonb
        ) AS approved_rule_ids
    FROM resource_rule_jobs AS job
    CROSS JOIN LATERAL jsonb_array_elements_text(job.proposal->'approvedRuleIds')
        WITH ORDINALITY AS selected(rule_id, ordinality)
    LEFT JOIN migration_010_losing_rule_owners AS losing
        ON losing.job_id = job.job_id AND losing.rule_id = selected.rule_id
    WHERE EXISTS (
        SELECT 1 FROM migration_010_losing_rule_owners WHERE job_id = job.job_id
    )
    GROUP BY job.job_id
)
UPDATE resource_rule_jobs AS job
SET proposal = jsonb_set(job.proposal, '{approvedRuleIds}', normalized.approved_rule_ids),
    execution_enabled = jsonb_array_length(normalized.approved_rule_ids) > 0,
    execution_changed_by = CASE
        WHEN jsonb_array_length(normalized.approved_rule_ids) = 0 THEN 'system/migration'
        ELSE job.execution_changed_by
    END,
    execution_changed_at = CASE
        WHEN jsonb_array_length(normalized.approved_rule_ids) = 0 THEN now()
        ELSE job.execution_changed_at
    END,
    updated_at = now()
FROM normalized
WHERE job.job_id = normalized.job_id;

UPDATE findings AS finding
SET status = 'invalidated', invalidated_at = now(),
    invalidated_by_sequence = (SELECT value FROM graph_change_sequence WHERE singleton = true),
    invalidated_graph_revision = (SELECT revision FROM graph_state WHERE singleton = true)
WHERE finding.status = 'active' AND finding.lifecycle = 'posture'
    AND finding.origin = 'detection_rule'
    AND EXISTS (
        SELECT 1
        FROM migration_010_losing_rule_owners AS losing
        WHERE losing.retire_posture AND losing.rule_id = finding.detection_rule_id
            AND finding.affected_entity_ids ? losing.resource_id::text
    );

UPDATE remediation_executions AS execution
SET episode_active = false
WHERE execution.episode_active AND EXISTS (
    SELECT 1
    FROM migration_010_losing_rule_owners AS losing
    WHERE losing.retire_posture AND losing.rule_id = execution.detection_rule_id
        AND losing.resource_id::text = execution.target_entity_id
);
