import { describe, expect, it } from 'vitest';
import type { Resource, RuleDraft } from '@/api/types';
import { draftState, ruleTargetContext } from '@/lib/rules';

describe('draftState', () => {
	it('treats an unreviewed previous revision as superseded', () => {
		const draft: RuleDraft = {
			id: 3,
			resourceId: 'resource',
			status: 'completed',
			attemptCount: 1,
			reviewStatus: 'pending',
			executionEnabled: false,
			createdAt: '2026-11-24T15:29:00Z',
			ruleCount: 1,
			currentRevision: false
		};
		expect(draftState(draft)).toBe('superseded');
	});
});

describe('ruleTargetContext', () => {
	it('uses the live resource kind and provider-aware scope', () => {
		const identity = {
			scheme: { group: 'aws.amazon.com', version: 'v1', kind: 'Resource' },
			authorityId: '120424078857',
			immutableKey: 'aws/ecs/us-east-1/task/example'
		};
		const resource: Resource = {
			id: 'resource',
			kind: 'aws/ecs-task',
			identity,
			assertions: [
				{
					pluginId: 'aws',
					sourceId: 'account',
					ruleId: 'ecs-task',
					evidenceIds: [],
					claim: identity,
					kind: 'aws/ecs-task',
					attributes: { 'aws/region': 'us-east-1' }
				}
			]
		};

		expect(ruleTargetContext(resource, 'stale-kind', 'stale-scope')).toBe(
			'aws/ecs-task · us-east-1'
		);
	});
});
