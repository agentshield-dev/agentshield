import { describe, expect, it } from 'vitest';
import { list } from '@/lib/model';
import { ApiError, FakeBackend } from '../mocks/backend';
import { authoredProposal } from '../mocks/rules';
import { demoScenario } from '../mocks/scenarios';

describe('demo scenarios', () => {
	it('filters rule drafts by resource before applying list bounds', () => {
		const backend = new FakeBackend();
		const draft = list(backend.ruleDrafts().drafts)[0];
		if (!draft) throw new Error('expected a rule draft');
		const filtered = list(backend.ruleDrafts(draft.resourceId).drafts);
		expect(filtered.length).toBeGreaterThan(0);
		expect(filtered.every(item => item.resourceId === draft.resourceId)).toBe(true);
	});

	it('requires explicit selections when loading approved rules', () => {
		const backend = new FakeBackend();
		const draft = list(backend.ruleDrafts().drafts).find(item => item.reviewStatus === 'approved');
		if (!draft) throw new Error('expected an approved rule draft');
		const proposal = backend.ruleDraft(String(draft.id)).proposal;
		expect(list(proposal?.approvedRuleIds)).not.toHaveLength(0);
		const proposalRuleIds = new Set(list(proposal?.rules).map(item => item.rule.id));
		if (proposal) delete proposal.approvedRuleIds;
		expect(
			list(backend.rules().resourceRules).filter(
				item => item.mode === 'active' && proposalRuleIds.has(item.rule.id)
			)
		).toHaveLength(0);
	});

	it('generates cumulative mock proposals with production-valid identities and content', () => {
		const resourceId = 'resource';
		const approved = list(authoredProposal(resourceId, 1, 2).rules);
		const regenerated = list(
			authoredProposal(
				resourceId,
				101,
				3,
				approved.map(item => item.rule)
			).rules
		);
		const existing = new Set(
			approved.map(item => `${item.rule.type}:${item.rule.kind}\n${item.rule.expression.trim()}`)
		);
		const identities = new Map(approved.map(item => [item.rule.id, item.rule.expression]));

		expect(
			regenerated.some(item =>
				existing.has(`${item.rule.type}:${item.rule.kind}\n${item.rule.expression.trim()}`)
			)
		).toBe(false);
		for (const item of regenerated) {
			const expression = identities.get(item.rule.id);
			if (expression !== undefined) expect(item.rule.expression).toBe(expression);
		}
	});

	it('requires explicit rule selection when approving a draft', () => {
		const backend = new FakeBackend();
		const draft = list(backend.ruleDrafts().drafts).find(
			item => item.status === 'completed' && item.reviewStatus === 'pending' && item.ruleCount > 0
		);
		if (!draft) throw new Error('expected a pending completed rule draft');
		let failure: unknown;
		try {
			backend.reviewRuleDraft(String(draft.id), { decision: 'approved' });
		} catch (error) {
			failure = error;
		}
		expect(failure).toBeInstanceOf(ApiError);
		expect((failure as ApiError).status).toBe(400);
		draft.currentRevision = false;
		const proposal = backend.ruleDraft(String(draft.id)).proposal;
		failure = undefined;
		try {
			backend.reviewRuleDraft(String(draft.id), {
				decision: 'approved',
				ruleIds: list(proposal?.rules).map(item => item.rule.id)
			});
		} catch (error) {
			failure = error;
		}
		expect(failure).toBeInstanceOf(ApiError);
		expect((failure as ApiError).status).toBe(409);
	});

	it('replaces findings and announces the updated graph', () => {
		const backend = new FakeBackend();
		const events: number[] = [];
		backend.subscribe(event => events.push(event.revision));

		backend.replaceFindings([demoScenario('catalog-ingress').finding]);

		const loaded = backend.queryFindings(new URLSearchParams());
		const findings = list(loaded.findings);
		expect(loaded.total).toBe(1);
		expect(findings[0]?.graphRevision).toBe(backend.graph().revision);
		expect(list(findings[0]?.remediations)[0]?.graphRevision).toBe(backend.graph().revision);
		expect(events).toEqual([backend.graph().revision]);

		backend.replaceFindings([]);
		expect(backend.queryFindings(new URLSearchParams()).total).toBe(0);
		expect(events).toHaveLength(2);
	});

	it('shows the Nitro isolation scenario as advisory-only', () => {
		const backend = new FakeBackend();
		const finding = demoScenario('ecs-nitro-isolation').finding;
		backend.replaceFindings([finding]);
		const proposal = list(finding.remediations)[0];
		if (!proposal) throw new Error('expected Nitro remediation proposal');
		const candidates = list(backend.candidates(finding.id, proposal.id).candidates);
		expect(candidates).toEqual([
			expect.objectContaining({ actionId: 'ecs-nitro-isolated-sandbox/v1', mode: 'advisory-only' })
		]);
		const candidate = candidates[0];
		if (!candidate) throw new Error('expected Nitro remediation candidate');
		const prepared = backend.prepare(finding.id, proposal.id, candidate);
		expect(prepared.plan.mode).toBe('advisory-only');
		expect(prepared.plan.advisory).toContain('ISOLATED_SANDBOX');
	});
});
