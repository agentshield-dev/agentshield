import type { DetectorRule, Finding, Resource, RuleDraft } from '@/api/types';
import { isRecord, list, scope } from '@/lib/model';

// The reviewer-facing state of a draft, combining authoring and review status.
export type DraftState =
	| 'queued'
	| 'authoring'
	| 'retrying'
	| 'failed'
	| 'review'
	| 'superseded'
	| 'approved'
	| 'rejected';

export function draftState(draft: RuleDraft): DraftState {
	if (!draft.currentRevision && draft.status === 'completed' && draft.reviewStatus === 'pending') {
		return 'superseded';
	}
	switch (draft.status) {
		case 'queued':
			return 'queued';
		case 'running':
			return 'authoring';
		case 'retryable':
			return 'retrying';
		case 'failed':
			return 'failed';
		default:
			return draft.reviewStatus === 'pending' ? 'review' : draft.reviewStatus;
	}
}

export const draftStateLabels: Record<DraftState, string> = {
	queued: 'queued',
	authoring: 'authoring',
	retrying: 'retrying',
	failed: 'failed',
	review: 'awaiting review',
	superseded: 'superseded',
	approved: 'approved',
	rejected: 'rejected'
};

export function draftBadge(state: DraftState): string {
	switch (state) {
		case 'review':
			return 'badge medium';
		case 'approved':
			return 'badge active';
		case 'retrying':
		case 'failed':
		case 'rejected':
			return 'badge high';
		default:
			return 'badge';
	}
}

// A failed draft is not authoring: the worker gave up until Author now is used.
export function isAuthoring(draft: RuleDraft): boolean {
	return draft.status !== 'completed' && draft.status !== 'failed';
}

export function ruleSelector(rule: DetectorRule): string {
	return `${rule.type}:${rule.kind}`;
}

export function remediationIntentLabel(intent: string): string {
	switch (intent) {
		case 'network.declare-ingress-isolation':
			return 'Declare ingress isolation';
		case 'transport.require-mutual-tls':
			return 'Require mutual TLS';
		case 'gateway.prevent-route-delivery':
			return 'Prevent route delivery';
		case 'workload.require-isolation':
			return 'Require workload isolation';
		default:
			return intent;
	}
}

export function resourceRuleAttributes(resource: Resource | undefined): Record<string, string> {
	const attributes: Record<string, string> = {};
	for (const assertion of list(resource?.assertions)) {
		Object.assign(attributes, assertion.attributes);
		const encoded = assertion.attributes?.['agentshield/resource-authoring-context'];
		if (!encoded) continue;
		try {
			const context: unknown = JSON.parse(encoded);
			if (!isRecord(context) || !isRecord(context.attributes)) continue;
			Object.assign(
				attributes,
				Object.fromEntries(
					Object.entries(context.attributes).filter(
						(entry): entry is [string, string] => typeof entry[1] === 'string'
					)
				)
			);
		} catch {}
	}
	delete attributes['agentshield/resource-authoring-context'];
	return attributes;
}

export function ruleAttributeLabel(attribute: string): string {
	switch (attribute) {
		case 'agentshield/classification/untrusted-code':
			return 'Untrusted code classification';
		case 'agentshield/classification/sensitive-data':
			return 'Sensitive data classification';
		case 'aws/ecs-configured-isolation-mode':
			return 'Configured isolation';
		case 'aws/ecs-isolation-mode':
			return 'Observed isolation';
		case 'agentshield/isolation':
			return 'Isolation';
		default:
			return attribute.split('/').at(-1)?.replaceAll('-', ' ') ?? attribute;
	}
}

export function remediationEffect(
	intent: string,
	attributes: Readonly<Record<string, string>>
): { current: string; desired: string } {
	switch (intent) {
		case 'workload.require-isolation':
			return {
				current:
					attributes['aws/ecs-configured-isolation-mode'] ||
					attributes['aws/ecs-isolation-mode'] ||
					attributes['agentshield/isolation'] ||
					'Current execution',
				desired: 'Sandbox isolation'
			};
		case 'network.declare-ingress-isolation':
			return { current: 'Current ingress', desired: 'Ingress isolated' };
		case 'transport.require-mutual-tls':
			return { current: 'Current transport', desired: 'Mutual TLS required' };
		case 'gateway.prevent-route-delivery':
			return { current: 'Route delivered', desired: 'Delivery prevented' };
		default:
			return { current: 'Current posture', desired: remediationIntentLabel(intent) };
	}
}

export function findingTitle(finding: Finding): string {
	if (finding.origin !== 'detection_rule') return finding.summary || finding.category;
	const reasons = finding.summary.match(
		/^Detection rule .+ \(revision \d+\) matched \d+ new input\(s\): (.+)$/
	)?.[1];
	if (!reasons) return finding.summary || 'Detection rule match';
	const title = reasons
		.split(', ')
		.map(reason => reason.replaceAll('_', ' '))
		.join('; ');
	return `${title[0]?.toUpperCase()}${title.slice(1)}.`;
}

export function draftResourceName(draft: RuleDraft, fallback: string): string {
	if (fallback !== draft.resourceId) return fallback;
	if (!draft.resourceName) return fallback;
	if (!draft.resourceNamespace || draft.resourceName.includes('/')) return draft.resourceName;
	return `${draft.resourceNamespace}/${draft.resourceName}`;
}

export function draftResourceContext(draft: RuleDraft): string {
	return [draft.resourceKind, draft.resourceNamespace].filter(Boolean).join(' · ');
}

export function ruleTargetContext(
	resource: Resource | undefined,
	fallbackKind = '',
	fallbackScope = ''
): string {
	return resource
		? [resource.kind, scope(resource)].join(' · ')
		: [fallbackKind, fallbackScope].filter(Boolean).join(' · ');
}

// How often views refresh while a draft is being authored.
export const authoringPollMs = 3000;
