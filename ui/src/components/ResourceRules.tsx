import { useEffect, useState } from 'react';
import { errorMessage, useApi } from '@/api/client';
import type { RuleDraftsResponse, RulesResponse } from '@/api/types';
import { requestRegeneration } from '@/components/RuleDraftDetail';
import { list } from '@/lib/model';
import { navigate } from '@/lib/route';
import {
	authoringPollMs,
	draftState,
	draftStateLabels,
	isAuthoring,
	ruleSelector
} from '@/lib/rules';

export function ResourceRules({ resourceId }: { resourceId: string }) {
	const [changes, setChanges] = useState(0);
	const [status, setStatus] = useState('');
	const [busy, setBusy] = useState(false);
	const loaded = useApi<RulesResponse>('/api/v1/rules', changes);
	const drafts = useApi<RuleDraftsResponse>(
		`/api/v1/rule-drafts?resourceId=${encodeURIComponent(resourceId)}`,
		changes
	);
	const rules = list(loaded.data?.resourceRules).filter(
		item => item.rule.scopeResourceId === resourceId
	);
	const resourceDrafts = list(drafts.data?.drafts).filter(draft => draft.resourceId === resourceId);
	const draft = resourceDrafts.find(item => item.currentRevision);
	const authoring = draft ? isAuthoring(draft) : false;
	const state = draft ? draftState(draft) : null;
	// A failed draft offers Author now too: the worker will not retry it on its own.
	const offerAuthor = !draft || authoring || draft.status === 'failed';
	const running = state === 'authoring';

	useEffect(() => {
		if (!authoring) return;
		const timer = window.setInterval(() => setChanges(value => value + 1), authoringPollMs);
		return () => window.clearInterval(timer);
	}, [authoring]);

	async function regenerate() {
		setBusy(true);
		setStatus('');
		try {
			const response = await requestRegeneration(resourceId);
			setStatus(`${offerAuthor ? 'Authoring' : 'Regenerating'} draft #${response.draft.id}.`);
		} catch (failure) {
			setStatus(errorMessage(failure));
		} finally {
			setBusy(false);
			setChanges(value => value + 1);
		}
	}

	const error = loaded.error ?? drafts.error;
	return (
		<section className="detail-section" aria-label="Detection rules">
			<h3>Detection rules · {rules.length}</h3>
			{loaded.data?.resourceRulesTruncated ? (
				<p className="muted">
					Rule capacity reached. Rules beyond the limit are not loaded or evaluated.
				</p>
			) : null}
			{drafts.data?.truncated ? (
				<p className="muted">Showing the 500 newest drafts for this resource.</p>
			) : null}
			{error ? (
				<p className="approval-error">{error.message}</p>
			) : rules.length ? (
				<ul className="evidence-list">
					{rules.map(item => (
						<li key={`${item.mode}/${item.rule.id}`}>
							<a
								className="text-link"
								href={`#rules/active/${encodeURIComponent(`${item.mode}/${item.rule.id}`)}`}
							>
								{item.rule.title || ruleSelector(item.rule)}
							</a>{' '}
							{item.rule.title ? `${ruleSelector(item.rule)} · ` : ''}
							{item.rule.expression} ({item.mode})
						</li>
					))}
				</ul>
			) : (
				<p className="muted">No loaded rules for this resource.</p>
			)}
			<dl className="detail-grid">
				<dt>Current draft</dt>
				<dd>
					{draft ? (
						<a className="text-link" href={`#rules/drafts/${draft.id}`}>
							#{draft.id} · {draftStateLabels[draftState(draft)]}
						</a>
					) : (
						'No draft available'
					)}
				</dd>
			</dl>
			<div className="remediation-actions">
				<button
					className="button secondary"
					type="button"
					disabled={busy || running}
					onClick={regenerate}
				>
					{running
						? 'Authoring…'
						: state === 'failed' || state === 'retrying'
							? 'Retry now'
							: offerAuthor
								? 'Start now'
								: 'Regenerate rules'}
				</button>
				{draft ? (
					<button
						className="button secondary"
						type="button"
						onClick={() => navigate(`rules/drafts/${draft.id}`)}
					>
						Open draft
					</button>
				) : null}
			</div>
			<p className="remediation-status" role="status">
				{status}
			</p>
		</section>
	);
}
