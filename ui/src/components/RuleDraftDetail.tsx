import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { errorMessage, postJSON, useApi } from '@/api/client';
import type { RuleDraft, RuleDraftResponse, RuleProposal } from '@/api/types';
import { EmptyState } from '@/components/EmptyState';
import { useGraph } from '@/lib/graph-context';
import { formatTime, list } from '@/lib/model';
import { navigate } from '@/lib/route';
import {
	authoringPollMs,
	draftBadge,
	draftResourceContext,
	draftResourceName,
	draftState,
	draftStateLabels,
	isAuthoring,
	remediationIntentLabel,
	ruleSelector,
	ruleTargetContext
} from '@/lib/rules';

export function requestRegeneration(resourceId: string): Promise<RuleDraftResponse> {
	return postJSON<RuleDraftResponse>(
		`/api/v1/resources/${encodeURIComponent(resourceId)}/rule-drafts`,
		{}
	);
}

export function requestRuleExecution(
	draftId: number,
	enabled: boolean
): Promise<RuleDraftResponse> {
	return postJSON<RuleDraftResponse>(`/api/v1/rule-drafts/${draftId}/execution`, { enabled });
}

interface ApprovalDialogProps {
	draft: RuleDraft;
	proposal: RuleProposal;
	onApproved(count: number): void;
	onClose(): void;
}

function ApprovalDialog({ draft, proposal, onApproved, onClose }: ApprovalDialogProps) {
	const graph = useGraph();
	const resourceName = draftResourceName(draft, graph.name(draft.resourceId));
	const resourceContext = draftResourceContext(draft);
	const dialog = useRef<HTMLDialogElement>(null);
	const [error, setError] = useState('');
	const [busy, setBusy] = useState(false);
	const rules = list(proposal.rules);
	const [selected, setSelected] = useState(() => new Set(rules.map(item => item.rule.id)));

	useEffect(() => {
		const element = dialog.current;
		if (element && !element.open) element.showModal();
	}, []);

	async function approve() {
		setBusy(true);
		setError('');
		try {
			await postJSON(`/api/v1/rule-drafts/${draft.id}/review`, {
				decision: 'approved',
				ruleIds: [...selected]
			});
			onApproved(selected.size);
			dialog.current?.close();
		} catch (failure) {
			setError(errorMessage(failure));
		} finally {
			setBusy(false);
		}
	}

	return createPortal(
		<dialog ref={dialog} className="approval-dialog" onClose={onClose} aria-label="Approve rules">
			<form method="dialog" className="approval-sheet">
				<header>
					<span className="eyebrow">Review rules</span>
					<h2>Approve {selected.size === 1 ? 'one rule' : `${selected.size} rules`}</h2>
				</header>
				<dl className="detail-grid">
					<dt>Resource</dt>
					<dd>
						<strong>{resourceName}</strong>
						{resourceContext ? <span className="muted"> · {resourceContext}</span> : null}
					</dd>
					<dt>Draft</dt>
					<dd>#{draft.id}</dd>
					<dt>Effect</dt>
					<dd>
						Approval adds the selected rules for the detector's next refresh; only later matches can
						create findings. Currently approved rules remain active until deactivated.
					</dd>
				</dl>
				<section className="approval-preview" aria-label="Select rules to approve">
					<h3>Select rules to approve</h3>
					<div className="rule-selection">
						{rules.map(item => (
							<label key={item.rule.id}>
								<input
									type="checkbox"
									checked={selected.has(item.rule.id)}
									onChange={event => {
										const next = new Set(selected);
										if (event.target.checked) next.add(item.rule.id);
										else next.delete(item.rule.id);
										setSelected(next);
									}}
								/>
								<span>
									<strong>{item.rule.title || ruleSelector(item.rule)}</strong>
									{item.rule.title ? <code>{ruleSelector(item.rule)}</code> : null}
									{item.rule.remediationIntent ? (
										<>
											<strong>
												Remediation on match: {remediationIntentLabel(item.rule.remediationIntent)}
											</strong>
											<code>{item.rule.remediationIntent}</code>
										</>
									) : null}
									<code>{item.rule.expression}</code>
								</span>
							</label>
						))}
					</div>
				</section>
				<p className="approval-error" role="alert">
					{error}
				</p>
				<footer>
					<button className="button secondary" type="submit" value="cancel">
						Cancel
					</button>
					<button
						className="button primary"
						type="button"
						disabled={busy || selected.size === 0}
						onClick={approve}
					>
						Approve selected
					</button>
				</footer>
			</form>
		</dialog>,
		document.body
	);
}

interface RuleDraftDetailProps {
	draftId: number;
	active: boolean;
	executionActionable: boolean;
	refresh: number;
	onChanged(): void;
	onViewGraph(id: string): void;
}

export function RuleDraftDetail({
	draftId,
	active,
	executionActionable,
	refresh,
	onChanged,
	onViewGraph
}: RuleDraftDetailProps) {
	const graph = useGraph();
	const [poll, setPoll] = useState(0);
	const [status, setStatus] = useState('');
	const [busy, setBusy] = useState(false);
	const [approving, setApproving] = useState(false);
	const [shownId, setShownId] = useState(draftId);
	const detail = useApi<RuleDraftResponse>(
		active ? `/api/v1/rule-drafts/${draftId}` : null,
		refresh + poll
	);
	const response = detail.data;
	const authoring = response ? isAuthoring(response.draft) : false;

	if (shownId !== draftId) {
		setShownId(draftId);
		setStatus('');
	}

	// While the model authors the draft, poll until it completes.
	useEffect(() => {
		if (!active || !authoring) return;
		const timer = window.setInterval(() => setPoll(value => value + 1), authoringPollMs);
		return () => window.clearInterval(timer);
	}, [active, authoring]);

	if (detail.error && !response) {
		return (
			<EmptyState title="Draft unavailable" error>
				{detail.error.message}
			</EmptyState>
		);
	}
	if (!response) return <EmptyState title="Loading draft…" />;

	const { draft, proposal } = response;
	const resourceName = draftResourceName(draft, graph.name(draft.resourceId));
	const resourceContext = ruleTargetContext(
		graph.resource(draft.resourceId),
		draft.resourceKind,
		draft.resourceNamespace
	);
	const state = draftState(draft);
	const rules = list(proposal?.rules);
	const approvedRuleIDs = new Set(list(proposal?.approvedRuleIds));

	async function act<T>(action: () => Promise<T>, done: string, onDone?: (result: T) => void) {
		setBusy(true);
		setStatus('');
		try {
			const result = await action();
			setStatus(done);
			onChanged();
			setPoll(value => value + 1);
			onDone?.(result);
		} catch (failure) {
			setStatus(errorMessage(failure));
		} finally {
			setBusy(false);
		}
	}

	return (
		<>
			<header className="finding-title">
				<div>
					<span className="eyebrow">Draft #{draft.id}</span>
					<h2>{resourceName}</h2>
					{resourceContext ? <p className="resource-subtitle">{resourceContext}</p> : null}
				</div>
				<div className="badge-row">
					<span className={draftBadge(state)}>{draftStateLabels[state]}</span>
					{state === 'approved' ? (
						<span className={draft.executionEnabled ? 'badge active' : 'badge'}>
							{draft.executionEnabled ? 'execution active' : 'execution inactive'}
						</span>
					) : null}
				</div>
			</header>
			<p className="finding-summary">
				{proposal?.rationale ||
					(authoring ? 'Authoring is in progress.' : 'No rationale available.')}
			</p>
			{(state === 'retrying' || state === 'failed') && draft.lastError ? (
				<div className="stale-note">
					<strong>
						{state === 'failed'
							? 'Authoring stopped after repeated failures.'
							: 'Authoring failed. A retry is scheduled.'}
					</strong>{' '}
					Check the server logs for details.
				</div>
			) : null}
			{!draft.currentRevision ? (
				<div className="stale-note">
					<strong>Previous authoring context.</strong> This proposal cannot be reviewed again.
					Approved rules remain active until they are deactivated or the resource leaves the graph.
				</div>
			) : null}
			<dl className="finding-meta">
				<div>
					<dt>Trigger</dt>
					<dd>{draft.requestedBy ? 'Manual request' : 'New context'}</dd>
				</div>
				<div>
					<dt>Requested</dt>
					<dd>{formatTime(draft.requestedAt ?? draft.createdAt)}</dd>
				</div>
				<div>
					<dt>{draft.reviewedAt ? 'Reviewed' : 'Completed'}</dt>
					<dd>
						{draft.reviewedAt
							? formatTime(draft.reviewedAt)
							: draft.completedAt
								? formatTime(draft.completedAt)
								: '—'}
					</dd>
				</div>
				<div>
					<dt>Rules</dt>
					<dd>{draft.ruleCount}</dd>
				</div>
			</dl>
			{proposal?.context ? (
				<section className="record-section">
					<h3>Resource context</h3>
					<pre>
						{JSON.stringify(
							{ context: proposal.context, attributes: proposal.attributes },
							null,
							2
						)}
					</pre>
				</section>
			) : null}
			<section className="remediation-list" aria-label="Draft rules">
				<h3>Proposed rules</h3>
				{authoring ? (
					<p className="muted">
						{state === 'queued'
							? draft.requestedAt
								? 'Requested; waiting for the authoring worker.'
								: 'Waiting for the stabilization window. Choose Start now to skip the wait.'
							: state === 'authoring'
								? 'A model is drafting rules…'
								: 'A retry is scheduled. Choose Retry now to skip the retry delay.'}
					</p>
				) : state === 'failed' ? (
					<p className="muted">
						Authoring stopped after {draft.attemptCount} attempt
						{draft.attemptCount === 1 ? '' : 's'}. Choose Retry now to try again.
					</p>
				) : rules.length ? (
					rules.map(item => (
						<article className="remediation-item" key={item.rule.id}>
							<div className="finding-row-top">
								<strong>{item.rule.title || ruleSelector(item.rule)}</strong>
								<div className="badge-row">
									<span className="badge">{item.rule.risk}</span>
									{state === 'approved' && proposal?.approvedRuleIds ? (
										<span className={approvedRuleIDs.has(item.rule.id) ? 'badge good' : 'badge'}>
											{approvedRuleIDs.has(item.rule.id) ? 'approved' : 'not approved'}
										</span>
									) : null}
								</div>
							</div>
							{item.rule.title ? <span>{ruleSelector(item.rule)}</span> : null}
							<section className="approval-preview">
								<pre>{item.rule.expression}</pre>
							</section>
							{item.rule.remediationIntent ? (
								<dl className="detail-grid">
									<dt>Remediation on match</dt>
									<dd>
										<strong>{remediationIntentLabel(item.rule.remediationIntent)}</strong>
										<span className="mono">{item.rule.remediationIntent}</span>
									</dd>
								</dl>
							) : null}
							<span>{item.rationale}</span>
						</article>
					))
				) : (
					<p className="muted">No suitable rules were proposed for this resource.</p>
				)}
			</section>
			<div className="remediation-actions">
				{state === 'approved' && executionActionable ? (
					<button
						className={draft.executionEnabled ? 'button secondary' : 'button primary'}
						type="button"
						disabled={busy}
						onClick={() =>
							act(
								() => requestRuleExecution(draft.id, !draft.executionEnabled),
								draft.executionEnabled
									? 'Rule execution deactivated.'
									: 'Rule execution reactivated.'
							)
						}
					>
						{draft.executionEnabled ? 'Deactivate' : 'Reactivate'}
					</button>
				) : null}
				{draft.currentRevision && state === 'review' ? (
					<button
						className="button primary"
						type="button"
						disabled={busy || !rules.length}
						onClick={() => setApproving(true)}
					>
						Approve
					</button>
				) : null}
				{draft.currentRevision && state === 'review' ? (
					<button
						className="button secondary"
						type="button"
						disabled={busy}
						onClick={() =>
							act(
								() => postJSON(`/api/v1/rule-drafts/${draft.id}/review`, { decision: 'rejected' }),
								'Draft rejected. Detector refresh pending.'
							)
						}
					>
						Reject
					</button>
				) : null}
				<button
					className="button secondary"
					type="button"
					disabled={busy || state === 'authoring' || !draft.currentRevision}
					onClick={() =>
						act(
							() => requestRegeneration(draft.resourceId),
							authoring || state === 'failed'
								? 'Draft queued for authoring.'
								: 'Draft queued for regeneration.',
							response => {
								if (response.draft.id !== draft.id) navigate(`rules/drafts/${response.draft.id}`);
							}
						)
					}
				>
					{state === 'failed' || state === 'retrying'
						? 'Retry now'
						: authoring
							? 'Start now'
							: 'Regenerate'}
				</button>
				<button
					className="button secondary"
					type="button"
					onClick={() => onViewGraph(draft.resourceId)}
				>
					View in graph
				</button>
			</div>
			<p className="remediation-status" role="status">
				{status}
			</p>
			{approving && proposal ? (
				<ApprovalDialog
					draft={draft}
					proposal={proposal}
					onApproved={count => {
						setStatus(
							`Approved ${count} ${count === 1 ? 'rule' : 'rules'}. Detector refresh pending.`
						);
						onChanged();
						setPoll(value => value + 1);
					}}
					onClose={() => setApproving(false)}
				/>
			) : null}
		</>
	);
}
