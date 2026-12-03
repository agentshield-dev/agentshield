import { type ReactNode, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { errorMessage, postJSON, useApi } from '@/api/client';
import type {
	ApproveResponse,
	Candidate,
	CandidatesResponse,
	Finding,
	Plan,
	Preparation,
	PrepareResponse,
	Proposal
} from '@/api/types';
import { useGraph } from '@/lib/graph-context';
import { displayLabel, label, list, scope } from '@/lib/model';
import { remediationEffect, remediationIntentLabel, resourceRuleAttributes } from '@/lib/rules';

// Live remediation for one proposal on a finding. Nothing is written to a provider until the user
// approves in the dialog, and every step goes through the server:
//
//   1. GET  .../candidates  lists the provider actions that can implement the proposal.
//   2. POST .../prepare     plans the chosen action and dry-runs its writes; nothing is written.
//   3. POST .../approve     executes the prepared plan and re-reads the provider to verify it.
//
// The browser only sends IDs and the user's selection. The server loads the proposal from the
// stored finding and executes only the plan it prepared, so a client cannot inject a payload.
// Errors come back as {"error": "..."} and are shown verbatim: 503 means live remediation is
// disabled on this server (no discovery, or a non-loopback --listen), and 409 means the finding,
// target, or provider state changed since the step before, or that a server restart discarded the
// in-memory prepared plan. See https://agent-shield.dev/docs/architecture/remediation/.

// A successful prepare: the action the user picked, the server's plan, and the dry-run result.
interface Prepared {
	candidate: Candidate;
	plan: Plan;
	preparation?: Preparation;
}

interface ApprovalDialogProps {
	proposal: Proposal;
	prepared: Prepared;
	approveURL: string;
	onStarted(): void;
	onFinished(notification: RemediationNotification, applied: boolean): void;
	onClose(): void;
}

export interface RemediationNotification {
	tone: 'success' | 'warning' | 'error';
	message: string;
}

function ApprovalDialog({
	proposal,
	prepared,
	approveURL,
	onStarted,
	onFinished,
	onClose
}: ApprovalDialogProps) {
	const graph = useGraph();
	const intent = remediationIntentLabel(proposal.intent);
	const dialog = useRef<HTMLDialogElement>(null);
	const [busy, setBusy] = useState(false);

	useEffect(() => {
		const element = dialog.current;
		if (element && !element.open) element.showModal();
	}, []);

	// The approval carries only the plan ID. The server re-checks that provider state still matches
	// the dry-run before writing, and answers 409 instead of applying a stale plan. Approving a plan
	// that already succeeded returns the recorded result without writing again.
	function approve() {
		if (busy) return;
		setBusy(true);
		onStarted();
		dialog.current?.close();
		void postJSON<ApproveResponse>(approveURL, { planId: prepared.plan.id }).then(
			response => {
				if (response.verification?.satisfied) {
					onFinished({ tone: 'success', message: `${intent} was applied and verified.` }, true);
					return;
				}
				const detail = response.verificationError ? ` ${response.verificationError}` : '';
				onFinished(
					{
						tone: 'warning',
						message: `${intent} was applied, but verification is incomplete.${detail}`
					},
					false
				);
			},
			failure =>
				onFinished({ tone: 'error', message: `${intent} failed: ${errorMessage(failure)}` }, false)
		);
	}

	return createPortal(
		<dialog
			ref={dialog}
			className="approval-dialog"
			aria-labelledby="remediation-review-title"
			onClose={onClose}
			onCancel={event => {
				if (busy) event.preventDefault();
			}}
		>
			<form method="dialog" className="approval-sheet">
				<header>
					<span className="eyebrow">Review change</span>
					<h2 id="remediation-review-title">{intent}</h2>
				</header>
				<dl className="detail-grid">
					<dt>Provider</dt>
					<dd>{displayLabel(prepared.candidate.providerId)}</dd>
					<dt>Target</dt>
					<dd>
						{graph.reference(proposal.target.entityId)} · {proposal.target.kind}
					</dd>
				</dl>
				{/* Dry-run output per controlled field: current state and what the provider admitted. */}
				<section className="approval-preview" aria-label="Change to apply">
					<h3>Change to apply</h3>
					<pre>{JSON.stringify(list(prepared.preparation?.providerState), null, 2)}</pre>
				</section>
				<footer>
					<button className="button secondary" type="submit" value="cancel" disabled={busy}>
						Cancel
					</button>
					{/* Disabled while in flight so a double click cannot send a second approval. */}
					<button className="button primary" type="button" disabled={busy} onClick={approve}>
						{busy ? 'Applying…' : 'Approve and apply'}
					</button>
				</footer>
			</form>
		</dialog>,
		document.body
	);
}

interface RemediationItemProps {
	finding: Finding;
	proposal: Proposal;
	active: boolean;
	refresh: number;
	onNotify(notification: RemediationNotification): void;
}

export function RemediationItem({
	finding,
	proposal,
	active,
	refresh,
	onNotify
}: RemediationItemProps) {
	const graph = useGraph();
	const intent = remediationIntentLabel(proposal.intent);
	const target = graph.resource(proposal.target.entityId);
	const effect = remediationEffect(proposal.intent, resourceRuleAttributes(target));
	// Candidates load only while the finding is open. useApi retries 5xx with backoff, so a 503
	// (remediation disabled) stays visible as the error message below rather than failing silently.
	const base = `/api/v1/findings/${encodeURIComponent(finding.id)}/remediations/${encodeURIComponent(proposal.id)}`;
	const candidates = useApi<CandidatesResponse>(active ? `${base}/candidates` : null, refresh);
	const [selected, setSelected] = useState(0);
	const [status, setStatus] = useState('');
	const [preparing, setPreparing] = useState(false);
	const [prepared, setPrepared] = useState<Prepared | null>(null);
	const [applied, setApplied] = useState(false);
	const [running, setRunning] = useState(false);

	const options = list(candidates.data?.candidates);
	// Clamp the selection: a refresh can return fewer candidates than before.
	const candidate = options[Math.min(selected, options.length - 1)];

	async function prepare() {
		if (!candidate) return;
		setPreparing(true);
		setStatus(candidate.mode === 'advisory-only' ? 'Loading guidance…' : 'Generating preview…');
		try {
			const response = await postJSON<PrepareResponse>(`${base}/prepare`, {
				providerId: candidate.providerId,
				sourceId: candidate.sourceId,
				actionId: candidate.actionId
			});
			// Advisory-only actions have no executable plan; show the guidance and never offer approval.
			if (response.plan.mode === 'advisory-only') {
				setStatus(response.plan.advisory ?? '');
				return;
			}
			setPrepared({ candidate, plan: response.plan, preparation: response.preparation });
			setStatus('Change ready for review.');
		} catch (failure) {
			setStatus(errorMessage(failure));
		} finally {
			setPreparing(false);
		}
	}

	let actions: ReactNode;
	if (applied || candidates.data?.applied) {
		actions = <span className="badge active">Applied</span>;
	} else if (running) {
		actions = <span className="badge medium">Applying</span>;
	} else if (candidates.data?.executionStatus === 'executing') {
		actions = <span className="badge medium">Execution started; retry disabled</span>;
	} else if (candidates.data?.executionStatus === 'failed') {
		actions = <span className="badge high">Execution failed</span>;
	} else if (candidates.error) {
		actions = <span className="approval-error">{candidates.error.message}</span>;
	} else if (!candidates.data) {
		actions = <span className="muted">Loading actions…</span>;
	} else if (!candidate) {
		actions = <span className="muted">No automated remediation available</span>;
	} else {
		actions = (
			<>
				<select
					aria-label={`Action for ${intent}`}
					value={selected}
					onChange={event => setSelected(Number(event.target.value))}
				>
					{options.map((option, index) => (
						<option
							value={index}
							key={`${option.providerId}/${option.sourceId}/${option.actionId}`}
						>
							{displayLabel(option.providerId)} {displayLabel(option.actionId)} · {option.sourceId}
						</option>
					))}
				</select>
				<button type="button" disabled={preparing} onClick={prepare}>
					{candidate.mode === 'advisory-only' ? 'View guidance' : 'Preview change'}
				</button>
			</>
		);
	}

	return (
		<article className="remediation-item">
			<div>
				<strong>{intent}</strong>
				<span>
					{target ? label(target) : proposal.target.entityId} · {proposal.target.kind}
					{target ? ` · ${scope(target)}` : ''}
				</span>
			</div>
			<div className="remediation-effect">
				<span>{effect.current}</span>
				<b aria-hidden="true">→</b>
				<span>{effect.desired}</span>
			</div>
			<div className="remediation-actions">{actions}</div>
			<p className="remediation-status" role="status">
				{status}
			</p>
			{prepared ? (
				<ApprovalDialog
					proposal={proposal}
					prepared={prepared}
					approveURL={`${base}/approve`}
					onStarted={() => {
						setRunning(true);
						setStatus('Running in the background. You can leave this page.');
					}}
					onFinished={(notification, succeeded) => {
						setRunning(false);
						setStatus(notification.message);
						setApplied(succeeded);
						onNotify(notification);
					}}
					onClose={() => setPrepared(null)}
				/>
			) : null}
		</article>
	);
}
