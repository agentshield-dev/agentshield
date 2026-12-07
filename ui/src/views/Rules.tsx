import { type ReactNode, useEffect, useState } from 'react';
import { errorMessage, useApi } from '@/api/client';
import type {
	DetectorRule,
	RuleDraft,
	RuleDraftsResponse,
	RuleMode,
	RulesResponse
} from '@/api/types';
import { EmptyState } from '@/components/EmptyState';
import { MetricCards } from '@/components/MetricCards';
import { RuleDraftDetail, requestRuleExecution } from '@/components/RuleDraftDetail';
import { useGraph } from '@/lib/graph-context';
import { formatTime, list } from '@/lib/model';
import { navigate } from '@/lib/route';
import {
	authoringPollMs,
	type DraftState,
	draftBadge,
	draftResourceName,
	draftState,
	draftStateLabels,
	isAuthoring,
	remediationIntentLabel,
	ruleSelector,
	ruleTargetContext
} from '@/lib/rules';

type RulesTab = 'active' | 'drafts';

const tabs: readonly { id: RulesTab; title: string }[] = [
	{ id: 'active', title: 'Loaded rules' },
	{ id: 'drafts', title: 'Drafts' }
];

const draftFilters: readonly { value: string; title: string; states: readonly DraftState[] }[] = [
	{ value: '', title: 'All drafts', states: [] },
	{ value: 'review', title: 'Awaiting review', states: ['review'] },
	{ value: 'progress', title: 'In progress', states: ['queued', 'authoring', 'retrying'] },
	{ value: 'failed', title: 'Failed', states: ['failed'] },
	{ value: 'approved', title: 'Approved', states: ['approved'] },
	{ value: 'rejected', title: 'Rejected', states: ['rejected'] },
	{ value: 'superseded', title: 'Superseded', states: ['superseded'] }
];

// A loaded rule: a resource rule in active or shadow mode, or an operator ruleset rule.
interface LoadedRule {
	key: string;
	rule: DetectorRule;
	mode: RuleMode | 'ruleset';
}

function modeBadge(mode: LoadedRule['mode']): string {
	return mode === 'active' ? 'badge active' : mode === 'shadow' ? 'badge medium' : 'badge';
}

function LoadedRuleDetail({
	item,
	draft,
	onChanged,
	onViewGraph
}: {
	item: LoadedRule;
	draft?: RuleDraft;
	onChanged(): void;
	onViewGraph(id: string): void;
}) {
	const graph = useGraph();
	const [busy, setBusy] = useState(false);
	const [status, setStatus] = useState('');
	const resource = item.rule.scopeResourceId;
	const resourceName = resource ? graph.name(resource) : 'All resources';
	const resourceContext = ruleTargetContext(resource ? graph.resource(resource) : undefined);

	async function deactivate() {
		if (!draft) return;
		setBusy(true);
		setStatus('');
		try {
			await requestRuleExecution(draft.id, false);
			onChanged();
			navigate(`rules/drafts/${draft.id}`);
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
					<span className="eyebrow">{ruleSelector(item.rule)}</span>
					<h2>{item.rule.title || resourceName}</h2>
					<p className="resource-subtitle">
						{item.rule.title ? <strong>{resourceName}</strong> : null}
						{item.rule.title && resourceContext ? ' · ' : null}
						{resourceContext}
					</p>
				</div>
				<span className={modeBadge(item.mode)}>{item.mode}</span>
			</header>
			<p className="finding-summary">
				{item.mode === 'shadow'
					? "This rule runs in shadow mode and records matches as signals. Approval makes it eligible for active detection after the detector's next refresh."
					: item.mode === 'active'
						? 'Approved. Matches create findings.'
						: 'Loaded from the active operator ruleset.'}
			</p>
			<dl className="finding-meta">
				<div>
					<dt>Risk</dt>
					<dd>{item.rule.risk}</dd>
				</div>
				<div>
					<dt>Window</dt>
					<dd>{item.rule.windowSeconds}s</dd>
				</div>
				<div>
					<dt>Reasons</dt>
					<dd>{list(item.rule.reasons).join(', ') || '—'}</dd>
				</div>
				<div>
					<dt>Rule ID</dt>
					<dd className="mono" title={item.rule.id}>
						{item.rule.id.split('/').at(-1)}
					</dd>
				</div>
			</dl>
			{item.rule.remediationIntent ? (
				<dl className="detail-grid">
					<dt>Remediation on match</dt>
					<dd>
						<strong>{remediationIntentLabel(item.rule.remediationIntent)}</strong>
						<div className="mono">{item.rule.remediationIntent}</div>
					</dd>
				</dl>
			) : null}
			<section className="approval-preview" aria-label="Rule expression">
				<h3>Expression</h3>
				<pre>{item.rule.expression}</pre>
			</section>
			{resource || draft ? (
				<div className="remediation-actions">
					{draft && item.mode === 'shadow' ? (
						<button
							className="button primary"
							type="button"
							onClick={() => navigate(`rules/drafts/${draft.id}`)}
						>
							Review draft
						</button>
					) : null}
					{draft && item.mode === 'active' ? (
						<button className="button secondary" type="button" disabled={busy} onClick={deactivate}>
							Deactivate
						</button>
					) : null}
					{resource ? (
						<button
							className="button secondary"
							type="button"
							onClick={() => onViewGraph(resource)}
						>
							View in graph
						</button>
					) : null}
				</div>
			) : null}
			<p className="remediation-status" role="status">
				{status}
			</p>
		</>
	);
}

interface RulesProps {
	active: boolean;
	refresh: number;
	parts: readonly string[];
	onAwaitingReview(count: number): void;
	onViewGraph(id: string): void;
}

export function Rules({ active, refresh, parts, onAwaitingReview, onViewGraph }: RulesProps) {
	const graph = useGraph();
	const [search, setSearch] = useState('');
	const [draftFilter, setDraftFilter] = useState('');
	const [changes, setChanges] = useState(0);
	const tab: RulesTab = parts[1] === 'drafts' ? 'drafts' : 'active';
	const selectedID = active ? parts[2] : undefined;
	const key = refresh + changes;
	const loaded = useApi<RulesResponse>(active ? '/api/v1/rules' : null, key);
	const drafts = useApi<RuleDraftsResponse>('/api/v1/rule-drafts', key);
	const allDrafts = list(drafts.data?.drafts);
	const authoring = allDrafts.some(isAuthoring);
	const awaiting = allDrafts.filter(draft => draftState(draft) === 'review').length;

	useEffect(() => {
		if (drafts.data) onAwaitingReview(awaiting);
	}, [drafts.data, awaiting, onAwaitingReview]);

	// Refresh while any draft is being authored, so progress and new drafts appear.
	useEffect(() => {
		if (!authoring) return;
		const timer = window.setInterval(() => setChanges(value => value + 1), authoringPollMs);
		return () => window.clearInterval(timer);
	}, [authoring]);

	// Like the other views, an inactive view renders no records.
	if (!active) return <section className="page-view" aria-label="Detection rules" hidden />;

	const resourceName = (id: string | undefined) => (id ? graph.name(id) : 'All resources');
	const matches = (id: string | undefined) =>
		!search.trim() || resourceName(id).toLowerCase().includes(search.trim().toLowerCase());
	const states = draftFilters.find(item => item.value === draftFilter)?.states ?? [];
	const loadedRules: LoadedRule[] = [
		...list(loaded.data?.resourceRules).map(item => ({
			key: `${item.mode}/${item.rule.id}`,
			rule: item.rule,
			mode: item.mode
		})),
		...list(loaded.data?.rules).map(rule => ({
			key: `ruleset/${rule.id}`,
			rule,
			mode: 'ruleset' as const
		}))
	].filter(item => matches(item.rule.scopeResourceId));
	const shownDrafts = allDrafts.filter(
		draft => matches(draft.resourceId) && (!states.length || states.includes(draftState(draft)))
	);

	const selectedRule =
		tab === 'active'
			? (loadedRules.find(item => item.key === selectedID) ?? loadedRules[0])
			: undefined;
	const selectedRuleDraft =
		selectedRule?.mode === 'shadow'
			? allDrafts.find(
					draft =>
						draft.resourceId === selectedRule.rule.scopeResourceId &&
						draft.currentRevision &&
						draftState(draft) === 'review'
				)
			: selectedRule?.mode === 'active'
				? allDrafts.find(
						draft =>
							draft.resourceId === selectedRule.rule.scopeResourceId &&
							draft.reviewStatus === 'approved' &&
							draft.executionEnabled
					)
				: undefined;
	const parsedDraftID = Number(selectedID);
	const routedDraftID =
		tab === 'drafts' &&
		selectedID !== undefined &&
		/^\d+$/.test(selectedID) &&
		Number.isSafeInteger(parsedDraftID) &&
		parsedDraftID > 0
			? parsedDraftID
			: undefined;
	const selectedDraft =
		tab === 'drafts'
			? (allDrafts.find(draft => draft.id === routedDraftID) ??
				(routedDraftID === undefined ? shownDrafts[0] : undefined))
			: undefined;
	const detailDraftID = routedDraftID ?? selectedDraft?.id;
	const detailDraft = allDrafts.find(draft => draft.id === detailDraftID);
	const effectiveApproved = detailDraft
		? allDrafts
				.filter(
					draft => draft.resourceId === detailDraft.resourceId && draft.reviewStatus === 'approved'
				)
				.sort(
					(left, right) =>
						Number(right.currentRevision) - Number(left.currentRevision) || right.id - left.id
				)[0]
		: undefined;
	const resourceRules = list(loaded.data?.resourceRules);
	const metrics = [
		['Active rules', resourceRules.filter(item => item.mode === 'active').length],
		['Shadow rules', resourceRules.filter(item => item.mode === 'shadow').length],
		['Drafts awaiting review', awaiting],
		['Authoring in progress', allDrafts.filter(isAuthoring).length]
	] as const;
	const listState = tab === 'active' ? loaded : drafts;

	let detailPane: ReactNode;
	if (tab === 'active' && selectedRule) {
		detailPane = (
			<LoadedRuleDetail
				item={selectedRule}
				draft={selectedRuleDraft}
				onChanged={() => setChanges(value => value + 1)}
				onViewGraph={onViewGraph}
			/>
		);
	} else if (tab === 'drafts' && detailDraftID !== undefined) {
		detailPane = (
			<RuleDraftDetail
				draftId={detailDraftID}
				active={active}
				executionActionable={effectiveApproved?.id === detailDraftID}
				refresh={key}
				onChanged={() => setChanges(value => value + 1)}
				onViewGraph={onViewGraph}
			/>
		);
	} else if (listState.error) {
		detailPane = (
			<EmptyState title="Rules unavailable" error>
				{listState.error.message}
			</EmptyState>
		);
	} else if (!listState.data) {
		detailPane = <EmptyState title="Loading rules…" />;
	} else {
		detailPane = (
			<EmptyState title={tab === 'active' ? 'No rule selected' : 'No draft selected'}>
				{tab === 'active'
					? 'Unapproved resource rules run in shadow mode.'
					: 'Drafts appear after AgentShield analyzes an eligible resource.'}
			</EmptyState>
		);
	}

	let rows: ReactNode;
	if (listState.error) {
		rows = (
			<EmptyState title="Rules unavailable" error>
				{listState.error.message}
			</EmptyState>
		);
	} else if (!listState.data) {
		rows = <EmptyState title="Loading rules…" />;
	} else if (tab === 'active') {
		rows = loadedRules.length ? (
			loadedRules.map(item => (
				<button
					className={`finding-row${selectedRule?.key === item.key ? ' active' : ''}`}
					type="button"
					key={item.key}
					onClick={() => navigate(`rules/active/${encodeURIComponent(item.key)}`)}
				>
					<i className={`severity-marker ${item.rule.risk}`} />
					<span>
						<span className="finding-row-top">
							<strong>{item.rule.title || resourceName(item.rule.scopeResourceId)}</strong>
							<span className={modeBadge(item.mode)}>{item.mode}</span>
						</span>
						<p className="mono">{item.rule.expression}</p>
						<small>
							{item.rule.title ? `${resourceName(item.rule.scopeResourceId)} · ` : ''}
							{ruleSelector(item.rule)} · {item.rule.risk}
						</small>
					</span>
				</button>
			))
		) : (
			<EmptyState title="No loaded rules">
				Review authored drafts to activate their rules.
			</EmptyState>
		);
	} else {
		rows = shownDrafts.length ? (
			shownDrafts.map(draft => {
				const state = draftState(draft);
				return (
					<button
						className={`finding-row${selectedDraft?.id === draft.id ? ' active' : ''}`}
						type="button"
						key={draft.id}
						onClick={() => navigate(`rules/drafts/${draft.id}`)}
					>
						<i className={`severity-marker${state === 'review' ? ' medium' : ''}`} />
						<span>
							<span className="finding-row-top">
								<strong>{draftResourceName(draft, graph.name(draft.resourceId))}</strong>
								<span className={draftBadge(state)}>{draftStateLabels[state]}</span>
							</span>
							<p>
								Draft #{draft.id} ·{' '}
								{isAuthoring(draft)
									? 'authoring in progress'
									: `${draft.ruleCount} rule${draft.ruleCount === 1 ? '' : 's'}`}
								{!draft.currentRevision && state !== 'superseded' ? ' · previous revision' : ''}
							</p>
							<small>
								{draft.requestedBy ? 'manual' : 'new context'} ·{' '}
								{formatTime(draft.requestedAt ?? draft.createdAt)}
							</small>
						</span>
					</button>
				);
			})
		) : (
			<EmptyState title="No matching drafts">Adjust the resource or status filter.</EmptyState>
		);
	}

	const activation = loaded.data?.activation;
	return (
		<section className="page-view findings-page" aria-label="Detection rules">
			<header className="page-header">
				<div>
					<span className="eyebrow">Detection</span>
					<h1>Rules</h1>
					<p>
						AgentShield uses a model to draft resource-specific detection rules. Completed drafts
						create shadow rules that record matches as signals. Approval makes selected rules
						eligible for active detection after the detector's next refresh.
					</p>
				</div>
			</header>
			<MetricCards label="Rule summary" metrics={metrics} />
			{loaded.data?.resourceRulesTruncated ? (
				<p className="muted">
					Rule capacity reached. Rules beyond the limit are not loaded or evaluated.
				</p>
			) : null}
			{drafts.data?.truncated ? (
				<p className="muted">Showing the 500 newest drafts; review totals cover this page.</p>
			) : null}
			<div className="toolrow panel catalog-controls">
				<div className="collection-tabs" role="tablist" aria-label="Rule records">
					{tabs.map(item => (
						<button
							className={tab === item.id ? 'active' : undefined}
							type="button"
							role="tab"
							aria-selected={tab === item.id}
							key={item.id}
							onClick={() => navigate(`rules/${item.id}`)}
						>
							{item.title}
						</button>
					))}
				</div>
				<label className="search">
					<span aria-hidden="true">⌕</span>
					<input
						type="search"
						placeholder="Search resources"
						autoComplete="off"
						aria-label="Filter by resource"
						value={search}
						onChange={event => setSearch(event.target.value)}
					/>
				</label>
				{tab === 'drafts' ? (
					<label>
						Status
						<select value={draftFilter} onChange={event => setDraftFilter(event.target.value)}>
							{draftFilters.map(item => (
								<option value={item.value} key={item.value}>
									{item.title}
								</option>
							))}
						</select>
					</label>
				) : null}
			</div>
			<div className="findings-layout panel">
				<section
					className="finding-list-shell"
					aria-label={tab === 'active' ? 'Loaded rule list' : 'Draft list'}
				>
					<div className="panel-head">
						<div>
							<h2>{tab === 'active' ? 'Loaded rules' : 'Authoring drafts'}</h2>
							<p>
								{tab === 'active'
									? `${loadedRules.length} rule${loadedRules.length === 1 ? '' : 's'}${
											activation
												? ` · ruleset ${activation.rulesetId} revision ${activation.revision}`
												: ''
										}`
									: `${shownDrafts.length} draft${shownDrafts.length === 1 ? '' : 's'}`}
							</p>
						</div>
					</div>
					<div className="finding-list">{rows}</div>
				</section>
				<article className="finding-detail">{detailPane}</article>
			</div>
		</section>
	);
}
