import { useApi } from '@/api/client';
import type { DetectorRule, Finding, RulesResponse } from '@/api/types';
import { RemediationItem, type RemediationNotification } from '@/components/Remediation';
import { useGraph } from '@/lib/graph-context';
import { displayLabel, formatTime, initials, label, list, scope } from '@/lib/model';
import {
	findingTitle,
	remediationIntentLabel,
	resourceRuleAttributes,
	ruleAttributeLabel
} from '@/lib/rules';

interface FindingDetailProps {
	finding: Finding;
	active: boolean;
	refresh: number;
	onViewGraph(id: string): void;
	onNotify(notification: RemediationNotification): void;
}

export function FindingDetail({
	finding,
	active,
	refresh,
	onViewGraph,
	onNotify
}: FindingDetailProps) {
	const graph = useGraph();
	const affected = list(finding.affectedEntityIds);
	const signals = list(finding.signalIds);
	const remediations = list(finding.remediations);
	const invalidated = finding.status === 'invalidated';
	const ruleFinding = finding.origin === 'detection_rule';
	const rules = useApi<RulesResponse>(ruleFinding ? '/api/v1/rules' : null, refresh);
	const allRules: DetectorRule[] = [
		...list(rules.data?.rules),
		...list(rules.data?.resourceRules).map(item => item.rule)
	];
	const matchedRule = allRules.find(
		rule => rule.id === finding.detectionRuleId && rule.revision === finding.detectionRuleRevision
	);
	const primaryResource = affected.length ? graph.resource(affected[0] as string) : undefined;
	const observedAttributes = resourceRuleAttributes(primaryResource);
	const relevantAttributes = Object.entries(observedAttributes).filter(
		([attribute]) =>
			matchedRule?.expression.includes(attribute) ||
			attribute.includes('classification/') ||
			attribute.includes('isolation')
	);
	const proposals = [...new Set(remediations.map(item => remediationIntentLabel(item.intent)))];
	const severity = finding.severity
		? finding.severity[0]?.toUpperCase() + finding.severity.slice(1)
		: 'Unknown';

	return (
		<>
			<header className="finding-title">
				<div>
					<span className="eyebrow">{displayLabel(finding.category)}</span>
					<h2>{findingTitle(finding) || 'Security finding'}</h2>
					{primaryResource ? (
						<p className="resource-subtitle">
							<strong>{label(primaryResource)}</strong> · {primaryResource.kind} ·{' '}
							{scope(primaryResource)}
						</p>
					) : null}
				</div>
				<span className={`badge ${finding.status}`}>{finding.status}</span>
			</header>
			<p className="finding-summary">
				{ruleFinding
					? proposals.length
						? `${severity} severity. Proposed action${proposals.length === 1 ? '' : 's'}: ${proposals.join(', ')}.`
						: `${severity} severity. This finding matched an active detection rule.`
					: 'A model produced this finding from the graph snapshot and evidence references below.'}
			</p>
			{invalidated ? (
				<div className="stale-note">
					<strong>Historical finding.</strong> Invalidated{' '}
					{finding.invalidatedAt ? formatTime(finding.invalidatedAt) : 'after a later graph update'}
					{finding.invalidatedBySequence ? ` at sequence ${finding.invalidatedBySequence}` : ''}.
				</div>
			) : null}
			<dl className="finding-meta">
				<div>
					<dt>Severity</dt>
					<dd>{finding.severity}</dd>
				</div>
				<div>
					<dt>Source</dt>
					<dd>
						{ruleFinding
							? invalidated
								? 'Detection rule'
								: 'Active detection rule'
							: 'Model-assisted investigation'}
					</dd>
				</div>
				{ruleFinding ? (
					<div>
						<dt>Proposal</dt>
						<dd>{proposals.length ? proposals.join(', ') : 'No remediation proposed'}</dd>
					</div>
				) : (
					<div>
						<dt>Uncertainty</dt>
						<dd>{finding.modelUncertainty || 'unknown'}</dd>
					</div>
				)}
				<div>
					<dt>Created</dt>
					<dd>{formatTime(finding.createdAt)}</dd>
				</div>
			</dl>
			{ruleFinding ? (
				<div className="finding-rule-context">
					<section className="detail-panel matched-rule">
						<h3>Matched rule</h3>
						<strong>{matchedRule?.title || findingTitle(finding)}</strong>
						<p>
							{matchedRule ? `${matchedRule.type}:${matchedRule.kind}` : 'Resource rule'} · revision{' '}
							{finding.detectionRuleRevision ?? 'unknown'}
						</p>
						{matchedRule ? <code>{matchedRule.expression}</code> : null}
						<small className="mono">{finding.detectionRuleId || 'Rule ID unavailable'}</small>
					</section>
					<section className="detail-panel observed-posture">
						<h3>{invalidated ? 'Current resource posture' : 'Observed posture'}</h3>
						{relevantAttributes.length ? (
							<dl>
								{relevantAttributes.map(([attribute, value]) => (
									<div key={attribute}>
										<dt>{ruleAttributeLabel(attribute)}</dt>
										<dd>{value}</dd>
									</div>
								))}
							</dl>
						) : (
							<p className="muted">The matched values are unavailable in the current graph.</p>
						)}
					</section>
				</div>
			) : null}
			<div className="detail-columns">
				<section className="detail-panel">
					<h3>Affected resources</h3>
					<div className="entity-list">
						{affected.length ? (
							affected.map(id => {
								const resource = graph.resource(id);
								return (
									<button
										className="entity-link"
										type="button"
										key={id}
										onClick={() => onViewGraph(id)}
									>
										<span className="asset-glyph" aria-hidden="true">
											{initials(resource?.kind, 'ID')}
										</span>
										<span>
											<strong>{resource ? label(resource) : id}</strong>
											<small>{resource?.kind || id}</small>
										</span>
										<span aria-hidden="true">→</span>
									</button>
								);
							})
						) : (
							<p className="muted">No affected resources recorded.</p>
						)}
					</div>
				</section>
				<section className="detail-panel">
					<h3>Audit references</h3>
					{signals.length ? (
						<ul className="signal-list">
							{signals.map(id => (
								<li key={id}>{id}</li>
							))}
						</ul>
					) : (
						<div className="signal-list">
							<p className="muted">No signal references recorded.</p>
						</div>
					)}
				</section>
			</div>
			<section className="remediation-list">
				<h3>Remediations</h3>
				{/* An invalidated finding keeps its remediations mounted, so an approval that is still
				    running when the finding is invalidated can report its result. */}
				{invalidated && !remediations.length ? (
					<p className="muted">Actions are unavailable for an invalidated finding.</p>
				) : remediations.length ? (
					remediations.map(proposal => (
						<RemediationItem
							finding={finding}
							proposal={proposal}
							active={active}
							refresh={refresh}
							onNotify={onNotify}
							key={proposal.id}
						/>
					))
				) : (
					<p className="muted">No remediation was attached to this finding.</p>
				)}
			</section>
		</>
	);
}
