import type { Meta, StoryObj } from '@storybook/react-vite';
import { HttpResponse, http } from 'msw/http';
import { expect, userEvent, waitFor, within } from 'storybook/test';
import { App } from '@/App';
import { label, list } from '@/lib/model';
import { dataset } from '../mocks/dataset';
import { backend, withOverrides } from '../mocks/handlers';
import { deploymentIds } from '../mocks/rules';

const meta = {
	title: 'Rules',
	component: App,
	parameters: { layout: 'fullscreen' }
} satisfies Meta<typeof App>;

export default meta;
type Story = StoryObj<typeof meta>;

// Drafts poll every few seconds while they are being authored.
const wait = { timeout: 10_000 };

const at = (hash: string): Pick<Story, 'beforeEach'> => ({
	beforeEach: () => {
		backend.configure({ authorMs: 200 });
		window.history.replaceState(null, '', hash);
	}
});

// The seed gives the first Deployment approved rules, the next two drafts awaiting review, the
// fourth a retrying draft, the sixth a failed draft, and the rest queued drafts. Draft IDs follow
// that order.
const workloads = deploymentIds();
const name = (id: string) =>
	label(list(dataset.snapshot.resources).find(resource => resource.id === id) ?? { id });

export const LoadedRules: Story = {
	...at('#rules'),
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		const rules = within(await canvas.findByRole('region', { name: 'Loaded rule list' }, wait));
		await waitFor(() => expect(rules.getAllByRole('button')).toHaveLength(8), wait);
		await expect(rules.getAllByText('active')).toHaveLength(3);
		await expect(rules.getAllByText('shadow')).toHaveLength(5);
		const summary = within(canvas.getByRole('region', { name: 'Rule summary' }));
		await waitFor(
			() =>
				expect(summary.getByText('Drafts awaiting review').closest('article')).toHaveTextContent(
					'2'
				),
			wait
		);
		await expect(canvas.getByText("process_class == 'shell'", { selector: 'pre' })).toBeVisible();
		const navigation = within(canvas.getByRole('navigation'));
		await waitFor(
			() => expect(navigation.getByRole('link', { name: /Rules/ })).toHaveTextContent('2'),
			wait
		);
		await userEvent.click(rules.getAllByText('shadow')[0].closest('button') as HTMLButtonElement);
		await expect(
			canvas.getByText(
				"This rule runs in shadow mode and records matches as signals. Approval makes it eligible for active detection after the detector's next refresh."
			)
		).toBeVisible();
		await userEvent.click(await canvas.findByRole('button', { name: 'Review draft' }, wait));
		await expect(await canvas.findByRole('button', { name: 'Approve' }, wait)).toBeEnabled();
	}
};

export const ActiveRuleExecutionOwnership: Story = {
	...at('#rules'),
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		const expressions = await canvas.findAllByText(
			/agentshield\/isolation.*kernel/,
			{ selector: 'p' },
			wait
		);
		await userEvent.click(expressions[0].closest('button') as HTMLButtonElement);
		await userEvent.click(await canvas.findByRole('button', { name: 'Deactivate' }, wait));
		await canvas.findByText('Draft #1', {}, wait);
	}
};

export const ApproveDraft: Story = {
	...at('#rules/drafts/2'),
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		await canvas.findByRole('heading', { name: name(workloads[1]), level: 2 }, wait);
		await userEvent.click(await canvas.findByRole('button', { name: 'Approve' }, wait));
		const dialog = within(
			await within(document.body).findByRole('dialog', { name: 'Approve rules' })
		);
		await expect(dialog.getByRole('heading', { name: 'Approve 3 rules' })).toBeVisible();
		await expect(
			dialog.getByText('Remediation on match: Require workload isolation')
		).toBeVisible();
		await expect(dialog.getByText('workload.require-isolation')).toBeVisible();
		await expect(dialog.getByText('shop/cart')).toBeVisible();
		await expect(dialog.getByText(/kubernetes\/deployment · shop/)).toBeVisible();
		await expect(
			dialog.getByText(/adds the selected rules.*currently approved rules remain active/i)
		).toBeVisible();
		const selections = dialog.getAllByRole('checkbox');
		await userEvent.click(selections[0]);
		await userEvent.click(selections[2]);
		await expect(dialog.getByRole('heading', { name: 'Approve one rule' })).toBeVisible();
		await userEvent.click(dialog.getByRole('button', { name: 'Approve selected' }));
		await canvas.findByText('Approved 1 rule. Detector refresh pending.', {}, wait);
		await canvas.findByText('approved', { selector: '.finding-title .badge' }, wait);
		await expect(
			canvas.getByText('approved', { selector: '.remediation-item .badge' })
		).toBeVisible();
		await expect(
			canvas.getAllByText('not approved', { selector: '.remediation-item .badge' })
		).toHaveLength(2);
		await expect(canvas.queryByRole('button', { name: 'Reject' })).toBeNull();

		await userEvent.click(canvas.getByRole('tab', { name: 'Loaded rules' }));
		const rules = within(await canvas.findByRole('region', { name: 'Loaded rule list' }, wait));
		await waitFor(() => expect(rules.getAllByText('active')).toHaveLength(4), wait);
		await userEvent.click(
			canvas.getAllByText(/agentshield\/isolation.*kernel/, { selector: 'p' }).at(-1) as HTMLElement
		);
		await expect(canvas.getByText('Remediation on match')).toBeVisible();
		await expect(canvas.getByText('Require workload isolation')).toBeVisible();
		await expect(canvas.getByText('workload.require-isolation')).toBeVisible();
		await userEvent.click(await canvas.findByRole('button', { name: 'Deactivate' }, wait));
		await canvas.findByText('execution inactive', {}, wait);
		await expect(await canvas.findByRole('button', { name: 'Reactivate' }, wait)).toBeEnabled();

		await userEvent.click(canvas.getByRole('tab', { name: 'Loaded rules' }));
		await waitFor(() => expect(rules.getAllByText('active')).toHaveLength(3), wait);
		await userEvent.click(canvas.getByRole('tab', { name: 'Drafts' }));
		await userEvent.selectOptions(canvas.getAllByLabelText('Status')[1], 'approved');
		const drafts = within(canvas.getByRole('region', { name: 'Draft list' }));
		await userEvent.click(drafts.getByText('shop/cart').closest('button') as HTMLButtonElement);
		await userEvent.click(await canvas.findByRole('button', { name: 'Reactivate' }, wait));
		await canvas.findByText('Rule execution reactivated.', {}, wait);
		await canvas.findByText('execution active', {}, wait);

		await userEvent.click(canvas.getByRole('tab', { name: 'Loaded rules' }));
		await waitFor(() => expect(rules.getAllByText('active')).toHaveLength(4), wait);
	}
};

export const ApprovedDraftExecution: Story = at('#rules/drafts/1');

export const RejectDraft: Story = {
	...at('#rules/drafts/3'),
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		await canvas.findByRole('heading', { name: name(workloads[2]), level: 2 }, wait);
		await userEvent.click(await canvas.findByRole('button', { name: 'Reject' }, wait));
		await canvas.findByText('Draft rejected. Detector refresh pending.', {}, wait);
		await canvas.findByText('rejected', { selector: '.finding-title .badge' }, wait);
		await expect(canvas.queryByRole('button', { name: 'Approve' })).toBeNull();
		await expect(canvas.queryByRole('button', { name: 'Reject' })).toBeNull();
	}
};

export const RegenerateDraft: Story = {
	...at('#rules/drafts/1'),
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		await canvas.findByRole('heading', { name: name(workloads[0]), level: 2 }, wait);
		await userEvent.click(await canvas.findByRole('button', { name: 'Regenerate' }, wait));
		await canvas.findByText('Draft #101', {}, wait);
		await canvas.findByText('awaiting review', { selector: '.finding-title .badge' }, wait);
		await expect(canvas.getByText('Manual request', { exact: true })).toBeVisible();
		const rules = within(canvas.getByRole('region', { name: 'Draft rules' }));
		await expect(rules.getAllByRole('article')).toHaveLength(2);
	}
};

export const RuleReviewDisabled: Story = {
	...at('#rules/drafts/2'),
	beforeEach: () => {
		backend.configure({ ruleReview: false });
		window.history.replaceState(null, '', '#rules/drafts/2');
	},
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		await userEvent.click(await canvas.findByRole('button', { name: 'Approve' }, wait));
		const dialog = within(
			await within(document.body).findByRole('dialog', { name: 'Approve rules' })
		);
		await userEvent.click(dialog.getByRole('button', { name: 'Approve selected' }));
		await dialog.findByText(/rule review is disabled on a non-loopback listener/, {}, wait);
	}
};

export const WorkloadInspector: Story = {
	...at('#graph'),
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		const target = name(workloads[0]);
		const [namespace] = target.split('/');
		await userEvent.click(
			await canvas.findByRole(
				'button',
				{ name: new RegExp(`^${target}\\s*${namespace}\\s*kubernetes/deployment`) },
				wait
			)
		);
		const details = within(await canvas.findByRole('complementary', { name: 'Selection details' }));
		const rules = within(await details.findByRole('region', { name: 'Detection rules' }, wait));
		await rules.findByRole('heading', { name: 'Detection rules · 3' }, wait);
		await userEvent.click(rules.getByRole('button', { name: 'Regenerate rules' }));
		await rules.findByText('Regenerating draft #101.', {}, wait);
		await rules.findByText(/· awaiting review$/, {}, wait);
		await userEvent.click(rules.getByRole('button', { name: 'Open draft' }));
		await canvas.findByRole('heading', { name: target, level: 2 }, wait);
	}
};

export const WorkloadInspectorAfterAbstention: Story = {
	...at('#graph'),
	parameters: {
		msw: withOverrides(
			http.get('/api/v1/rule-drafts', () =>
				HttpResponse.json({
					drafts: list(backend.ruleDrafts().drafts)
						.slice(0, 1)
						.map(draft => ({ ...draft, currentRevision: false }))
				})
			)
		)
	},
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		const target = name(workloads[0]);
		const [namespace] = target.split('/');
		await userEvent.click(
			await canvas.findByRole(
				'button',
				{ name: new RegExp(`^${target}\\s*${namespace}\\s*kubernetes/deployment`) },
				wait
			)
		);
		const details = within(await canvas.findByRole('complementary', { name: 'Selection details' }));
		await expect(details.getByText('No draft available', { exact: true })).toBeVisible();
		await expect(details.getByRole('button', { name: 'Start now' })).toBeEnabled();
		await expect(details.queryByRole('button', { name: 'Open draft' })).toBeNull();
	}
};

export const AuthorQueuedDraftNow: Story = {
	...at('#rules/drafts/5'),
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		await canvas.findByRole('heading', { name: name(workloads[4]), level: 2 }, wait);
		await canvas.findByText(/Waiting for the stabilization window/, {}, wait);
		await userEvent.click(canvas.getByRole('button', { name: 'Start now' }));
		await canvas.findByText('Draft queued for authoring.', {}, wait);
		await canvas.findByText('awaiting review', { selector: '.finding-title .badge' }, wait);
		await expect(canvas.getByRole('button', { name: 'Regenerate' })).toBeEnabled();
	}
};

export const RetryFailedDraft: Story = {
	...at('#rules/drafts/6'),
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		await canvas.findByRole('heading', { name: name(workloads[5]), level: 2 }, wait);
		await canvas.findByText('failed', { selector: '.finding-title .badge' }, wait);
		await canvas.findByText('Authoring stopped after repeated failures.', {}, wait);
		await canvas.findByText(/Authoring stopped after 8 attempts/, {}, wait);
		await userEvent.click(canvas.getByRole('button', { name: 'Retry now' }));
		await canvas.findByText('Draft #101', {}, wait);
		await canvas.findByText('awaiting review', { selector: '.finding-title .badge' }, wait);
	}
};

export const DeepLinkedDraftOutsideGlobalPage: Story = {
	beforeEach: () => {
		backend.configure({ authorMs: 200 });
		const originalDrafts = backend.ruleDrafts.bind(backend);
		const originalDraft = backend.ruleDraft.bind(backend);
		const target = originalDraft('1');
		const newer = Array.from({ length: 500 }, (_, index) => ({
			...target.draft,
			id: 501 - index
		}));
		backend.ruleDrafts = resourceId =>
			resourceId ? originalDrafts(resourceId) : { drafts: newer, truncated: true };
		backend.ruleDraft = id => {
			const numericID = Number(id);
			return numericID >= 2 && numericID <= 501
				? { ...target, draft: { ...target.draft, id: numericID } }
				: originalDraft(id);
		};
		window.history.replaceState(null, '', '#rules/drafts/1');
		return () => {
			backend.ruleDrafts = originalDrafts;
			backend.ruleDraft = originalDraft;
		};
	},
	play: async ({ canvasElement }) => {
		const canvas = within(canvasElement);
		await canvas.findByText('Draft #1', {}, wait);
		await canvas.findByRole('heading', { name: name(workloads[0]), level: 2 }, wait);
		await expect(canvasElement.querySelectorAll('.finding-row.active')).toHaveLength(0);
		await userEvent.click(canvas.getByRole('button', { name: 'Deactivate' }));
		await canvas.findByText('execution inactive', {}, wait);
		await expect(canvas.getByRole('button', { name: 'Reactivate' })).toBeEnabled();
	}
};
