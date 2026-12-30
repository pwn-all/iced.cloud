import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import Page from './+page.svelte';

const { params } = vi.hoisted(() => ({ params: { admin_hash: 'a'.repeat(32) } }));
vi.mock('$app/state', () => ({ page: { params } }));

const base = '/api/v1/admin/' + params.admin_hash;
const resource = '/abuse/resources/link/ahJ2bG3';
const session = { csrf_token: 'admin-token' };
const group = {
	resource_id: 'ahJ2bG3', resource_type: 'link', group_status: 'open', total_reports: 2,
	open_reports: 2, reviewing_reports: 0, unique_reporters: 2, categories: ['spam', 'malware'],
	details_preview: 'Unexpected redirect', details_truncated: true, latest_moderator_notes: 'Initial note',
	last_report_at: '2026-01-02T03:04:05Z', link_status: 'active', link_reputation_verdict: 'suspicious'
};
const report = {
	id: '12345678-4321-4321-4321-123456789012', details: 'First reporter', status: 'open',
	category: 'spam', moderator_notes: 'Initial draft', created_at: group.last_report_at
};
const queue = {
	groups: [group], total: 1,
	counts: { open: 1, reviewing: 0, dismissed: 0, actioned: 0, total: 1, total_raw_reports: 2 }
};
const reports = { reports: [report], total: 1 };
const request = vi.fn();
let app: Record<string, unknown>;
const text = () => document.body.textContent!.replace(/\s+/g, ' ');
const button = (label: string) => [...document.querySelectorAll('button')]
	.find((b) => (b.ariaLabel ?? b.textContent!.trim()) === label);

async function settle() {
	await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}
async function open() {
	app = mount(Page, { target: document.body });
	await settle();
}
async function click(label: string) {
	const target = button(label);
	expect(target, label).toBeDefined();
	target!.click();
	await settle();
}
function reply(...bodies: unknown[]) {
	for (const body of bodies) request.mockResolvedValueOnce(body instanceof Response ? body : Response.json(body));
}

beforeEach(() => {
	params.admin_hash = 'a'.repeat(32);
	vi.stubGlobal('fetch', request);
});
afterEach(async () => {
	await unmount(app);
	request.mockReset();
	vi.unstubAllGlobals();
});

it('names the delete control by report so a screen reader user can select the right one', async () => {
	const other = { ...report, id: '87654321-4321-4321-4321-123456789012', details: 'Second reporter' };
	reply(session, queue, {}, { reports: [report, other], total: 2 });
	await open();
	await click('Expand full details & all 2 reports');
	expect(button('Delete report #12345678')).toBeDefined();
	await click('Delete report #87654321');
	expect(request).toHaveBeenCalledTimes(4);
	await click('Cancel');
	expect(button('Confirm')).toBeUndefined();
	await click('Delete report #87654321');
	reply({ deleted: true }, queue, reports);
	await click('Confirm');
	expect(request).toHaveBeenNthCalledWith(5, base + '/abuse/' + other.id, expect.objectContaining({
		method: 'DELETE', headers: { 'X-CSRF-Token': session.csrf_token }
	}));
	expect(text()).toContain('Deleted report #87654321');
	expect(text()).toContain('First reporter');
	expect(text()).not.toContain('Second reporter');
});
