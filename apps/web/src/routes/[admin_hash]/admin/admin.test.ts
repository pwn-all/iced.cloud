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

const refusal = (status: number, message = 'Permission denied') =>
	Response.json({ error: { code: 'DENIED', message } }, { status });
const settings = {
	create_link_pow_enabled: true, create_link_pow_difficulty: 12,
	abuse_report_pow_enabled: true, abuse_report_pow_difficulty: 18,
	resolve_link_pow_difficulty: 20, anonymous_link_lifetime_days: 7, registered_link_lifetime_days: 60
};

async function fill(field: HTMLInputElement | HTMLSelectElement, value: string) {
	field.value = value;
	field.dispatchEvent(new Event(field instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true }));
	await settle();
}
function expectMutation(index: number, path: string, method: string, body?: unknown) {
	const [url, init] = request.mock.calls[index];
	expect(url).toBe(base + path);
	expect(init.method).toBe(method);
	expect(init.headers['X-CSRF-Token']).toBe(session.csrf_token);
	if (body) expect(JSON.parse(init.body)).toEqual(body);
}

it.each(['0'.repeat(32), 'a'.repeat(31), 'a'.repeat(33)])('does not contact the server for invalid panel path %s', async (hash) => {
	params.admin_hash = hash;
	await open();
	expect(text()).toContain('Page not found');
	expect(request).not.toHaveBeenCalled();
});

it('hides the panel when the server no longer recognizes the path during login', async () => {
	reply(refusal(401), refusal(404));
	await open();
	await fill(document.querySelector('input')!, 'password');
	await click('Sign In');
	expect(text()).toContain('Page not found');
	expect(document.querySelector('input')).toBeNull();
});

it('keeps moderation data behind sign-in and warns about incomplete revocation on logout', async () => {
	reply(refusal(401), refusal(429, 'Slow down'), session, queue, settings, { logged_out: true, server_revoked: false });
	await open();
	expect(button('Sign In')?.disabled).toBe(true);
	await fill(document.querySelector('input')!, ' secret with spaces ');
	await click('Sign In');
	expect(text()).toContain('Slow down');
	expect(request).toHaveBeenCalledTimes(2);
	expect(text()).not.toContain('Abuse Reports Console');
	await click('Sign In');
	expect(request.mock.calls[2][0]).toBe(base + '/login');
	expect(request.mock.calls[2][1].method).toBe('POST');
	expect(JSON.parse(request.mock.calls[2][1].body)).toEqual({ password: ' secret with spaces ' });
	expect(text()).toContain('1 resource · 2 reports');
	expect(text()).toContain('/l#ahJ2bG3');
	expect(text()).toContain('Verdict: suspicious');
	await click('Sign Out');
	expectMutation(5, '/logout', 'POST');
	expect(text()).toContain('session revocation could not be confirmed');
	expect(document.querySelector('input')?.value).toBe('');
	expect(text()).not.toContain('ahJ2bG3');
});

it('prevents saving defaults after a failed settings load and validates lifetime limits before PUT', async () => {
	const saved = { ...settings, create_link_pow_enabled: false, resolve_link_pow_difficulty: 22,
		anonymous_link_lifetime_days: 1, registered_link_lifetime_days: 3650 };
	reply(session, queue, refusal(503, 'Settings unavailable'), settings, refusal(403), saved);
	await open();
	await click('PoW & Lifetime');
	expect(text()).toContain('Settings unavailable');
	expect(button('Save Live Settings')?.disabled).toBe(true);
	await click('Retry');
	expect(text()).not.toContain('Settings unavailable');
	expect(text()).toContain('12 bits (~5 ms)');
	expect(text()).toContain('18 bits (~450 ms)');
	expect(text()).toContain('20 bits (~1.8 s)');
	const [anon, registered] = document.querySelectorAll<HTMLInputElement>('input[type=number]');
	expect([anon.value, registered.value]).toEqual(['7', '60']);
	const ranges = document.querySelectorAll<HTMLInputElement>('input[type=range]');
	document.querySelector<HTMLInputElement>('[role=switch]')!.click();
	await fill(ranges[2], '22');
	expect(ranges[0].disabled).toBe(true);
	expect(text()).toContain('22 bits (~5+ s)');
	for (const [a, r] of [['0', '1'], ['1', '3651'], ['1.5', '20']]) {
		await fill(anon, a);
		await fill(registered, r);
		await click('Save Live Settings');
		expect(text()).toContain('whole number between 1 and 3650');
	}
	expect(request).toHaveBeenCalledTimes(4);
	await fill(anon, '1');
	await fill(registered, '3650');
	await click('Save Live Settings');
	expect(text()).toContain('Permission denied');
	expect(text()).not.toContain('settings applied');
	await click('Save Live Settings');
	expectMutation(5, '/settings/pow', 'PUT', saved);
	expect(text()).toContain('settings applied immediately');
	expect(text()).not.toContain('Permission denied');
});

it('clears the queue and runtime controls on expiry while saving', async () => {
	reply(session, queue, settings, refusal(401));
	await open();
	await click('PoW & Lifetime');
	await click('Save Live Settings');
	expect(text()).toContain('Session expired');
	expect(button('Sign In')).toBeDefined();
	expect(button('Save Live Settings')).toBeUndefined();
	expect(text()).not.toContain('ahJ2bG3');
});

it('validates filters, sends the selected values immediately and resets pagination and search', async () => {
	const page = { ...queue, total: 51 };
	reply(session, page, settings, page, page, page, page, page, page, page, { ...queue, groups: [], total: 0 });
	await open();
	const [id, search] = document.querySelectorAll('input');
	await fill(id, '0abcdef');
	await click('Apply Filters');
	expect(text()).toContain('exact 7-character Base58 ID');
	await fill(id, 'ahJ2bG3');
	await fill(search, 'a'.repeat(65));
	await click('Apply Filters');
	expect(text()).toContain('64 characters or fewer');
	expect(request).toHaveBeenCalledTimes(3);
	await fill(search, '  a & b  ');
	const [status, category, type, limit] = document.querySelectorAll('select');
	const query = () => Object.fromEntries(new URL(request.mock.calls.at(-1)![0], location.origin).searchParams);
	await fill(status, 'reviewing');
	expect(query().status).toBe('reviewing');
	await fill(category, 'malware');
	expect(query().category).toBe('malware');
	await fill(type, 'link');
	expect(query().resource_type).toBe('link');
	await fill(limit, '50');
	expect(query()).toEqual({ status: 'reviewing', category: 'malware', resource_type: 'link',
		resource_id: 'ahJ2bG3', q: 'a & b', limit: '50', offset: '0' });
	expect(button('Previous')?.disabled).toBe(true);
	await click('Next');
	expect(query().offset).toBe('50');
	expect(text()).toContain('Showing 51–51 of 51 resources');
	expect(button('Next')?.disabled).toBe(true);
	await click('Previous');
	expect(query().offset).toBe('0');
	await click('Next');
	await click('Reset');
	expect(query()).toEqual({ status: 'open', category: 'all', resource_type: 'all', limit: '50', offset: '0' });
	expect(text()).toContain('No reported resources match');
});

it('keeps the most recent status filter when an older response arrives late', async () => {
	reply(session, queue, settings);
	await open();
	let finish!: (response: Response) => void;
	request.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }));
	reply({ ...queue, groups: [{ ...group, resource_type: 'room', group_status: 'dismissed',
		resource_id: 'p4Xn8Ws', link_status: null, open_reports: 0 }] });
	const quick = (label: string) => [...document.querySelectorAll<HTMLButtonElement>('[role=group] button')]
		.find((b) => b.textContent!.includes(label))!;
	quick('Actioned').click();
	await tick();
	quick('Dismissed').click();
	await settle();
	expect(request.mock.calls[3][0]).toContain('status=actioned');
	expect(request.mock.calls[4][0]).toContain('status=dismissed');
	finish(Response.json(queue));
	await settle();
	expect(text()).toContain('/f#p4Xn8Ws');
	expect(text()).not.toContain('/l#ahJ2bG3');
	expect(button('Block Link')).toBeUndefined();
	expect(button('Delete Link')).toBeUndefined();
	expect(button('Reopen')).toBeDefined();
});

const expand = 'Expand full details & all 2 reports';
const groupNote = () => document.querySelector<HTMLInputElement>('[placeholder^="Optional moderation"]')!;
const reportNote = () => document.querySelector<HTMLInputElement>('[placeholder^="Note for this report"]')!;

it('preserves a dirty resource note across refresh and sends it only with the intended moderation action', async () => {
	const blocked = { ...group, link_status: 'blocked_malicious', open_reports: 0, group_status: 'actioned',
		latest_moderator_notes: 'Recorded decision' };
	reply(session, queue, settings, queue, refusal(403), { resource_id: group.resource_id, updated_reports: 2 },
		{ ...queue, groups: [blocked] });
	await open();
	expect(groupNote().value).toBe('Initial note');
	await fill(groupNote(), 'x'.repeat(501));
	await click('Block Link');
	expect(text()).toContain('Moderator notes must be 500 characters or fewer');
	expect(request).toHaveBeenCalledTimes(3);
	const note = 'x'.repeat(500);
	await fill(groupNote(), note);
	await click('Refresh');
	expect(groupNote().value).toBe(note);
	await click('Block Link');
	expect(text()).toContain('Permission denied');
	expect(groupNote().value).toBe(note);
	expect(button('Block Link')?.disabled).toBe(false);
	await click('Block Link');
	expectMutation(5, resource + '/moderate', 'POST', { action: 'block_link', moderator_notes: note });
	expect(text()).toContain('Blocked #ahJ2bG3 and marked 2 report(s) actioned.');
	expect(text()).toContain('Link: Blocked (Malicious)');
	expect(button('Block Link')).toBeUndefined();
	expect(groupNote().value).toBe('Recorded decision');
});

it('requires confirmation to delete a link and refreshes the open report drawer after moderation', async () => {
	reply(session, queue, settings, reports, { resource_id: group.resource_id, updated_reports: 2 },
		{ ...queue, groups: [{ ...group, link_status: null }] },
		{ ...reports, reports: [{ ...report, details: 'Reviewed details', status: 'actioned' }] });
	await open();
	await click(expand);
	await click('Delete Link');
	await click('Cancel');
	expect(button('Confirm Delete Link')).toBeUndefined();
	await click('Delete Link');
	expect(request).toHaveBeenCalledTimes(4);
	await click('Confirm Delete Link');
	expectMutation(4, resource + '/moderate', 'POST', { action: 'delete_link', moderator_notes: 'Initial note' });
	expect(text()).toContain('Deleted link #ahJ2bG3');
	expect(text()).toContain('Link: deleted / expired');
	expect(text()).toContain('Reviewed details');
	expect(button('Delete Link')).toBeUndefined();
});

it('deletes only reports after confirmation and returns from a now-empty last page', async () => {
	const paged = { ...queue, total: 26 };
	reply(session, paged, settings, paged, refusal(403), { deleted_count: 2 },
		{ ...queue, groups: [{ ...group, resource_id: 'p4Xn8Ws' }] });
	await open();
	await click('Next');
	await click('Delete All Reports');
	await click('Cancel');
	expect(button('Confirm Delete All (2)')).toBeUndefined();
	await click('Delete All Reports');
	expect(request).toHaveBeenCalledTimes(4);
	await click('Confirm Delete All (2)');
	expect(text()).toContain('Permission denied');
	expect(text()).toContain('/l#ahJ2bG3');
	await click('Confirm Delete All (2)');
	expectMutation(5, resource + '/reports', 'DELETE');
	expect(request.mock.calls[6][0]).toContain('offset=0');
	expect(text()).toContain('Deleted 2 abuse report(s) for #ahJ2bG3');
	expect(text()).toContain('/l#p4Xn8Ws');
	expect(text()).not.toContain('/l#ahJ2bG3');
});

it('loads more reports without losing edits and saves only the edited report', async () => {
	const second = { ...report, id: 'other-id', details: '<b>second</b>' };
	const saved = { ...report, status: 'reviewing', moderator_notes: 'Accepted note' };
	reply(session, queue, settings, { ...reports, total: 2 }, { reports: [second], total: 2 },
		refusal(403), saved, queue, { reports: [saved, second], total: 2 });
	await open();
	await click(expand);
	expect(request.mock.calls[3][0]).toBe(base + resource + '/reports?limit=20&offset=0');
	expect(reportNote().value).toBe('Initial draft');
	await fill([...document.querySelectorAll('select')].at(-1)!, 'reviewing');
	await fill(reportNote(), 'checking evidence');
	await click('Load more (1 remaining)');
	expect(request.mock.calls[4][0]).toBe(base + resource + '/reports?limit=20&offset=1');
	expect(text()).toContain('First reporter');
	expect(text()).toContain('<b>second</b>');
	expect(document.querySelector('b')).toBeNull();
	expect(reportNote().value).toBe('checking evidence');
	await fill(reportNote(), 'a'.repeat(501));
	await click('Save');
	expect(text()).toContain('Moderator notes must be 500 characters or fewer');
	expect(request).toHaveBeenCalledTimes(5);
	await fill(reportNote(), 'checking evidence');
	await click('Save');
	expect(text()).toContain('Permission denied');
	expect(reportNote().value).toBe('checking evidence');
	await click('Save');
	expectMutation(6, '/abuse/' + report.id, 'PATCH', { status: 'reviewing', moderator_notes: 'checking evidence' });
	expect(text()).toContain('Saved report #12345678');
	expect(reportNote().value).toBe('Accepted note');
	await click('Collapse (2)');
	expect(text()).not.toContain('First reporter');
});

it('shows a drawer failure in place and clears the console when reopening with an expired session', async () => {
	reply(session, queue, settings, refusal(503, 'Reports unavailable'), refusal(401));
	await open();
	await click(expand);
	expect(text()).toContain('Reports unavailable');
	expect(text()).toContain('Unexpected redirect');
	await click('Collapse (2)');
	expect(text()).not.toContain('Reports unavailable');
	await click(expand);
	expect(text()).toContain('Session expired');
	expect(text()).not.toContain('Unexpected redirect');
	expect(button('Sign In')).toBeDefined();
});

it.each([
	['Reviewing', 'mark_reviewing'], ['Dismiss All', 'dismiss_all'], ['Reopen', 'reopen_all']
])('requires a new login after session expiry on %s', async (label, action) => {
	const entry = { ...group, open_reports: label === 'Reopen' ? 0 : 2 };
	reply(session, { ...queue, groups: [entry] }, settings, refusal(401));
	await open();
	await click(label);
	expectMutation(3, resource + '/moderate', 'POST', { action, moderator_notes: 'Initial note' });
	expect(text()).toContain('Session expired');
	expect(text()).not.toContain('ahJ2bG3');
	expect(button('Sign In')).toBeDefined();
});

it.each([[1, 1, '1 resource · 1 report'], [3, 7, '3 resources · 7 reports']] as const)(
	'shows overall totals for %i resources and %i reports independently of filtered results', async (total, raw, expected) => {
		reply(session, { ...queue, groups: [], total: 0, counts: { ...queue.counts, total, total_raw_reports: raw } }, settings);
		await open();
		expect(text()).toContain('Grouped by URL / Room (' + expected + ')');
		expect(text()).toContain('0 matching resources');
	}
);
