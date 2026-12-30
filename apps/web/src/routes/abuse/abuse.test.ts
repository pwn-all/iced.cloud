import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import Page from './+page.svelte';

const { solve } = vi.hoisted(() => ({ solve: vi.fn() }));
vi.mock('@lib/powClient', () => ({ generateClientSession: () => 'session', solvePowInWorker: solve }));

const request = vi.fn();
let app: Record<string, unknown>;
const text = () => document.body.textContent!.replace(/\s+/g, ' ');
const button = () => document.querySelector('button')!;
async function fill(selector: 'input' | 'textarea' | 'select', value: string) {
	const field = document.querySelector(selector)!;
	field.value = value;
	field.dispatchEvent(new Event(selector === 'select' ? 'change' : 'input', { bubbles: true }));
	await tick();
}
async function submit() {
	document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
	await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}

beforeEach(() => {
	vi.stubGlobal('fetch', request);
	app = mount(Page, { target: document.body });
});
afterEach(async () => {
	await unmount(app);
	vi.unstubAllGlobals();
	vi.resetAllMocks();
});

it('rejects foreign, malformed, wrong-path and non-Base58 links before requesting a challenge', async () => {
	for (const bad of ['https://elsewhere.test/l#ahJ2bG3', 'https://[', location.origin + '/other#ahJ2bG3',
		location.origin + '/l#0000000', '/f#short', 'abcdefgh']) {
		await fill('input', bad);
		expect(document.querySelector('input')?.getAttribute('aria-invalid')).toBe('true');
		expect(button().disabled).toBe(true);
		expect(text()).toContain(location.origin + '/l#ahJ2bG3');
		await submit();
		expect(text()).toContain('Paste a link of the server');
	}
	expect(request).not.toHaveBeenCalled();
});

it('enforces input and details limits before submitting', async () => {
	await fill('input', 'ahJ2bG3!' + 'a'.repeat(2041));
	await submit();
	expect(text()).toContain('2048 characters or fewer');
	await fill('input', 'ahJ2bG3!' + 'a'.repeat(2040));
	expect(button().disabled).toBe(false);
	await fill('textarea', 'd'.repeat(501));
	await submit();
	expect(text()).toContain('500 characters or fewer');
	expect(request).not.toHaveBeenCalled();
});

it.each([
	[location.origin + '/f#ahJ2bG3!secret', 'room', 'File Room'],
	['/l?via=chat#ahJ2bG3!secret', 'link', 'Short Link'],
	[' #ahJ2bG3!secret ', null, 'Resource']
])('reports %s without forwarding the private key and leaves bare IDs untyped', async (value, type, label) => {
	request.mockResolvedValueOnce(Response.json({ required: false }))
		.mockResolvedValueOnce(Response.json({ reference: 'R-771' }));
	await fill('input', value!);
	expect(text()).toContain(label + ' #ahJ2bG3');
	await fill('select', 'malware');
	const details = 'x'.repeat(500);
	await fill('textarea', details);
	button().click();
	await tick();
	expect(button().disabled).toBe(true);
	await vi.waitFor(() => expect(text()).toContain('R-771'));
	expect(document.querySelector('form')).toBeNull();
	expect(solve).not.toHaveBeenCalled();
	expect(request.mock.calls.map(([url, init]) => [url, init.method, JSON.parse(init.body)])).toEqual([
		['/api/v1/abuse/challenge', 'POST', { resource_id: 'ahJ2bG3', client_session: 'session' }],
		['/api/v1/abuse/report', 'POST', {
			resource_id: 'ahJ2bG3', resource_type: type, client_session: 'session', category: 'malware', details
		}]
	]);
});

it('stops on proof failure and preserves the report when a retry is rate limited', async () => {
	const challenge = { required: true, challenge: { id: 'proof' } };
	request.mockResolvedValueOnce(Response.json(challenge)).mockResolvedValueOnce(Response.json(challenge))
		.mockResolvedValueOnce(Response.json({ error: { code: 'LIMIT', message: 'Try later' } }, { status: 429 }));
	solve.mockRejectedValueOnce(new Error('Verification timed out')).mockResolvedValueOnce({ nonce: 42 });
	await fill('input', '/f#ahJ2bG3');
	await fill('textarea', 'Suspicious attachment');
	await submit();
	expect(text()).toContain('Verification timed out');
	expect(request).toHaveBeenCalledTimes(1);
	expect(button().disabled).toBe(false);
	await submit();
	expect(solve).toHaveBeenCalledWith(challenge.challenge);
	expect(JSON.parse(request.mock.calls[2][1].body)).toMatchObject({ resource_type: 'room', pow: { nonce: 42 } });
	expect(text()).toContain('Try later');
	expect(text()).not.toContain('Verification timed out');
	expect(document.querySelector('textarea')?.value).toBe('Suspicious attachment');
});
