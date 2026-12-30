import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import Page from './+page.svelte';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const notFound = () => json({ error: { code: 'NOT_FOUND', message: 'Not found.' } }, 404);
const text = () => document.body.textContent!.replace(/\s+/g, ' ');

async function settle() {
	for (let i = 0; i < 3; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}

const setup = vi.fn();
let app: Record<string, unknown>;

async function open(status = json({ initialized: false })) {
	vi.stubGlobal('fetch', async (url: string, init: RequestInit) => (url.endsWith('/status') ? status : setup(url, init)));
	app = mount(Page, { target: document.body });
	await settle();
	for (const input of document.querySelectorAll<HTMLInputElement>('[autocomplete="new-password"]')) {
		input.value = 'Correct-Horse-42';
		input.dispatchEvent(new Event('input', { bubbles: true }));
	}
	await settle();
}

beforeEach(() => open());

afterEach(async () => {
	await unmount(app);
	setup.mockReset();
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

async function submit() {
	await tick();
	document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
	await settle();
}

it('says how to start again when the answer with the admin address was lost', async () => {
	setup.mockRejectedValueOnce(new TypeError('Failed to fetch'));
	await submit();
	expect(text()).toContain('The server did not answer');

	setup.mockResolvedValueOnce(notFound());
	await submit();
	expect(text()).toContain('admin_panel_config');
	expect(text()).not.toContain('Page not found');
});

it('looks like any missing page when somebody else finished the setup', async () => {
	setup.mockResolvedValueOnce(notFound());
	await submit();
	expect(text()).toContain('Page not found');
	expect(text()).not.toContain('admin_panel_config');
});

function fill(input: HTMLInputElement, value: string) {
	input.value = value;
	input.dispatchEvent(new Event('input', { bubbles: true }));
}

it('hides setup when configuration cannot be verified', async () => {
	await unmount(app);
	await open(json({}, 503));
	expect(text()).toContain('Page not found');
	expect(document.querySelector('form')).toBeNull();
});

it('requires a nonblank deployment token and sends only the trimmed value', async () => {
	await unmount(app);
	await open(json({ initialized: false, setup_token_required: true }));
	const token = document.querySelector<HTMLInputElement>('[autocomplete=off]')!;
	const button = document.querySelector('button')!;
	fill(token, '   ');
	await submit();
	expect(button.disabled).toBe(true);
	expect(text()).toContain('Enter the deployment setup token');
	expect(setup).not.toHaveBeenCalled();
	fill(token, '  deployment  ');
	await tick();
	expect(button.disabled).toBe(false);
	setup.mockResolvedValueOnce(json({ error: { code: 'DENIED', message: 'Token rejected' } }, 403));
	await submit();
	expect(text()).toContain('Token rejected');
	expect(setup).toHaveBeenCalledWith('/api/v1/admin/setup', expect.objectContaining({ method: 'POST' }));
	expect(JSON.parse(setup.mock.calls[0][1].body)).toEqual({
		setup_token: 'deployment', password: 'Correct-Horse-42', password_confirm: 'Correct-Horse-42'
	});
});

it('requires matching passwords with 12–128 code points, three character classes and no controls', async () => {
	const [password, confirm] = document.querySelectorAll<HTMLInputElement>('[autocomplete=new-password]');
	const button = document.querySelector('button')!;
	for (const bad of ['Ab12345678🧊', 'Ab1' + 'x'.repeat(126), 'alllowercase1', 'A123456789ab\t']) {
		fill(password, bad);
		fill(confirm, bad);
		await submit();
		expect(button.disabled).toBe(true);
		expect(text()).toContain('Password must be');
	}
	fill(password, 'Ab1234567890');
	await submit();
	expect(text()).toContain('confirmation does not match');
	expect(setup).not.toHaveBeenCalled();
	fill(confirm, password.value);
	await tick();
	expect(button.disabled).toBe(false);
});

it.each([true, false])('keeps the one-time address readable with clipboard permission %s', async (allowed) => {
	const writeText = vi.fn(async () => { if (!allowed) throw new Error('Denied'); });
	vi.stubGlobal('navigator', { clipboard: { writeText } });
	const path = '/' + 'a'.repeat(32) + '/admin';
	setup.mockResolvedValueOnce(json({ admin_path: path }));
	await submit();
	expect(document.querySelector('form')).toBeNull();
	expect(document.querySelector('a')?.href).toBe(location.origin + path);
	vi.useFakeTimers();
	document.querySelector('button')!.click();
	await vi.advanceTimersByTimeAsync(0);
	expect(writeText).toHaveBeenCalledWith(location.origin + path);
	expect(text()).toContain(allowed ? 'Copied URL' : 'Copy the admin URL manually');
	expect(text()).toContain(location.origin + path);
	await vi.advanceTimersByTimeAsync(2500);
	expect(text()).toContain('Copy Secret URL');
});
