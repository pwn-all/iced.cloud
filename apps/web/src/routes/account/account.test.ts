import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import Page from './+page.svelte';

const request = vi.fn();
const get = vi.fn();
let app: Record<string, unknown>;
const text = () => document.body.textContent!.replace(/\s+/g, ' ');
const button = (label: string) => [...document.querySelectorAll('button')].find((b) => b.textContent!.includes(label))!;
const me = { handle: 'fox', csrf_token: 'account-token', passkey_count: 2, max_link_lifetime_days: 31 };
const start = { state_id: 'state', public_key: { publicKey: {
	challenge: '-_8', allowCredentials: [{ id: 'AQI', type: 'public-key' }], timeout: 50000
} } };
const refused = () => Response.json({ error: { code: 'DENIED', message: 'Please sign in again' } }, { status: 401 });

async function settle() {
	await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}

beforeEach(async () => {
	vi.stubGlobal('PublicKeyCredential', class {});
	vi.stubGlobal('navigator', { credentials: { get } });
	vi.stubGlobal('fetch', request.mockResolvedValueOnce(refused()));
	app = mount(Page, { target: document.body });
	await settle();
});

afterEach(async () => {
	await unmount(app);
	vi.unstubAllGlobals();
	vi.resetAllMocks();
});

async function handle(value: string) {
	const input = document.querySelector('input')!;
	input.value = value;
	input.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
}

it('keeps registration paused and explains missing passkey support before requesting a challenge', async () => {
	expect(text()).toContain('Registration paused');
	expect(text()).not.toContain('Create Passkey Account');
	vi.stubGlobal('PublicKeyCredential', undefined);
	await handle(' ab ');
	expect(button('Sign in').disabled).toBe(true);
	await handle('fox');
	button('Sign in').click();
	await tick();
	expect(text()).toContain('not supported in this browser');
	expect(request).toHaveBeenCalledTimes(1);
});

it('does not finish a cancelled sign-in and lets the user retry a refused challenge', async () => {
	await handle('fox');
	request.mockResolvedValueOnce(Response.json(start)).mockResolvedValueOnce(refused());
	get.mockResolvedValueOnce(null);
	button('Sign in').click();
	await settle();
	expect(text()).toContain('sign-in cancelled');
	expect(request).toHaveBeenCalledTimes(2);
	button('Sign in').click();
	await settle();
	expect(text()).toContain('Please sign in again');
	expect(text()).not.toContain('cancelled');
	expect(get).toHaveBeenCalledTimes(1);
});

it('passes binary options to WebAuthn, posts a base64url assertion and loads the signed-in profile', async () => {
	await handle(' fox ');
	request.mockResolvedValueOnce(Response.json(start)).mockResolvedValueOnce(Response.json({}))
		.mockResolvedValueOnce(Response.json(me));
	const bytes = (...values: number[]) => new Uint8Array(values).buffer;
	get.mockResolvedValueOnce({
		id: 'AQI', type: 'public-key', rawId: bytes(1, 2),
		response: { authenticatorData: bytes(3), clientDataJSON: bytes(4), signature: bytes(251, 255), userHandle: null }
	});
	button('Sign in').click();
	await settle();
	expect(request.mock.calls[1][0]).toBe('/api/v1/accounts/login/start');
	expect(request.mock.calls[1][1].method).toBe('POST');
	expect(JSON.parse(request.mock.calls[1][1].body)).toEqual({ handle: 'fox' });
	expect(get.mock.calls[0][0]).toStrictEqual({ publicKey: {
		challenge: bytes(251, 255), allowCredentials: [{ id: bytes(1, 2), type: 'public-key' }], timeout: 50000
	} });
	expect(request.mock.calls[2][0]).toBe('/api/v1/accounts/login/finish');
	expect(request.mock.calls[2][1].method).toBe('POST');
	expect(JSON.parse(request.mock.calls[2][1].body)).toEqual({
		state_id: 'state', credential: {
			id: 'AQI', rawId: 'AQI', type: 'public-key',
			response: { authenticatorData: 'Aw', clientDataJSON: 'BA', signature: '-_8', userHandle: null }
		}
	});
	expect(request.mock.calls[3][0]).toBe('/api/v1/accounts/me');
	expect(text()).toContain('@fox');
	expect(text()).toContain('2 passkeys');
	expect(text()).toContain('31 days');
	expect(document.querySelector('a')?.getAttribute('href')).toBe('/account/links');
});

it('keeps the profile on cancellation or refused deletion, then removes it after confirmation', async () => {
	await unmount(app);
	request.mockReset().mockResolvedValueOnce(Response.json(me)).mockResolvedValueOnce(refused())
		.mockResolvedValueOnce(Response.json({}));
	vi.stubGlobal('confirm', vi.fn().mockReturnValueOnce(false).mockReturnValue(true));
	app = mount(Page, { target: document.body });
	await settle();
	button('Delete Account').click();
	expect(request).toHaveBeenCalledTimes(1);
	button('Delete Account').click();
	await settle();
	expect(text()).toContain('Please sign in again');
	expect(text()).toContain('@fox');
	button('Delete Account').click();
	await settle();
	expect(request).toHaveBeenLastCalledWith('/api/v1/accounts/me', expect.objectContaining({
		method: 'DELETE', headers: { 'X-CSRF-Token': 'account-token' }
	}));
	expect(text()).toContain('Account permanently deleted');
	expect(text()).not.toContain('@fox');
	expect(text()).not.toContain('Please sign in again');
});
