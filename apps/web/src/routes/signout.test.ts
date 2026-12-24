import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import AccountPage from './account/+page.svelte';
import AdminPage from './[admin_hash]/admin/+page.svelte';

vi.mock('$app/state', () => ({ page: { params: { admin_hash: 'a'.repeat(32) } } }));

type Reply = { status: number; body: unknown } | 'offline';
let logout: Reply;
let app: Record<string, unknown>;

async function settle() {
	for (let i = 0; i < 5; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}
const text = () => document.body.textContent!.replace(/\s+/g, ' ');
const signOut = () => [...document.querySelectorAll('button')].find((b) => b.textContent!.includes('Sign Out'));

beforeEach(() => {
	vi.stubGlobal('confirm', () => true);
	vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
		if (url.endsWith('/logout') || init.method === 'DELETE') {
			if (logout === 'offline') throw new TypeError('Failed to fetch');
			return new Response(JSON.stringify(logout.body), { status: logout.status });
		}
		if (url.endsWith('/me')) {
			return new Response(JSON.stringify({ csrf_token: 'csrf', handle: 'fox', passkeys: [] }));
		}
		return new Response('{}', { status: 503 });
	});
});
afterEach(async () => {
	await unmount(app);
	vi.unstubAllGlobals();
});

it.each([
	['admin', AdminPage, 'offline'],
	['admin', AdminPage, { status: 503, body: {} }],
	['account', AccountPage, 'offline']
] as const)('does not claim that the %s was signed out when the server did not confirm it', async (_name, Page, reply) => {
	logout = reply;
	app = mount(Page, { target: document.body });
	await settle();
	signOut()!.click();
	await settle();
	expect(text()).toContain('you may still be signed in');
	expect(signOut()).toBeDefined();
	// The next attempt works.
	logout = { status: 200, body: { logged_out: true, server_revoked: true } };
	signOut()!.click();
	await settle();
	expect(text()).not.toContain('you may still be signed in');
	expect(signOut()).toBeUndefined();
});

it('treats an expired admin session as signed out', async () => {
	logout = { status: 401, body: {} };
	app = mount(AdminPage, { target: document.body });
	await settle();
	signOut()!.click();
	await settle();
	expect(text()).toContain('Admin Sign In');
	expect(text()).not.toContain('still be signed in');
});
