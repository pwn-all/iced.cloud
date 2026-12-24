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

beforeEach(async () => {
	vi.stubGlobal('fetch', async (url: string) => (url.endsWith('/status') ? json({ initialized: false }) : setup()));
	app = mount(Page, { target: document.body });
	await settle();
	for (const input of document.querySelectorAll<HTMLInputElement>('[autocomplete="new-password"]')) {
		input.value = 'Correct-Horse-42';
		input.dispatchEvent(new Event('input', { bubbles: true }));
	}
	await settle();
});

afterEach(async () => {
	await unmount(app);
	setup.mockReset();
	vi.unstubAllGlobals();
});

async function submit() {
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
