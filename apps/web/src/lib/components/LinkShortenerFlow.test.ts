import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import LinkShortenerFlow from './LinkShortenerFlow.svelte';

let requests: Array<{ body: { url: string }; reply: (body: unknown) => Promise<void> }> = [];
let app: Record<string, unknown>;

async function settle() {
	for (let i = 0; i < 3; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}
const text = () => document.body.textContent!.replace(/\s+/g, ' ');
async function type(url: string) {
	const field = document.querySelector<HTMLInputElement>('input[type=url]')!;
	field.value = url;
	field.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
}
async function submit() {
	document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
	await settle();
}
const preview = (cleaned_url: string) =>
	({ cleaned_url, removed_tracking_params: [], is_http: false, warnings: [], has_sensitive_params: false });

beforeEach(() => {
	requests = [];
	Element.prototype.animate ??= vi.fn(() => ({ cancel() {}, finished: Promise.resolve() })) as never;
	vi.stubGlobal('fetch', (_url: string, init: RequestInit) => new Promise<Response>((resolve) => {
		requests.push({
			body: JSON.parse(String(init.body)),
			reply: async (body) => {
				resolve(new Response(JSON.stringify(body)));
				await settle();
			}
		});
	}));
	app = mount(LinkShortenerFlow, { target: document.body, props: { onBack: () => {} } });
});

afterEach(async () => {
	await unmount(app);
	vi.unstubAllGlobals();
});

it('shows no preview of an address that was edited while it was checked', async () => {
	await type('https://a.example/');
	await submit();
	await type('https://b.example/');
	await requests[0].reply(preview('https://a.example/'));
	expect(text()).not.toContain('a.example');
	expect(document.querySelector('input[type=url]')).not.toBeNull();

	await submit();
	await requests[1].reply(preview('https://b.example/'));
	expect(requests[1].body.url).toBe('https://b.example/');
	expect(text()).toContain('Cleaned destination URL https://b.example/');
});
