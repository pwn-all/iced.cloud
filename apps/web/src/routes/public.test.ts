import { mount, tick, unmount } from 'svelte';
import { afterEach, expect, it, vi } from 'vitest';
import { page } from '$app/state';
import { MAX_HOST_PAKE_ATTEMPTS } from '@lib/webrtc/admissionGuards';
import Home from './+page.svelte';
import ErrorPage from './+error.svelte';
import Files from './file/+page.svelte';
import Links from './link/+page.svelte';
import Guide from './ai/+page.svelte';
import Security from './security/+page.svelte';
import Privacy from './privacy/+page.svelte';
import Terms from './terms/+page.svelte';

vi.mock('$app/state', () => ({ page: { url: new URL('https://mirror.test/ai') } }));
vi.mock('$app/navigation', () => ({ afterNavigate() {}, preloadCode: async () => {} }));
vi.mock('@lib/crypto/cryptoWorkerClient', () => ({
	loadAsyncCryptoEngine: async () => { throw new Error('Worker unavailable'); }
}));

let app: Record<string, unknown>;
afterEach(async () => {
	await unmount(app);
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

it('keeps both tools hidden until the visitor chooses one on the home page', async () => {
	app = mount(Home, { target: document.body });
	await tick();
	expect(document.querySelector('h1[aria-label="iced.cloud"]')).toBeTruthy();
	for (const type of ['file', 'url']) {
		expect(document.querySelector(`input[type=${type}]`)!.closest('[aria-hidden=true]')).toBeTruthy();
	}
});

it.each([[Files, 'file', 'url'], [Links, 'url', 'file']] as const)(
	'opens the selected workspace on a direct visit to %s', async (Page, active, other) => {
		app = mount(Page, { target: document.body });
		await tick();
		expect(document.querySelector(`input[type=${active}]`)!.closest('[inert], [aria-hidden=true]')).toBeNull();
		expect(document.querySelector(`input[type=${other}]`)).toBeNull();
		if (active === 'file') expect(document.querySelector('link[rel=preconnect]')?.getAttribute('href')).toBe('/');
	}
);

it.each([
	[404, null, 'Page not found', 'already melted away'],
	[503, { message: 'Maintenance in progress' }, 'Error 503', 'Maintenance in progress']
])('explains HTTP %i with a way home', (status, error, heading, detail) => {
	Object.assign(page, { status, error });
	app = mount(ErrorPage, { target: document.body });
	expect(document.querySelector('h1')?.textContent).toBe(heading);
	expect(document.querySelector('p')?.textContent).toContain(detail);
	expect(document.querySelector('a')?.getAttribute('href')).toBe('/');
});

it.each([[Privacy, 'Privacy Policy', '/account'], [Terms, 'Terms of Service', '/abuse']] as const)(
	'links from %s to the corresponding action', (Page, heading, href) => {
		app = mount(Page, { target: document.body });
		expect(document.querySelector('h1')?.textContent).toContain(heading);
		expect(document.querySelector(`a[href="${href}"]`)?.textContent).toBe(href);
	}
);

it('publishes the enforced handshake limit in the security guide', () => {
	app = mount(Security, { target: document.body });
	expect(document.body.textContent).toContain(`after ${MAX_HOST_PAKE_ATTEMPTS} failed or unfinished handshakes`);
});

it('copies mirror-specific URLs and the displayed command, confirming only the latest successful copy', async () => {
	vi.useFakeTimers();
	const writeText = vi.fn().mockRejectedValueOnce(new Error('Denied')).mockResolvedValue(undefined);
	vi.stubGlobal('navigator', { clipboard: { writeText } });
	app = mount(Guide, { target: document.body });
	const [short, full, example] = document.querySelectorAll('button');
	short.click();
	await vi.advanceTimersByTimeAsync(0);
	expect(short.textContent).toContain('Copy URL');
	short.click();
	await vi.advanceTimersByTimeAsync(0);
	expect(writeText).toHaveBeenLastCalledWith('https://mirror.test/llms.txt');
	expect(short.textContent).toContain('Copied');
	await vi.advanceTimersByTimeAsync(1000);
	full.click();
	await vi.advanceTimersByTimeAsync(0);
	expect(writeText).toHaveBeenLastCalledWith('https://mirror.test/llms-full.txt');
	await vi.advanceTimersByTimeAsync(1200);
	expect(full.textContent).toContain('Copied');
	expect(short.textContent).toContain('Copy URL');
	example.click();
	await vi.advanceTimersByTimeAsync(0);
	const command = document.querySelector('pre')!.textContent;
	expect(command).toContain('POST https://mirror.test/api/v1/links/preview');
	expect(command).toContain('Origin: https://mirror.test');
	expect(writeText).toHaveBeenLastCalledWith(command);
	expect(example.textContent).toContain('Copied');
	await vi.advanceTimersByTimeAsync(2200);
	expect(example.textContent).not.toContain('Copied');
});
