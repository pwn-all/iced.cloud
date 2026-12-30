import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import HomeWorkspace from './HomeWorkspace.svelte';

const navigation = vi.hoisted(() => ({ afterNavigate: vi.fn(), pushState: vi.fn() }));
vi.mock('$app/navigation', () => ({ ...navigation, preloadCode: async () => {} }));
vi.mock('@lib/crypto/cryptoWorkerClient', () => ({ loadAsyncCryptoEngine: async () => ({}) }));

let app: Record<string, unknown>;
const slider = () => document.querySelector<HTMLButtonElement>('[role=slider]')!;
const button = (label: string) => document.querySelector<HTMLButtonElement>(`[aria-label="${label}"]`)!;
const escape = () => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', cancelable: true }));

beforeEach(async () => {
	vi.useFakeTimers();
	vi.stubGlobal('matchMedia', () => ({ matches: false }));
	Element.prototype.animate ??= vi.fn(() => ({ cancel() {}, finished: Promise.resolve() })) as never;
	navigation.pushState.mockReset().mockImplementation((path, state) => history.pushState(state, '', path));
	history.replaceState(null, '', '/');
	app = mount(HomeWorkspace, { target: document.body });
	await tick();
	// The track is centred at x=186 with 100 pixels of travel on either side.
	vi.spyOn(slider(), 'getBoundingClientRect').mockReturnValue(new DOMRect(166, 0, 40, 40));
	vi.spyOn(document.querySelector('[role=group]')!, 'getBoundingClientRect')
		.mockReturnValue(new DOMRect(0, 0, 372, 40));
});
afterEach(async () => {
	await unmount(app);
	vi.useRealTimers();
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

async function pointer(type: string, delta: number, pointerId = 1) {
	const target = type === 'pointerdown' ? slider() : window;
	// Grab 10px off centre so a small drag cannot accidentally commit.
	target.dispatchEvent(new PointerEvent(type, { pointerId, clientX: 196 + delta, pointerType: 'mouse' }));
	vi.advanceTimersByTime(500);
	await tick();
}

it.each([
	[-75, 'File Sharing', '/file', 'files'],
	[75, 'Link Shortener', '/link', 'links']
] as const)('previews at %i%% and commits only on release of the original pointer', async (delta, label, path, mode) => {
	await pointer('pointerdown', 0);
	await pointer('pointermove', delta);
	expect(slider().getAttribute('aria-valuenow')).toBe(String(delta));
	const preview = document.querySelector<HTMLElement>(`.${mode}-layer`)!;
	expect(preview.style.visibility).toBe('visible');
	expect(preview.getAttribute('aria-hidden')).toBe('true');
	await pointer('pointerup', delta, 2);
	expect(navigation.pushState).not.toHaveBeenCalled();
	await pointer('pointerup', delta);
	expect(location.pathname).toBe(path);
	expect(preview.getAttribute('aria-hidden')).toBe('false');
	expect(preview.querySelector('h2')?.textContent).toBe(label);
	expect(slider()).toBeNull();
});

it.each(['pointerup', 'pointercancel', 'blur'])('returns to centre after %s without selecting a service', async end => {
	const delta = end === 'pointerup' ? 74 : 150;
	await pointer('pointerdown', 0);
	await pointer('pointermove', delta);
	expect(slider().getAttribute('aria-valuenow')).toBe(String(Math.min(delta, 100)));
	if (delta > 100) expect(slider().getAttribute('aria-valuetext')).toBe('Link Shortener selected');
	await pointer(end, delta);
	vi.advanceTimersByTime(1000);
	await tick();
	expect(slider().getAttribute('aria-valuenow')).toBe('0');
	expect(slider().getAttribute('aria-valuetext')).toBe('Center');
	expect(document.querySelector<HTMLElement>('.links-layer')?.style.visibility).toBe('hidden');
	expect(navigation.pushState).not.toHaveBeenCalled();
});

it.each([['ArrowLeft', '/file'], ['ArrowRight', '/link']])('selects with %s and lets an open dialog take Escape first', async (key, path) => {
	vi.stubGlobal('matchMedia', () => ({ matches: true }));
	const event = new KeyboardEvent('keydown', { key, cancelable: true });
	slider().dispatchEvent(event);
	expect(event.defaultPrevented).toBe(true);
	vi.advanceTimersByTime(16);
	await tick();
	expect(location.pathname).toBe(path);
	const dialog = document.createElement('dialog');
	dialog.open = true;
	document.body.append(dialog);
	expect(escape()).toBe(true);
	dialog.remove();
	expect(escape()).toBe(false);
	await tick();
	expect(location.pathname).toBe('/');
	expect(slider().getAttribute('aria-valuenow')).toBe('0');
});

it('falls back to browser history and handles route and popstate events without pushing again', async () => {
	navigation.pushState.mockImplementation(() => { throw new Error('router unavailable'); });
	button('File Sharing').click();
	button('Link Shortener').click();
	vi.advanceTimersByTime(500);
	await tick();
	expect(location.pathname).toBe('/file');
	escape();
	await tick();
	expect(location.pathname).toBe('/');
	expect(navigation.pushState).toHaveBeenCalledTimes(2);
	const navigate = navigation.afterNavigate.mock.calls.at(-1)![0];
	navigate({ to: { url: new URL('/link', location.href) } });
	await tick();
	expect(document.querySelector('[aria-hidden=false] h2')?.textContent).toBe('Link Shortener');
	for (const path of ['/file', '/']) {
		history.replaceState(null, '', path);
		window.dispatchEvent(new PopStateEvent('popstate'));
		await tick();
		if (path === '/file') expect(document.querySelector('[aria-hidden=false] h2')?.textContent).toBe('File Sharing');
		else expect(slider()).toBeTruthy();
	}
	expect(navigation.pushState).toHaveBeenCalledTimes(2);
});

it('opens security for dropped files and clears the selection when leaving the flow', async () => {
	window.dispatchEvent(new Event('dragover', { cancelable: true }));
	await tick();
	expect(document.body.textContent).toContain('Drop files or folders to start');
	window.dispatchEvent(Object.assign(new Event('drop'), {
		dataTransfer: { items: [{}], files: [new File(['data'], 'sample.txt')] }
	}));
	await tick();
	await tick();
	expect(location.pathname).toBe('/file');
	expect(button('Room PIN')).toBeTruthy();
	escape();
	await tick();
	expect(button('Remove sample.txt')).toBeTruthy();
	escape();
	await tick();
	button('File Sharing').click();
	vi.advanceTimersByTime(500);
	await tick();
	expect(location.pathname).toBe('/file');
	expect(document.body.textContent).not.toContain('sample.txt');
	expect(document.body.textContent).toContain('Select files');
});
