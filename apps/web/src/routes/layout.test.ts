import { afterEach, expect, it, vi } from 'vitest';

vi.mock('$app/state', () => ({ page: { url: new URL('https://iced.test/') } }));
vi.mock('$app/navigation', () => ({ afterNavigate: () => {} }));

afterEach(() => {
	vi.unstubAllGlobals();
	localStorage.clear();
	delete document.documentElement.dataset.theme;
});

it.each([[true, 1], [false, 0]])('offers another backend only where the page may connect to it (static: %s)', async (isStatic, count) => {
	vi.stubGlobal('__ICED_STATIC_PAGES__', isStatic);
	vi.stubGlobal('matchMedia', () => new EventTarget());
	vi.resetModules();
	const { mount, unmount } = await import('svelte');
	const { default: Layout } = await import('./+layout.svelte');
	const app = mount(Layout, { target: document.body });
	expect([...document.querySelectorAll('button')].filter((b) => b.textContent!.includes('Backend:'))).toHaveLength(count);
	const canonical = document.querySelector('link[rel=canonical]')!.getAttribute('href');
	expect(canonical).toBe(isStatic ? 'https://iced.cloud/' : 'https://iced.test/');
	await unmount(app);
});

it('only saves a verified backend, exposes its host and lets the user reset it', async () => {
	vi.stubGlobal('__ICED_STATIC_PAGES__', true);
	const media = Object.assign(new EventTarget(), { matches: false });
	vi.stubGlobal('matchMedia', () => media);
	const request = vi.fn().mockResolvedValueOnce(new Response(null, { status: 503 }))
		.mockResolvedValueOnce(new Response(null));
	vi.stubGlobal('fetch', request);
	vi.resetModules();
	const { mount, unmount, tick } = await import('svelte');
	const { default: Layout } = await import('./+layout.svelte');
	const app = mount(Layout, { target: document.body });
	await tick();
	const backend = document.querySelector('footer button') as HTMLButtonElement;
	const dialog = () => document.querySelector('[role=dialog]');
	async function connect(value: string) {
		const input = document.querySelector('input')!;
		input.value = value;
		input.dispatchEvent(new Event('input', { bubbles: true }));
		await tick();
		document.querySelector<HTMLButtonElement>('button[type=submit]')!.click();
		await new Promise((resolve) => setTimeout(resolve, 0));
		await tick();
	}
	try {
		expect(document.documentElement.dataset.theme).toBe('dark');
		media.matches = true;
		media.dispatchEvent(new Event('change'));
		expect(document.documentElement.dataset.theme).toBe('light');
		backend.click();
		await tick();
		await connect('http://insecure.test');
		expect(dialog()?.textContent).toContain('Enter a valid https://');
		expect(request).not.toHaveBeenCalled();
		await connect('https://mirror.test/subpath');
		expect(request).toHaveBeenCalledWith('https://mirror.test/healthz', { method: 'GET', mode: 'cors' });
		expect(dialog()?.textContent).toContain('HTTP 503');
		expect(backend.textContent).toContain('Same-origin');
		expect(localStorage.getItem('iced_api_base_url')).toBeNull();
		await connect('https://mirror.test:8443/');
		expect(request).toHaveBeenLastCalledWith('https://mirror.test:8443/healthz', { method: 'GET', mode: 'cors' });
		expect(dialog()).toBeNull();
		expect(backend.textContent).toContain('mirror.test:8443');
		expect(localStorage.getItem('iced_api_base_url')).toBe('https://mirror.test:8443');
		backend.click();
		await tick();
		expect(document.querySelector('input')?.value).toBe('https://mirror.test:8443');
		[...document.querySelectorAll('button')].find((b) => b.textContent!.includes('Reset Default'))!.click();
		await tick();
		expect(dialog()).toBeNull();
		expect(backend.textContent).toContain('Same-origin');
		expect(localStorage.getItem('iced_api_base_url')).toBeNull();
	} finally {
		await unmount(app);
	}
	media.matches = false;
	media.dispatchEvent(new Event('change'));
	expect(document.documentElement.dataset.theme).toBe('light');
});
