import { afterEach, expect, it, vi } from 'vitest';

vi.mock('$app/state', () => ({ page: { url: new URL('https://iced.test/') } }));
vi.mock('$app/navigation', () => ({ afterNavigate: () => {} }));

afterEach(() => { vi.unstubAllGlobals(); });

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
