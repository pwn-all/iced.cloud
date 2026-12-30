import { mount, tick, unmount } from 'svelte';
import { afterEach, expect, it, vi } from 'vitest';
import FreezeOverlay from './FreezeOverlay.svelte';

afterEach(() => {
	vi.restoreAllMocks();
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

it.each([false, true])('announces progress and respects reduced motion = %s', async reduced => {
	vi.useFakeTimers();
	vi.stubGlobal('matchMedia', (q: string) => ({ matches: reduced && q === '(prefers-reduced-motion: reduce)' }));
	const ctx = { clearRect: vi.fn(), beginPath: vi.fn(), arc: vi.fn(), fill: vi.fn() };
	vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(ctx as unknown as CanvasRenderingContext2D);
	const app = mount(FreezeOverlay, {
		target: document.createElement('div'), props: { active: true, label: 'Preparing transfer' }
	});
	await tick();
	vi.advanceTimersByTime(32);
	const status = document.querySelector('[role=status]');
	expect(status?.textContent).toContain('Preparing transfer');
	if (reduced) expect(ctx.fill).not.toHaveBeenCalled();
	else {
		expect(ctx.clearRect).toHaveBeenCalledWith(0, 0, innerWidth, innerHeight);
		expect(ctx.fill).toHaveBeenCalled();
		const xs = ctx.arc.mock.calls.map(([x]) => x);
		expect(Math.min(...xs)).toBeLessThan(innerWidth / 2);
		expect(Math.max(...xs)).toBeGreaterThan(innerWidth / 2);
	}
	await unmount(app);
	expect(status?.isConnected).toBe(false);
	ctx.fill.mockClear();
	vi.advanceTimersByTime(100);
	expect(ctx.fill).not.toHaveBeenCalled();
});
