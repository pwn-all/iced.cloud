import { afterEach, beforeEach, expect, it, vi } from 'vitest';

class TimerWorker {
	postMessage = vi.fn();
	terminate = vi.fn();
	onerror!: () => void;
	onmessage!: (e: { data: unknown }) => void;
}

let worker: TimerWorker;
beforeEach(() => {
	vi.resetModules();
	vi.useFakeTimers();
	vi.stubGlobal('Worker', class extends TimerWorker {
		constructor() { super(); worker = this; }
	});
});
afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

it('routes worker ticks by handle, ignoring duplicates and ticks in flight at cancellation', async () => {
	const timers = await import('./unthrottledTimer');
	const once = vi.fn(), repeat = vi.fn();
	const a = timers.unthrottledSetTimeout(once, 50);
	const b = timers.unthrottledSetInterval(repeat, 200);
	expect(timers.isTimerWorkerActive()).toBe(true);
	expect(worker.postMessage.mock.calls).toEqual([
		[{ op: 'set_timeout', id: a.id, ms: 50 }], [{ op: 'set_interval', id: b.id, ms: 200 }]
	]);
	const fire = (handle: typeof a) => worker.onmessage({ data: { op: 'fire', id: handle.id, kind: handle.kind } });
	fire(a);
	fire(a);
	fire(b);
	fire(b);
	const c = timers.unthrottledSetTimeout(once, 25);
	timers.unthrottledClearTimeout(c);
	timers.unthrottledClearInterval(b);
	expect(worker.postMessage).toHaveBeenCalledWith({ op: 'clear_timeout', id: c.id });
	expect(worker.postMessage).toHaveBeenCalledWith({ op: 'clear_interval', id: b.id });
	fire(c);
	fire(b);
	expect(once).toHaveBeenCalledOnce();
	expect(repeat).toHaveBeenCalledTimes(2);
});

it('keeps the rest of a deadline and cancellable periodic telemetry after a worker crash', async () => {
	const timers = await import('./unthrottledTimer');
	const once = vi.fn(), repeat = vi.fn();
	timers.unthrottledSetTimeout(once, 5000);
	vi.advanceTimersByTime(2000);
	const handle = timers.unthrottledSetInterval(repeat, 50);
	worker.onerror();
	expect(worker.terminate).toHaveBeenCalledOnce();
	expect(timers.isTimerWorkerActive()).toBe(false);
	vi.advanceTimersByTime(99);
	expect(repeat).toHaveBeenCalledOnce();
	vi.advanceTimersByTime(1);
	timers.unthrottledClearInterval(handle);
	vi.advanceTimersByTime(2899);
	expect(once).not.toHaveBeenCalled();
	vi.advanceTimersByTime(1);
	expect(repeat).toHaveBeenCalledTimes(2);
	expect(once).toHaveBeenCalledOnce();
});

it('uses cancellable browser timers when worker creation is blocked', async () => {
	vi.stubGlobal('Worker', class { constructor() { throw new Error('blocked'); } });
	const timers = await import('./unthrottledTimer');
	const fn = vi.fn();
	timers.unthrottledClearTimeout(timers.unthrottledSetTimeout(fn, 10));
	const handle = timers.unthrottledSetInterval(fn, 20);
	vi.advanceTimersByTime(20);
	timers.unthrottledClearInterval(handle);
	vi.advanceTimersByTime(20);
	expect(fn).toHaveBeenCalledOnce();
	expect(timers.isTimerWorkerActive()).toBe(false);
});

it('allows a pending timeout to be cancelled after failover and before it fires', async () => {
	const timers = await import('./unthrottledTimer');
	const once = vi.fn();
	const handle = timers.unthrottledSetTimeout(once, 500);
	worker.onerror();
	timers.unthrottledClearTimeout(handle);
	vi.advanceTimersByTime(500);
	expect(once).not.toHaveBeenCalled();
});
