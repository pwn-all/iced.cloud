// Unthrottled timer facade backed by a dedicated Web Worker (`timer.worker.ts`).
// Prevents Chromium/Brave/Safari background-tab 1000ms timer clamping during active WebRTC transfers,
// while transparently falling back to standard timers in SSR/Vitest/restricted runtimes.

export type UnthrottledTimerHandle = {
	readonly id: number;
	readonly kind: 'timeout' | 'interval';
	fallbackHandle?: ReturnType<typeof setTimeout> | ReturnType<typeof setInterval>;
};

let worker: Worker | null = null;
let workerDisabled = false;
let nextId = 1;
const timeoutEntries = new Map<number, { fn: () => void; at: number; handle: UnthrottledTimerHandle }>();
const intervalEntries = new Map<
	number,
	{ fn: () => void; ms: number; handle: UnthrottledTimerHandle }
>();

function ensureWorker(): Worker | null {
	if (workerDisabled || typeof Worker === 'undefined' || typeof window === 'undefined') {
		return null;
	}
	if (worker) return worker;
	try {
		const w = new Worker(new URL('@lib/workers/timer.worker.ts', import.meta.url), {
			type: 'module'
		});
		w.onmessage = (ev: MessageEvent<{ op?: string; id?: number; kind?: 'timeout' | 'interval' }>) => {
			const msg = ev.data;
			if (!msg || msg.op !== 'fire' || typeof msg.id !== 'number') return;
			if (msg.kind === 'timeout') {
				const entry = timeoutEntries.get(msg.id);
				if (entry) {
					timeoutEntries.delete(msg.id);
					entry.fn();
				}
			} else if (msg.kind === 'interval') {
				const entry = intervalEntries.get(msg.id);
				if (entry) entry.fn();
			}
		};
		const failOver = () => {
			workerDisabled = true;
			try {
				w.terminate();
			} catch {
				// ignore
			}
			if (worker === w) worker = null;
			// Migrate pending timeouts to the main thread with the time they have left, so callers never hang
			for (const [id, entry] of timeoutEntries.entries()) {
				timeoutEntries.delete(id);
				entry.handle.fallbackHandle = setTimeout(entry.fn, Math.max(0, entry.at - performance.now()));
			}
			// Migrate all active intervals onto main-thread setInterval so telemetry & scaler never silently stop
			for (const [id, entry] of intervalEntries.entries()) {
				intervalEntries.delete(id);
				entry.handle.fallbackHandle = setInterval(entry.fn, entry.ms);
			}
		};
		w.onerror = failOver;
		w.onmessageerror = failOver;
		worker = w;
		return w;
	} catch {
		workerDisabled = true;
		return null;
	}
}

export function unthrottledSetTimeout(fn: () => void, ms: number): UnthrottledTimerHandle {
	const id = nextId++;
	const w = ensureWorker();
	if (w) {
		const handle: UnthrottledTimerHandle = { id, kind: 'timeout' };
		timeoutEntries.set(id, { fn, at: performance.now() + ms, handle });
		w.postMessage({ op: 'set_timeout', id, ms });
		return handle;
	}
	const fallbackHandle = setTimeout(fn, ms);
	return { id, kind: 'timeout', fallbackHandle };
}

export function unthrottledClearTimeout(handle: UnthrottledTimerHandle | null | undefined): void {
	if (!handle) return;
	if (handle.fallbackHandle !== undefined) {
		clearTimeout(handle.fallbackHandle as ReturnType<typeof setTimeout>);
		handle.fallbackHandle = undefined;
		return;
	}
	timeoutEntries.delete(handle.id);
	worker?.postMessage({ op: 'clear_timeout', id: handle.id });
}

export function unthrottledSetInterval(fn: () => void, ms: number): UnthrottledTimerHandle {
	const id = nextId++;
	const w = ensureWorker();
	if (w) {
		const handle: UnthrottledTimerHandle = { id, kind: 'interval' };
		intervalEntries.set(id, { fn, ms, handle });
		w.postMessage({ op: 'set_interval', id, ms });
		return handle;
	}
	const fallbackHandle = setInterval(fn, ms);
	return { id, kind: 'interval', fallbackHandle };
}

export function isTimerWorkerActive(): boolean {
	return !workerDisabled && worker !== null;
}

export function unthrottledClearInterval(handle: UnthrottledTimerHandle | null | undefined): void {
	if (!handle) return;
	if (handle.fallbackHandle !== undefined) {
		clearInterval(handle.fallbackHandle as ReturnType<typeof setInterval>);
		handle.fallbackHandle = undefined;
		return;
	}
	intervalEntries.delete(handle.id);
	worker?.postMessage({ op: 'clear_interval', id: handle.id });
}
