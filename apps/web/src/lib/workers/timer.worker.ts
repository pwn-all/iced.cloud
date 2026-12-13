// Dedicated lightweight timer Web Worker exempt from browser background-tab 1000ms setTimeout throttling.
// Keeps WebRTC DataChannel backpressure wakeups, telemetry, and credit feedback responsive even when
// a desktop browser window (e.g. Brave/Chrome on macOS) is occluded or unfocused.

const timeouts = new Map<number, ReturnType<typeof setTimeout>>();
const intervals = new Map<number, ReturnType<typeof setInterval>>();

type TimerReq =
	| { op: 'set_timeout'; id: number; ms: number }
	| { op: 'clear_timeout'; id: number }
	| { op: 'set_interval'; id: number; ms: number }
	| { op: 'clear_interval'; id: number };

self.onmessage = (ev: MessageEvent<TimerReq>) => {
	const msg = ev.data;
	if (!msg || typeof msg.id !== 'number') return;

	if (msg.op === 'set_timeout') {
		const prev = timeouts.get(msg.id);
		if (prev !== undefined) clearTimeout(prev);
		const delay = Math.max(0, Number.isFinite(msg.ms) ? msg.ms : 0);
		const handle = setTimeout(() => {
			timeouts.delete(msg.id);
			self.postMessage({ op: 'fire', id: msg.id, kind: 'timeout' });
		}, delay);
		timeouts.set(msg.id, handle);
	} else if (msg.op === 'clear_timeout') {
		const handle = timeouts.get(msg.id);
		if (handle !== undefined) {
			clearTimeout(handle);
			timeouts.delete(msg.id);
		}
	} else if (msg.op === 'set_interval') {
		const prev = intervals.get(msg.id);
		if (prev !== undefined) clearInterval(prev);
		const delay = Math.max(10, Number.isFinite(msg.ms) ? msg.ms : 100);
		const handle = setInterval(() => {
			self.postMessage({ op: 'fire', id: msg.id, kind: 'interval' });
		}, delay);
		intervals.set(msg.id, handle);
	} else if (msg.op === 'clear_interval') {
		const handle = intervals.get(msg.id);
		if (handle !== undefined) {
			clearInterval(handle);
			intervals.delete(msg.id);
		}
	}
};
