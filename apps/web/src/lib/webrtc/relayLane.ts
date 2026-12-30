// Bulk lanes over the server's WebSocket relay (crates/api/src/relay.rs).
//
// Chromium pins every WebRTC TCP relay socket at a 128 KiB buffer, so one
// TURN TCP lane carries at most one receive window per round trip: about
// 0.4 MB/s at 300 ms, whatever the path. A WebSocket is an ordinary browser
// connection whose buffers the kernel autotunes. Lanes keep their own sealed
// frames, so the relay only forwards ciphertext.
//
// Long UDP routes use it too. Internet routes reorder packets, SCTP takes three
// overtaking packets for a loss and halves its window, and TCP does not.
//
// RelayChannel exposes the subset of RTCDataChannel the transfer engine and
// the receiver use, so a relay lane plugs into the same scheduling.

import { LOSSY_DIRECT_RTT_MS } from './adaptiveLanes';
import {
	unthrottledClearInterval, unthrottledClearTimeout, unthrottledSetInterval, unthrottledSetTimeout
} from './unthrottledTimer';

/** Whether bulk data does better over the relay than over WebRTC on the route of the control lane. */
export function relaySuitsRoute(route: { transportDetail: string | null; rttMs: number | null }): boolean {
	return route.transportDetail === 'TURN TCP/TLS' || (route.rttMs ?? 0) > LOSSY_DIRECT_RTT_MS;
}

/** Bulk lanes a host opens over the relay. */
export const RELAY_LANES = 2;
/** Give up on the relay and use WebRTC lanes after this long. */
export const RELAY_PAIR_TIMEOUT_MS = 8_000;
const LOW_POLL_MS = 4;
// The server closes a socket that sends no hello within 10 s.
const PRECONNECT_MAX_AGE_MS = 8_000;

const preconnected: Array<{ url: string; ws: WebSocket; at: number }> = [];

/**
 * Open relay sockets before the offer arrives. On a phone the TCP, TLS and
 * WebSocket handshakes take several round trips, while the encrypted control
 * lane that carries the ticket is still being set up.
 */
export function preconnectRelay(url: string, count = RELAY_LANES): void {
	dropStale();
	const have = preconnected.filter((p) => p.url === url).length;
	for (let i = have; i < count; i++) {
		let ws: WebSocket;
		try {
			ws = new WebSocket(url);
		} catch {
			return;
		}
		ws.binaryType = 'arraybuffer';
		const entry = { url, ws, at: performance.now() };
		preconnected.push(entry);
		const forget = () => {
			const i = preconnected.indexOf(entry);
			if (i >= 0) preconnected.splice(i, 1);
		};
		ws.addEventListener('close', forget);
		ws.addEventListener('error', forget);
		setTimeout(() => {
			if (preconnected.includes(entry)) {
				forget();
				ws.close();
			}
		}, PRECONNECT_MAX_AGE_MS);
	}
}

function dropStale(): void {
	const now = performance.now();
	for (let i = preconnected.length - 1; i >= 0; i--) {
		const p = preconnected[i];
		if (now - p.at > PRECONNECT_MAX_AGE_MS || p.ws.readyState > WebSocket.OPEN) {
			preconnected.splice(i, 1);
			p.ws.close();
		}
	}
}

function takePreconnected(url: string): WebSocket | null {
	dropStale();
	const i = preconnected.findIndex((p) => p.url === url);
	if (i < 0) return null;
	const [p] = preconnected.splice(i, 1);
	return p.ws;
}

export type RelayHello =
	/** `early`: the pair waits for a click and must leave room for running transfers. */
	| { role: 'host'; room_id: string; host_token: string; ticket: string; early?: boolean }
	| { role: 'peer'; ticket: string };

export interface RelayOffer {
	lane: number;
	incarnation: number;
	ticket: string;
}

export function relayUrl(signalingUrl: string): string {
	return signalingUrl.replace(/\/signaling(\?.*)?$/, '/relay');
}

export function newRelayTicket(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(32));
	return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function isRelayOffer(msg: unknown): msg is RelayOffer {
	const m = msg as Partial<RelayOffer> | null;
	return !!m && Number.isInteger(m.lane) && (m.lane as number) >= 1 && (m.lane as number) <= 8 &&
		Number.isInteger(m.incarnation) && (m.incarnation as number) >= 1 &&
		typeof m.ticket === 'string' && /^[0-9a-f]{64}$/.test(m.ticket);
}

// Frames may arrive before the receiver has derived the lane key and set
// its handler. A relay lane has no retransmission, so hold them meanwhile.
const MAX_EARLY_BYTES = 32 * 1024 * 1024;

export class RelayChannel extends EventTarget {
	readonly label: string;
	binaryType: BinaryType = 'arraybuffer';
	bufferedAmountLowThreshold = 0;
	onclose: ((ev: Event) => void) | null = null;
	private handler: ((ev: MessageEvent) => void) | null = null;
	private early: ArrayBuffer[] = [];
	private earlyBytes = 0;
	private lowTimer: ReturnType<typeof unthrottledSetInterval> | null = null;
	private closedFired = false;

	/** `rttGapMs`: the direct route takes at least this long. Zero if the server does not know. */
	constructor(private readonly ws: WebSocket, laneId: number, readonly rttGapMs = 0) {
		super();
		this.label = `iced-relay-lane-${laneId}`;
		ws.binaryType = 'arraybuffer';
		ws.addEventListener('message', (ev) => {
			if (!(ev.data instanceof ArrayBuffer)) return;
			if (!this.handler) {
				this.early.push(ev.data);
				this.earlyBytes += ev.data.byteLength;
				if (this.earlyBytes > MAX_EARLY_BYTES) this.close();
				return;
			}
			this.deliver(ev.data);
		});
		const closed = () => {
			if (this.closedFired) return;
			this.closedFired = true;
			this.stopLowTimer();
			const ev = new Event('close');
			this.onclose?.(ev);
			this.dispatchEvent(ev);
		};
		ws.addEventListener('close', closed);
		ws.addEventListener('error', closed);
	}

	get onmessage(): ((ev: MessageEvent) => void) | null {
		return this.handler;
	}

	/** Setting a handler first delivers, in order, frames that arrived before it. */
	set onmessage(fn: ((ev: MessageEvent) => void) | null) {
		this.handler = fn;
		if (!fn) return;
		const early = this.early;
		this.early = [];
		this.earlyBytes = 0;
		for (const data of early) this.deliver(data);
	}

	private deliver(data: ArrayBuffer): void {
		const out = new MessageEvent('message', { data });
		this.handler?.(out);
		this.dispatchEvent(out);
	}

	/** Whether frames arrived that nobody has read yet. */
	get hasFrames(): boolean {
		return this.early.length > 0;
	}

	get readyState(): RTCDataChannelState {
		switch (this.ws.readyState) {
			case WebSocket.CONNECTING: return 'connecting';
			case WebSocket.OPEN: return 'open';
			case WebSocket.CLOSING: return 'closing';
			default: return 'closed';
		}
	}

	get bufferedAmount(): number {
		return this.ws.bufferedAmount;
	}

	send(data: ArrayBufferView | ArrayBuffer | Blob | string): void {
		this.ws.send(data as ArrayBufferView<ArrayBuffer>);
		if (this.ws.bufferedAmount > this.bufferedAmountLowThreshold) this.startLowTimer();
	}

	close(): void {
		this.stopLowTimer();
		try {
			this.ws.close();
		} catch {
			// already closed
		}
	}

	// WebSocket has no bufferedamountlow event. Poll while above the mark.
	private startLowTimer(): void {
		if (this.lowTimer !== null) return;
		this.lowTimer = unthrottledSetInterval(() => {
			if (this.ws.readyState !== WebSocket.OPEN) return this.stopLowTimer();
			if (this.ws.bufferedAmount <= this.bufferedAmountLowThreshold) {
				this.stopLowTimer();
				this.dispatchEvent(new Event('bufferedamountlow'));
			}
		}, LOW_POLL_MS);
	}

	private stopLowTimer(): void {
		if (this.lowTimer === null) return;
		unthrottledClearInterval(this.lowTimer);
		this.lowTimer = null;
	}
}

/** Whether a new connection to the relay comes up. An old one can hang long after the network is back. */
export function relayReachable(url: string): Promise<boolean> {
	return new Promise((resolve) => {
		const ws = new WebSocket(url);
		const done = (up: boolean) => {
			unthrottledClearTimeout(timer);
			ws.close();
			resolve(up);
		};
		const timer = unthrottledSetTimeout(() => done(false), 3_000);
		ws.addEventListener('open', () => done(true));
		ws.addEventListener('error', () => done(false));
	});
}

/**
 * Both sides derive this ticket from the session they share, so a control channel over
 * the relay needs no other channel to announce it. The hash binds it to one attempt.
 */
export function relayControlTicket(
	engine: { computeResumeProof(ticket: string, sessionIdHex: string): Promise<string> }, sessionIdHex: string, attempt: number
): Promise<string> {
	return engine.computeResumeProof(`relay-control:${attempt}`, sessionIdHex);
}

/** Connect, authenticate and wait until the server pairs the other side. */
export function openRelay(url: string, hello: RelayHello, laneId: number,
	timeoutMs = RELAY_PAIR_TIMEOUT_MS): Promise<RelayChannel> {
	return new Promise((resolve, reject) => {
		let ws: WebSocket;
		try {
			ws = takePreconnected(url) ?? new WebSocket(url);
		} catch (err) {
			reject(err);
			return;
		}
		ws.binaryType = 'arraybuffer';
		let done = false;
		const finish = (err: Error | null, rttGapMs?: number) => {
			if (done) return;
			done = true;
			clearTimeout(timer);
			ws.removeEventListener('message', onMessage);
			if (err) {
				try {
					ws.close();
				} catch {
					// ignore
				}
				reject(err);
			} else {
				resolve(new RelayChannel(ws, laneId, rttGapMs));
			}
		};
		const onMessage = (ev: MessageEvent) => {
			if (typeof ev.data !== 'string') return finish(new Error('Relay sent data before pairing.'));
			let msg: { paired?: boolean; rtt_gap_ms?: number; error?: string } = {};
			try {
				msg = JSON.parse(ev.data);
			} catch {
				// fall through
			}
			finish(msg.paired === true ? null : new Error(`Relay refused: ${msg.error ?? 'unknown'}`), msg.rtt_gap_ms);
		};
		const timer = setTimeout(() => finish(new Error('Relay pairing timed out.')), timeoutMs);
		if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(hello));
		else ws.addEventListener('open', () => ws.send(JSON.stringify(hello)));
		ws.addEventListener('message', onMessage);
		ws.addEventListener('close', () => finish(new Error('Relay closed before pairing.')));
		ws.addEventListener('error', () => finish(new Error('Relay connection failed.')));
	});
}
