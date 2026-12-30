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

import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { LOSSY_DIRECT_RTT_MS, MAX_SECONDARY_LANE_ID } from './adaptiveLanes';
import type { StreamLane } from './relayStream';
import {
	unthrottledClearInterval, unthrottledClearTimeout, unthrottledSetInterval, unthrottledSetTimeout
} from './unthrottledTimer';

/** Whether bulk data does better over the relay than over WebRTC on the route of the control lane. */
export function relaySuitsRoute(route: { transportDetail: string | null; rttMs: number | null }): boolean {
	return route.transportDetail === 'TURN TCP/TLS' || (route.rttMs ?? 0) > LOSSY_DIRECT_RTT_MS;
}

const FAR_GAP_MS = 25;

/**
 * Up to this size a transfer starts over the relay with the click, without waiting for ICE. `rttMs`
 * are the distances of the two browsers from the server: the direct route is at least as long as
 * their difference. A larger transfer waits for ICE: the start matters less, and a colleague behind
 * a VPN only looks distant.
 */
export function relayStartBytes([host, peer]: readonly [number, number]): number {
	return Math.abs(host - peer) > FAR_GAP_MS ? 64 * 1024 * 1024 : 0;
}

/** Bulk lanes a host opens over the relay. */
export const RELAY_LANES = 2;
/** The server ends a socket that waits longer than twelve seconds for the other side. */
export const RELAY_PAIR_TIMEOUT_MS = 13_000;
const LOW_POLL_MS = 4;
// The server closes a socket that sends no hello within 10 s.
const PRECONNECT_MAX_AGE_MS = 8_000;

const preconnected: Array<{ url: string; ws: WebSocket; at: number }> = [];

/**
 * Open relay sockets before the offer arrives. On a phone the TCP, TLS and
 * WebSocket handshakes take several round trips, while the encrypted control
 * lane that carries the ticket is still being set up.
 */
export function preconnectRelay(url: string, count = 1): void {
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
	| { role: 'host'; room_id: string; host_token: string; ticket: string; early: boolean; n: number }
	/** `n`: the next number from which this side can derive keys. Both use the larger one. */
	| { role: 'peer'; ticket: string; n: number };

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

	/** `n`: for the keys of this connection. `rttMs`: distances of both browsers from the server. Zero if they share an address. */
	constructor(private readonly ws: WebSocket, laneId: number, readonly n = 1, readonly rttMs: readonly [number, number] = [0, 0]) {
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
		ws.addEventListener('close', this.closed);
		ws.addEventListener('error', this.closed);
	}

	private readonly closed = () => {
		if (this.closedFired) return;
		this.closedFired = true;
		this.stopLowTimer();
		const ev = new Event('close');
		this.onclose?.(ev);
		this.dispatchEvent(ev);
	};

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
		try {
			this.ws.close();
		} catch {
			// already closed
		}
		// Without a network the browser waits for the other side's farewell before it says so itself.
		this.closed();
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

/** Connect, authenticate and wait until the server pairs the other side. */
export function openRelay(url: string, hello: RelayHello, laneId: number, connectMs = RELAY_PAIR_TIMEOUT_MS,
	signal?: AbortSignal): Promise<RelayChannel> {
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
		const finish = (err: Error | null, n?: number, rttMs?: [number, number]) => {
			if (done) return;
			done = true;
			unthrottledClearTimeout(timer);
			signal?.removeEventListener('abort', aborted);
			ws.removeEventListener('message', onMessage);
			if (err) {
				try {
					ws.close();
				} catch {
					// ignore
				}
				reject(err);
			} else {
				resolve(new RelayChannel(ws, laneId, n, rttMs));
			}
		};
		const aborted = () => finish(new Error('Relay connection given up.'));
		const onMessage = (ev: MessageEvent) => {
			if (typeof ev.data !== 'string') return finish(new Error('Relay sent data before pairing.'));
			let msg: { paired?: boolean; n?: number; rtt_ms?: [number, number]; error?: string } = {};
			try {
				msg = JSON.parse(ev.data);
			} catch {
				// fall through
			}
			if (msg?.paired !== true) return finish(new Error(`Relay refused: ${msg?.error ?? 'unknown'}`));
			if (!msg.n || !Number.isInteger(msg.n) || msg.n < hello.n || msg.n >= DIRECT_BASE) {
				return finish(new Error('Invalid relay lane number.'));
			}
			finish(null, msg.n, msg.rtt_ms);
		};
		const late = () => finish(new Error('Relay pairing timed out.'));
		let timer = unthrottledSetTimeout(late, connectMs);
		const opened = () => {
			ws.send(JSON.stringify(hello));
			unthrottledClearTimeout(timer);
			timer = unthrottledSetTimeout(late, RELAY_PAIR_TIMEOUT_MS);
		};
		if (ws.readyState === WebSocket.OPEN) opened();
		else ws.addEventListener('open', opened);
		ws.addEventListener('message', onMessage);
		ws.addEventListener('close', () => finish(new Error('Relay closed before pairing.')));
		ws.addEventListener('error', () => finish(new Error('Relay connection failed.')));
		signal?.addEventListener('abort', aborted);
		if (signal?.aborted) aborted();
	});
}

// Rust requires increasing incarnations per key slot. WebRTC warms slot 1 while the
// relay uses the last three. Once WebRTC wins it can use all eight in the upper half.
const DIRECT_BASE = 2 ** 31;
export function deriveDirectLane(session: AsyncTransferSession, id: number, n: number) {
	if (!Number.isInteger(n) || n < 1 || n >= DIRECT_BASE) throw new Error('Invalid direct lane number.');
	return session.deriveLane(id, DIRECT_BASE + n);
}


const STREAM_LANES = 3;
/** From the start of one attempt to the next, for a server that refuses at once. */
const REDIAL_MS = [0, 300, 1_000, 3_000, 5_000];

/**
 * Keeps the lanes of one session up, from the PIN check to the end of the transfer. Both pages dial
 * by themselves with tickets from the keys they share, so nothing has to be announced, and they
 * dial again after every loss: while the host compares the code, after an outage, a restart of the
 * server or a change of network.
 */
export class RelayLanes {
	/** Distances of both browsers from the server. */
	rttMs: readonly [number, number] = [0, 0];
	/** How often in a row the server had nobody to pair the first lane with, for twelve seconds each. */
	alone = 0;
	private paired!: () => void;
	ready = new Promise<void>((resolve) => (this.paired = resolve));
	private readonly channels = new Set<RelayChannel>();
	private closed = false;
	private dial = new AbortController();

	constructor(private readonly url: string, private readonly session: AsyncTransferSession,
		private readonly options: {
			ticket: (name: string) => Promise<string>;
			hello: (ticket: string, n: number) => RelayHello;
			onLane: (lane: StreamLane) => void;
		}) {
		// The first lane of everybody comes before the second one of anybody.
		void this.keep(1).catch(() => {});
	}

	private async keep(id: number): Promise<void> {
		const ticket = await this.options.ticket(`relay-lane:${id}`);
		let n = 1;
		let tries = 0;
		let started = 0;
		let first = id === 1;
		while (!this.closed) {
			const { signal } = this.dial;
			let channel: RelayChannel | undefined;
			try {
				await pause(started + REDIAL_MS[Math.min(tries, REDIAL_MS.length - 1)] - performance.now(), signal);
				signal.throwIfAborted();
				started = performance.now();
				// The first packet of a new connection is sent again after one, three and seven seconds.
				// Short attempts find a network that is back sooner, every third one leaves a slow one time.
				const connectMs = tries++ % 3 ? 3_000 : 10_000;
				channel = await openRelay(this.url, this.options.hello(ticket, n), id, connectMs, signal);
				n = channel.n + 1;
				const session = await this.session.deriveLane(MAX_SECONDARY_LANE_ID - STREAM_LANES + id, channel.n);
				if (signal.aborted || channel.readyState !== 'open') {
					channel.close();
					void session.free();
					if (signal.aborted) tries = 0;
					continue;
				}
				const up = channel;
				const gone = new Promise<void>((resolve) => up.addEventListener('close', () => resolve(), { once: true }));
				if (!this.channels.size) this.rttMs = up.rttMs;
				this.channels.add(up);
				if (first) {
					first = false;
					for (let next = 2; next <= STREAM_LANES; next++) void this.keep(next).catch(() => {});
				}
				if (id === 1) this.alone = 0;
				this.options.onLane({ id, channel: up, session });
				this.paired();
				await gone;
				this.channels.delete(up);
				if (!this.channels.size) this.ready = new Promise((resolve) => (this.paired = resolve));
				tries = 1;
				started = performance.now();
			} catch (err) {
				channel?.close();
				if (id === 1) this.alone = /pair_timeout/.test(String(err)) ? this.alone + 1 : 0;
			}
			if (signal.aborted) tries = 0;
		}
	}

	/** The network has changed, or nothing has arrived for too long: every connection is dead. */
	redial(): void {
		this.dial.abort();
		this.dial = new AbortController();
		for (const channel of this.channels) channel.close();
	}

	/** Dial no more. Open lanes belong to the stream, which may still have something to say. */
	close(): void {
		this.closed = true;
		this.dial.abort();
	}
}

/** Ends early when `signal` is aborted. */
function pause(ms: number, signal: AbortSignal): Promise<void> {
	if (ms <= 0 || signal.aborted) return Promise.resolve();
	return new Promise((resolve) => {
		const done = () => {
			unthrottledClearTimeout(timer);
			signal.removeEventListener('abort', done);
			resolve();
		};
		const timer = unthrottledSetTimeout(done, ms);
		signal.addEventListener('abort', done);
	});
}
