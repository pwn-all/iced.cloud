import { describe, expect, it, vi, afterEach } from 'vitest';
import { openRelay, preconnectRelay, RelayChannel, isRelayOffer, newRelayTicket, relayUrl } from './relayLane';

describe('relay lane helpers', () => {
	it('derives the relay endpoint from the signaling URL', () => {
		expect(relayUrl('wss://example.test/api/v1/signaling')).toBe('wss://example.test/api/v1/relay');
		expect(relayUrl('ws://localhost:4173/api/v1/signaling')).toBe('ws://localhost:4173/api/v1/relay');
	});

	it('creates distinct 256-bit hex tickets', () => {
		const a = newRelayTicket();
		expect(a).toMatch(/^[0-9a-f]{64}$/);
		expect(newRelayTicket()).not.toBe(a);
	});

	it('accepts only well-formed offers for protocol lanes', () => {
		const ticket = 'ab'.repeat(32);
		expect(isRelayOffer({ lane: 1, incarnation: 1, ticket })).toBe(true);
		expect(isRelayOffer({ lane: 0, incarnation: 1, ticket })).toBe(false);
		expect(isRelayOffer({ lane: 9, incarnation: 1, ticket })).toBe(false);
		expect(isRelayOffer({ lane: 2, incarnation: 0, ticket })).toBe(false);
		expect(isRelayOffer({ lane: 2, incarnation: 1, ticket: ticket.toUpperCase() })).toBe(false);
		expect(isRelayOffer({ lane: 2, incarnation: 1, ticket: ticket.slice(2) })).toBe(false);
		expect(isRelayOffer(null)).toBe(false);
	});
});

describe('RelayChannel', () => {
	function fakeSocket() {
		const ws = Object.assign(new EventTarget(), {
			readyState: 1, bufferedAmount: 0, binaryType: 'blob',
			send: () => {}, close: () => {}
		});
		return ws as unknown as WebSocket;
	}

	it('holds frames that arrive before a handler and delivers them in order', () => {
		const ws = fakeSocket();
		const channel = new RelayChannel(ws, 1);
		const frame = (n: number) => new Uint8Array([n]).buffer;
		ws.dispatchEvent(new MessageEvent('message', { data: frame(1) }));
		ws.dispatchEvent(new MessageEvent('message', { data: frame(2) }));
		const seen: number[] = [];
		channel.onmessage = (ev) => seen.push(new Uint8Array(ev.data as ArrayBuffer)[0]);
		ws.dispatchEvent(new MessageEvent('message', { data: frame(3) }));
		expect(seen).toEqual([1, 2, 3]);
		expect(channel.readyState).toBe('open');
		expect(channel.label).toBe('iced-relay-lane-1');
	});

	it('reports close once for close and error', () => {
		const ws = fakeSocket();
		const channel = new RelayChannel(ws, 2);
		let closes = 0;
		channel.addEventListener('close', () => closes++);
		ws.dispatchEvent(new Event('error'));
		ws.dispatchEvent(new Event('close'));
		expect(closes).toBe(1);
	});
});

describe('relay pairing', () => {
	const url = 'wss://relay.example/api/v1/relay';
	const hello = { role: 'peer', ticket: 'ab'.repeat(32), n: 1 } as const;

	function sockets() {
		const opened: Socket[] = [];
		class Socket extends EventTarget {
			static OPEN = 1;
			readyState = 1;
			bufferedAmount = 0;
			close = vi.fn();
			send = vi.fn();
			constructor() { super(); opened.push(this); }
		}
		vi.stubGlobal('WebSocket', Socket);
		vi.useFakeTimers();
		return opened;
	}

	afterEach(() => {
		vi.useRealTimers();
		vi.unstubAllGlobals();
	});

	it('replaces closing sockets, expires unused ones and keeps a paired connection', async () => {
		const opened = sockets();
		preconnectRelay(url);
		opened[0].readyState = 2;
		preconnectRelay(url, 2);
		expect(opened[0].close).toHaveBeenCalledOnce();
		expect(opened).toHaveLength(3);
		const paired = openRelay(url, hello, 2);
		expect(opened[1].send).toHaveBeenCalledWith(JSON.stringify(hello));
		opened[1].dispatchEvent(new MessageEvent('message', { data: '{"paired":true,"rtt_ms":[4,95]}' }));
		const channel = await paired;
		expect(channel.rttMs).toEqual([4, 95]);
		vi.advanceTimersByTime(8000);
		expect(opened[2].close).toHaveBeenCalledOnce();
		expect(opened[1].close).not.toHaveBeenCalled();
		const low = vi.fn();
		channel.addEventListener('bufferedamountlow', low);
		channel.bufferedAmountLowThreshold = 10;
		opened[1].bufferedAmount = 11;
		channel.send('payload');
		expect(opened[1].send).toHaveBeenLastCalledWith('payload');
		vi.advanceTimersByTime(10);
		expect(low).not.toHaveBeenCalled();
		opened[1].bufferedAmount = 10;
		vi.advanceTimersByTime(20);
		expect(low).toHaveBeenCalledOnce();
		channel.close();
		expect(opened[1].close).toHaveBeenCalledOnce();
	});

	it('closes on premature data, refusal and pairing timeout', async () => {
		const opened = sockets();
		for (const [data, error] of [[new ArrayBuffer(4), 'before pairing'], ['{"error":"busy"}', 'Relay refused: busy']] as const) {
			const pending = openRelay(url, hello, 1);
			const socket = opened.at(-1)!;
			socket.dispatchEvent(new MessageEvent('message', { data }));
			await expect(pending).rejects.toThrow(error);
			expect(socket.close).toHaveBeenCalledOnce();
		}
		const timeout = openRelay(url, hello, 1);
		vi.advanceTimersByTime(13_000);
		await expect(timeout).rejects.toThrow('timed out');
		expect(opened.at(-1)!.close).toHaveBeenCalledOnce();
	});
});
