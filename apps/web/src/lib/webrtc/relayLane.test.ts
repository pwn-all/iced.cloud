import { describe, expect, it } from 'vitest';
import { RelayChannel, isRelayOffer, newRelayTicket, relayUrl } from './relayLane';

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
