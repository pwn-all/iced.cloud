import { describe, expect, it } from 'vitest';
import { isRelayOffer, newRelayTicket, relayUrl } from './relayLane';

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
