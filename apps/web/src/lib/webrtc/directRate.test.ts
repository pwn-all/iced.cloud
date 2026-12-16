import { describe, expect, it } from 'vitest';
import { DIRECT_INITIAL_CWND_BYTES, DirectRateController } from './directRate';
import { simulateDirectLanes } from './directRateSim';

const FRAME = 65_472;

describe('direct rate controller', () => {
	it('starts with the initial window and an ICE-based pace', () => {
		const cc = new DirectRateController();
		cc.setPathRtt(100);
		expect(cc.cwndBytes()).toBe(DIRECT_INITIAL_CWND_BYTES);
		expect(cc.getMode()).toBe('startup');
		expect(cc.pacingRateBps()).toBeGreaterThan(DIRECT_INITIAL_CWND_BYTES * 10);
	});

	it.each([2, 30, 50])('fills a 100 Mbit/s path at %i ms over modeled SCTP lanes', (rttMs) => {
		const ms = 6_000;
		const r = simulateDirectLanes({ mbit: 100, rttMs, bufferMs: 50, ms });
		// The payload limit of a 100 Mbit/s link is about 91.6 Mbit/s.
		expect((r.deliveredBytes * 8) / (ms * 1000)).toBeGreaterThan(80);
		expect(r.mbitAt.at(-1)).toBeGreaterThan(86);
		expect(r.mode).toBe('cruise');
		expect(r.drops).toBeLessThan(40);
	});

	it('keeps filling the path when confirmations arrive up to 80 ms late', () => {
		const ms = 6_000;
		const r = simulateDirectLanes({ mbit: 100, rttMs: 30, bufferMs: 50, ms, ackDelayMs: 80 });
		expect((r.deliveredBytes * 8) / (ms * 1000)).toBeGreaterThan(70);
		expect(r.mbitAt.at(-1)).toBeGreaterThan(84);
	});

	it('leaves startup and estimates the bottleneck', () => {
		const r = simulateDirectLanes({ mbit: 50, rttMs: 30, bufferMs: 50, ms: 4_000 });
		const bw = (r.controller.snapshot().btlBwBps * 8) / 1e6;
		expect(r.mode).toBe('cruise');
		expect(bw).toBeGreaterThan(40);
		expect(bw).toBeLessThan(55);
	});

	it('ignores confirmations faster than the ICE round trip', () => {
		const cc = new DirectRateController();
		cc.setPathRtt(100);
		const stamp = cc.onSend(0, 0);
		cc.onDelivered(stamp, FRAME, 10, true);
		cc.onAckBatchEnd(10, 0);
		expect(cc.baseRttMs()).toBe(100);
	});

	it('does not lower the estimate with app-limited samples', () => {
		const r = simulateDirectLanes({ mbit: 100, rttMs: 30, bufferMs: 50, ms: 3_000 });
		const cc = r.controller;
		const before = cc.snapshot().btlBwBps;
		cc.markAppLimited(0);
		const s1 = cc.onSend(3_001, 0);
		cc.onDelivered(s1, FRAME, 3_200, true);
		cc.onAckBatchEnd(3_200, 0);
		expect(cc.snapshot().btlBwBps).toBeGreaterThanOrEqual(before * 0.99);
	});

	it('cuts the estimate by at most 15% on a loss signal in cruise', () => {
		const r = simulateDirectLanes({ mbit: 100, rttMs: 30, bufferMs: 50, ms: 3_000 });
		const cc = r.controller;
		const before = cc.snapshot().btlBwBps;
		cc.onLossSignal();
		// Close the round with a frame that is confirmed a round later.
		const s1 = cc.onSend(3_001, FRAME);
		cc.onDelivered(s1, FRAME, 3_040, true);
		cc.onAckBatchEnd(3_040, 0);
		const after = cc.snapshot().btlBwBps;
		expect(after).toBeLessThan(before);
		expect(after).toBeGreaterThanOrEqual(Math.floor(0.85 * before) - 1);
	});

	it('records round-trip probes for the queue estimate', () => {
		const cc = new DirectRateController();
		cc.onPingRtt(50, 0);
		cc.onPingRtt(51, 10);
		cc.onPingRtt(80, 20);
		cc.onPingRtt(82, 30);
		cc.onPingRtt(85, 40);
		expect(cc.pingQueueMs(41)).toBe(30);
		expect(cc.pingQueueMs(1_000)).toBe(-1);
	});
});
