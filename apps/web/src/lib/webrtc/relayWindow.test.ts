import { describe, expect, it } from 'vitest';
import { CHUNK_PAYLOAD_BYTES } from './protocolFrames';
import {
	relayPressure, updateRelayWindow, type RelayWindowSample, type RelayWindowState
} from './relayWindow';

const receiver = {
	creditRatio: 0.55, reorderRatio: 175 / 4096, leadRatio: 117 / 256,
	creditBlocked: false, reorderBlocked: false, recoveryActive: false,
	retryQueueLength: 0, appLimited: false
};

describe('shared relay pressure', () => {
	it('allows the six-lane B2 lead and reorder medians', () => {
		expect(relayPressure(receiver)).toBe('clear');
	});

	it.each([
		{ creditRatio: 0.3 }, { reorderRatio: 0.26 }, { leadRatio: 0.7 }, { appLimited: true }
	])('holds probes with limited headroom %o', (change) => {
		expect(relayPressure({ ...receiver, ...change })).toBe('hold');
	});

	it.each([
		{ creditRatio: 0.1 }, { reorderRatio: 0.6 }, { leadRatio: 0.9 }, { creditBlocked: true },
		{ reorderBlocked: true }, { recoveryActive: true }, { retryQueueLength: 1 }
	])('recognizes pressure even during an app-limited tick %o', (change) => {
		expect(relayPressure({ ...receiver, appLimited: true, ...change })).toBe('backoff');
	});
});

// Synthetic lane near the measured B2 RTT, median ACK and mean per-lane rate.
const lane: RelayWindowSample = {
	now: 0, baseFrames: 18, baseRttMs: 175, rttMs: 175, ackP25Ms: 400, ackP50Ms: 437,
	ackCount: 24, lastAuthProgressAt: 0, rateBps: 565 * 1024, payloadBytes: CHUNK_PAYLOAD_BYTES,
	outstanding: 18, bufferRatio: 0.2, pressure: 'clear', dropped: false
};

function tick(prev: RelayWindowState | undefined, now: number, change: Partial<RelayWindowSample> = {}) {
	return updateRelayWindow(prev, { ...lane, now, lastAuthProgressAt: now, ...change });
}

describe('TCP relay outstanding window', () => {
	const initial = tick(undefined, 0);

	it('tracks the startup fallback through the first reliable ACK estimate', () => {
		const cold = tick(undefined, 0, { baseFrames: 14, ackCount: 0, rateBps: 0 });
		const warming = tick(cold, 250, { baseFrames: 16, ackCount: 5 });
		expect(warming).toMatchObject({ limit: 16, reason: 'fallback' });
		const proven = tick(warming, 500);
		expect(proven.limit).toBe(18);
		expect(tick(proven, 1000, { baseFrames: 36, outstanding: 8 }).limit).toBe(18);
		expect(tick(cold, 250, { baseFrames: 36, pressure: 'hold' }).limit).toBe(14);
	});

	it('can escape a cold window at elevated RTT after sustained saturation and new ACKs', () => {
		const elevated = {
			baseFrames: 14, rttMs: 440, ackP25Ms: 385, ackP50Ms: 435, outstanding: 14, bufferRatio: 0
		};
		const cold = tick(undefined, 0, { baseFrames: 14, ackCount: 0 });
		const warm = tick(cold, 250, elevated);
		const waiting = tick(warm, 500, elevated);
		expect(waiting.limit).toBe(14);
		expect(tick(waiting, 1000, { ...elevated, lastAuthProgressAt: 500 }).limit).toBe(14);
		expect(tick(waiting, 1000, { ...elevated, rttMs: 750 }).limit).toBe(14);
		expect(tick(waiting, 1000, { ...elevated, bufferRatio: 0.2 }).limit).toBe(14);
		const dip = tick(waiting, 750, { ...elevated, outstanding: 13, bufferRatio: 0.25 });
		expect(tick(dip, 1000, elevated).limit).toBe(15);
		expect(tick(dip, 1000, { ...elevated, outstanding: 13 }).limit).toBe(14);
		const probe = tick(waiting, 1000, elevated);
		expect(probe).toMatchObject({ limit: 15, reason: 'probe' });
		expect(tick(probe, 1250, { ...elevated, outstanding: 15 }).limit).toBe(15);
	});

	it('restores one slot at a time when both estimates support it and the queue drains', () => {
		const low = tick(undefined, 0, { baseFrames: 14 });
		const demand = { outstanding: 13, bufferRatio: 0.5, rttMs: 375 };
		expect(tick(low, 250, demand).limit).toBe(14);
		for (const change of [
			{ pressure: 'hold' }, { lastAuthProgressAt: 0 }, { outstanding: 12 },
			{ bufferRatio: 0.51 }, { rttMs: 500 }, { rateBps: 200 * 1024 }, { baseFrames: 14 }
		] as const) {
			expect(tick(low, 500, { ...demand, ...change }).limit).toBe(14);
		}
		const recovered = tick(low, 500, demand);
		expect(recovered).toMatchObject({ limit: 15, reason: 'recover' });
		expect(tick(recovered, 750, { ...demand, outstanding: 15 }).limit).toBe(15);
		expect(tick(recovered, 1000, { ...demand, outstanding: 15 }).limit).toBe(16);
	});

	it('uses measured ACK time and authenticated rate with no additional feedback timer', () => {
		expect(initial.limit).toBe(18);
		expect(initial.target).toBe(20);
		expect(tick(initial, 500)).toMatchObject({ limit: 20, reason: 'probe' });
		expect(tick(initial, 500, { ackP25Ms: 250 }).target).toBe(14);
		expect(tick(initial, 500, { rateBps: 420 * 1024 }).target).toBe(15);
		expect(tick(initial, 500, { payloadBytes: CHUNK_PAYLOAD_BYTES / 2 }))
			.toMatchObject({ target: 36, limit: 21 });
	});

	it('limits a probe to one frame just below saturation, then waits for another delivery', () => {
		const probe = tick(initial, 500, { outstanding: 17 });
		expect(probe.limit).toBe(19);
		expect(tick(probe, 750, { outstanding: 19 }).limit).toBe(19);
		expect(tick(probe, 1000, { outstanding: 19, lastAuthProgressAt: 500 }).limit).toBe(19);
		expect(tick(probe, 1000, { outstanding: 19 }).limit).toBe(20);
	});

	it.each([
		{ ackCount: 7 }, { ackP25Ms: null }, { ackP50Ms: null }, { ackP50Ms: 350 },
		{ rateBps: 0 }, { lastAuthProgressAt: 200 }, { outstanding: 16 }, { bufferRatio: 0.5 },
		{ pressure: 'hold' }, { pressure: 'backoff' }, { rttMs: 350 },
		{ ackP25Ms: 800, ackP50Ms: 880 }, { ackP50Ms: 900 }
	] as const)('does not probe on incomplete, stale or pressured evidence %o', (change) => {
		expect(tick(initial, 1000, change).limit).toBe(18);
	});

	it('bounds queue-inflated feedback against the trusted propagation estimate', () => {
		const queued = tick(initial, 500, { ackP25Ms: 2200, ackP50Ms: 2400 });
		expect(queued.target).toBe(20);
		expect(queued.limit).toBe(18);
	});

	it('does not grow any of the six slow roaming queues despite available receiver credit', () => {
		const pressure = relayPressure({
			...receiver, creditRatio: 5236 / 6144, reorderRatio: 80 / 4096, leadRatio: 57 / 257
		});
		expect(pressure).toBe('clear');
		// Per-lane samples from the 319 ms control path. Repeat only to
		// exercise hysteresis. These synthetic ticks are not a network run.
		const readings = [
			[315, 315, 576, 649, 223, 112, 11, 18],
			[330, 330, 588, 627, 197, 112, 6, 17],
			[325, 325, 531, 592, 214, 96, 10, 18],
			[377, 377, 541, 645, 197, 112, 7, 17],
			[312, 416, 579, 614, 214, 112, 11, 18],
			[315, 315, 494, 683, 170, 112, 6, 18]
		];
		for (const [baseRttMs, rttMs, ackP25Ms, ackP50Ms, rate, buffered, outstanding, baseFrames] of readings) {
			let state: RelayWindowState | undefined;
			for (let t = 0; t <= 2500; t += 250) {
				state = tick(state, t, {
					baseRttMs, rttMs, ackP25Ms, ackP50Ms, rateBps: rate * 1024,
					bufferRatio: buffered / 112, outstanding, baseFrames, pressure
				});
				expect(state.limit).toBeLessThanOrEqual(baseFrames);
				expect(state.reason).not.toBe('probe');
			}
		}
	});

	it('preserves a clean high-RTT window through low rate samples and a busy browser queue', () => {
		const slow = {
			baseFrames: 24, baseRttMs: 350, rttMs: 385, ackP25Ms: 550, ackP50Ms: 600,
			rateBps: 223 * 1024, bufferRatio: 0.95, outstanding: 23
		};
		let state = tick(undefined, 0, slow);
		for (let now = 250; now <= 5000; now += 250) state = tick(state, now, slow);
		expect(state.limit).toBe(24);
	});

	it('paces high-RTT probes and respects the 36-frame ceiling', () => {
		const fast = {
			baseFrames: 29, baseRttMs: 350, rttMs: 385, ackP25Ms: 550, ackP50Ms: 600,
			rateBps: 1024 * 1024
		};
		let state = tick(undefined, 0, fast);
		for (const [now, limit] of [[500, 29], [750, 32], [1500, 35], [2250, 36], [3000, 36]]) {
			state = tick(state, now, { ...fast, outstanding: state.limit });
			expect(state.limit).toBe(limit);
		}
	});

	it.each([
		{ pressure: 'backoff' }, { bufferRatio: 0.9, rttMs: 330 }, { bufferRatio: 0.9, ackP50Ms: 900 }
	] as const)('requires sustained pressure and spaces subsequent cuts %o', (change) => {
		const spike = tick(initial, 500, change);
		const clean = tick(spike, 750, { outstanding: 12 });
		const again = tick(clean, 1000, change);
		expect(again.limit).toBe(18);
		const cut = tick(again, 1500, change);
		expect(cut).toMatchObject({ limit: 16, reason: 'backoff' });
		expect(tick(cut, 1750, change).limit).toBe(16);
		expect(tick(cut, 2000, change).limit).toBe(14);
	});

	it('backs off immediately on new discards and can recover after fresh clean delivery', () => {
		const drop = tick(initial, 250, { dropped: true });
		expect(drop).toMatchObject({ limit: 15, reason: 'drop' });
		expect(tick(drop, 500).limit).toBe(15);
		expect(tick(drop, 750, { outstanding: 15 }).limit).toBe(18);
		expect(tick(drop, 750, { dropped: true }).limit).toBe(14);
	});

	it('trims at most a frame after persistent underuse', () => {
		const low = { outstanding: 7, rateBps: 225 * 1024 };
		const dip = tick(initial, 500, low);
		expect(tick(dip, 1000, low).limit).toBe(18);
		const trimmed = tick(dip, 1500, low);
		expect(trimmed).toMatchObject({ limit: 17, reason: 'trim' });
		expect(tick(trimmed, 1750, low).limit).toBe(17);
	});
});
