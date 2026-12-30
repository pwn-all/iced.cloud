import { describe, expect, it } from 'vitest';
import {
	AdaptiveLaneController,
	computeAdaptiveLaneLimits,
	DIRECT_LANES,
	DIRECT_RATE_MAX_RTT_MS,
	earlyBulkLaneCount,
	computeEvalIntervalMs,
	type LaneScalingSnapshot
} from './adaptiveLanes';

function makeSnapshot(overrides: Partial<LaneScalingSnapshot> = {}): LaneScalingSnapshot {
	return {
		activeLaneIds: [1, 2],
		drainingLaneIds: [],
		quarantinedLaneIds: [],
		activeLanes: 2,
		confirmedGoodputBps: 600_000,
		avgLaneBufferRatio: 0.75,
		flowCreditBytes: 5 * 1024 * 1024,
		negotiatedMaxCreditBytes: 6 * 1024 * 1024,
		receiverReorderBytes: 400 * 1024,
		receiverBacklogBytes: 400 * 1024,
		negotiatedMaxReorderBytes: 4 * 1024 * 1024,
		remainingBytes: 100 * 1024 * 1024,
		etaSeconds: 160,
		rttMs: 470,
		connectionType: 'Secure Relay',
		transportDetail: 'TURN TCP/TLS',
		manifestReady: true,
		paused: false,
		retryQueueLength: 0,
		recoveryActive: false,
		reorderBlocked: false,
		...overrides
	};
}

describe('AdaptiveLaneController', () => {
	it('computes safe hardware-aware BULK lane limits (excluding dedicated control L0) with zero static bandwidth assumptions', () => {
		expect(
			computeAdaptiveLaneLimits({
				connectionType: 'Secure Relay',
				isIos: false,
				isAndroid: false,
				totalBytes: 2 * 1024 * 1024
			})
		).toEqual({ minLanes: 0, initialLanes: 0, hardMaxLanes: 0 });

		expect(
			computeAdaptiveLaneLimits({
				connectionType: 'Local network',
				isIos: false,
				isAndroid: false,
				totalBytes: 120 * 1024 * 1024
			})
		).toEqual({ minLanes: 1, initialLanes: 1, hardMaxLanes: 2 });

		expect(
			computeAdaptiveLaneLimits({
				connectionType: 'Secure Relay',
				isIos: true,
				isAndroid: false,
				totalBytes: 120 * 1024 * 1024
			})
		).toEqual({ minLanes: 1, initialLanes: 2, hardMaxLanes: 5 });

		expect(
			computeAdaptiveLaneLimits({
				connectionType: 'Secure Relay',
				isIos: false,
				isAndroid: true,
				totalBytes: 120 * 1024 * 1024
			})
		).toEqual({ minLanes: 1, initialLanes: 2, hardMaxLanes: 6 });

		expect(
			computeAdaptiveLaneLimits({
				connectionType: 'Secure Relay',
				isIos: false,
				isAndroid: false,
				totalBytes: 500 * 1024 * 1024
			})
		).toEqual({ minLanes: 1, initialLanes: 2, hardMaxLanes: 8 });
	});

	it.each(['Local network', 'Direct P2P'] as const)('bounds parallel startup for delayed %s', connectionType => {
		// Above DIRECT_RATE_MAX_RTT_MS the per-lane logic keeps its limits.
		const profile = {
			connectionType, isIos: false, isAndroid: false,
			totalBytes: 8 * 1024 * 1024, initialRttMs: 60, initialTransport: 'UDP'
		};
		const local = connectionType === 'Local network';
		for (const isAndroid of [true, false]) {
			// Above 50 ms random loss caps each SCTP association, so a long
			// Direct P2P path starts with six lanes and may probe to eight.
			expect(computeAdaptiveLaneLimits({ ...profile, isAndroid })).toEqual({
				minLanes: 1, initialLanes: local ? 4 : 6, hardMaxLanes: local ? 4 : 8
			});
		}
		// iOS keeps its five-lane ceiling but starts a long Direct P2P path with four.
		expect(computeAdaptiveLaneLimits({ ...profile, isIos: true }).initialLanes).toBe(local ? 1 : 4);
		expect(computeAdaptiveLaneLimits({ ...profile, isIos: true, initialRttMs: 50 }).initialLanes).toBe(local ? 1 : 2);
		expect(computeAdaptiveLaneLimits({ ...profile, initialRttMs: 50 }).initialLanes).toBe(local ? 4 : 4);
		for (const change of [
			{ totalBytes: profile.totalBytes - 1 },
			{ initialRttMs: Infinity }, { initialRttMs: NaN }, { initialRttMs: null },
			{ initialTransport: null }, { initialTransport: 'TCP' }, { initialTransport: 'TURN UDP' }
		]) {
			expect(computeAdaptiveLaneLimits({ ...profile, ...change }).initialLanes).toBe(local ? 1 : 2);
		}
	});

	it.each(['Local network', 'Direct P2P'] as const)('keeps a fixed lane set for short %s paths under the shared controller', connectionType => {
		for (const initialRttMs of [1, 10, 35, 50]) {
			for (const isAndroid of [true, false]) {
				expect(computeAdaptiveLaneLimits({
					connectionType, isIos: false, isAndroid, totalBytes: 4 * 1024 * 1024,
					initialRttMs, initialTransport: 'UDP'
				})).toEqual({ minLanes: DIRECT_LANES, initialLanes: DIRECT_LANES, hardMaxLanes: DIRECT_LANES });
			}
		}
		const profile = {
			connectionType, isIos: false, isAndroid: false, totalBytes: 128 * 1024 * 1024, initialRttMs: 10
		};
		for (const change of [
			{ isIos: true }, { initialRttMs: null }, { initialRttMs: 0 }, { initialRttMs: DIRECT_RATE_MAX_RTT_MS + 1 },
			{ totalBytes: 4 * 1024 * 1024 - 1 }
		]) {
			expect(computeAdaptiveLaneLimits({ ...profile, ...change })).not.toEqual({
				minLanes: DIRECT_LANES, initialLanes: DIRECT_LANES, hardMaxLanes: DIRECT_LANES
			});
		}
	});

	it('scales evaluation window dynamically with measured RTT', () => {
		expect(computeEvalIntervalMs(20)).toBe(1800);
		expect(computeEvalIntervalMs(200)).toBe(2400);
		expect(computeEvalIntervalMs(474)).toBe(5500);
		expect(computeEvalIntervalMs(900)).toBe(5500);
		expect(computeEvalIntervalMs(null)).toBe(1800);
	});

	it('scales UP smoothly across multiple bulk lanes while confirmed goodput keeps improving, then backs off on saturation', () => {
		const ctrl = new AdaptiveLaneController({
			connectionType: 'Secure Relay',
			isIos: false,
			isAndroid: true,
			totalBytes: 120 * 1024 * 1024
		});

		let t = 1_000;
		// Start warmup at t = 1000ms (rtt=470ms -> evalWindow=8460ms)
		expect(ctrl.step(makeSnapshot(), t).type).toBe('noop');

		// Still in warmup at t = 2000ms (1s elapsed < 1800ms fast warmup)
		t = 2_000;
		expect(ctrl.step(makeSnapshot(), t).type).toBe('noop');

		// Warmup complete at t = 5000ms -> scales UP 2 -> 3 bulk lanes (laneId = 3)
		t = 5_000;
		const up1 = ctrl.step(makeSnapshot(), t);
		expect(up1).toMatchObject({ type: 'scale_up', laneId: 3, targetLanes: 3 });

		// Lane 3 opens at t = 11500ms
		t = 11_500;
		expect(
			ctrl.step(makeSnapshot({ activeLaneIds: [1, 2, 3], activeLanes: 3, confirmedGoodputBps: 750_000 }), t).type
		).toBe('noop');

		// After stabilization window (+8460ms -> t = 20500ms), goodput rose 600k -> 920k (+53%) -> KEEP lane 3!
		t = 20_500;
		expect(
			ctrl.step(makeSnapshot({ activeLaneIds: [1, 2, 3], activeLanes: 3, confirmedGoodputBps: 920_000 }), t).type
		).toBe('noop');

		// After 2s post-gain settle (t = 23000ms), probes UP 3 -> 4 bulk lanes (laneId = 4)
		t = 23_000;
		const up2 = ctrl.step(
			makeSnapshot({ activeLaneIds: [1, 2, 3], activeLanes: 3, confirmedGoodputBps: 920_000 }),
			t
		);
		expect(up2).toMatchObject({ type: 'scale_up', laneId: 4, targetLanes: 4 });

		// Lane 4 opens at t = 24000ms, but link is saturated (goodput only 940k = +2% < +10%!)
		t = 24_000;
		expect(
			ctrl.step(makeSnapshot({ activeLaneIds: [1, 2, 3, 4], activeLanes: 4, confirmedGoodputBps: 940_000 }), t)
				.type
		).toBe('noop');

		// Stabilization finishes at t = 33000ms -> scales DOWN lane 4 and locks softMaxLanes = 3
		t = 33_000;
		const down = ctrl.step(
			makeSnapshot({ activeLaneIds: [1, 2, 3, 4], activeLanes: 4, confirmedGoodputBps: 940_000 }),
			t
		);
		expect(down).toMatchObject({ type: 'scale_down', laneId: 4, targetLanes: 3, reason: 'no_goodput_gain' });
		expect(ctrl.getSoftMaxLanes()).toBe(3);

		// Does NOT thrash during 8s no-gain cooldown
		t = 38_000;
		expect(
			ctrl.step(makeSnapshot({ activeLaneIds: [1, 2, 3], activeLanes: 3, confirmedGoodputBps: 920_000 }), t).type
		).toBe('noop');

		// After cooldown expires (t = 42000ms), softMaxLanes relaxes to 4 and probes again
		t = 42_000;
		const reprobe = ctrl.step(
			makeSnapshot({ activeLaneIds: [1, 2, 3], activeLanes: 3, confirmedGoodputBps: 920_000 }),
			t
		);
		expect(reprobe).toMatchObject({ type: 'scale_up', laneId: 4, targetLanes: 4 });
	});

	it('keeps a much faster newly probed lane and replaces the slowest incumbent on no-gain saturation', () => {
		const ctrl = new AdaptiveLaneController({
			connectionType: 'Secure Relay',
			isIos: true,
			isAndroid: false,
			totalBytes: 120 * 1024 * 1024
		});

		ctrl.step(makeSnapshot({ rttMs: 200 }), 1_000);
		// Warmup done -> probe lane 3
		const up = ctrl.step(makeSnapshot({ rttMs: 200, confirmedGoodputBps: 1_000_000 }), 4_500);
		expect(up).toMatchObject({ type: 'scale_up', laneId: 3, targetLanes: 3 });

		// Lane 3 opens at t=5000ms with strong goodput (1.5 MiB/s) while incumbent L2 lags (400 KiB/s)
		const swapMetrics = [
			{ laneId: 1, goodputBps: 1_200_000, stallAgeMs: 40, health: 'healthy' as const },
			{ laneId: 2, goodputBps: 400_000, stallAgeMs: 40, health: 'healthy' as const },
			{ laneId: 3, goodputBps: 1_500_000, stallAgeMs: 40, health: 'healthy' as const }
		];
		expect(
			ctrl.step(
				makeSnapshot({
					rttMs: 200,
					activeLaneIds: [1, 2, 3],
					activeLanes: 3,
					confirmedGoodputBps: 1_040_000,
					laneHealthMetrics: swapMetrics
				}),
				5_000
			).type
		).toBe('noop');

		// Eval completes at t=8000ms: aggregate gain (+4% < +10%), so it drains weak incumbent L2 instead of fast L3!
		const swap = ctrl.step(
			makeSnapshot({
				rttMs: 200,
				activeLaneIds: [1, 2, 3],
				activeLanes: 3,
				confirmedGoodputBps: 1_040_000,
				laneHealthMetrics: swapMetrics
			}),
			8_000
		);
		expect(swap).toMatchObject({
			type: 'scale_down',
			laneId: 2,
			targetLanes: 2,
			reason: 'no_goodput_gain'
		});
		expect(ctrl.getDiagSummary(8_000)).toContain('swap_out:L2(keep_L3)');
		expect(ctrl.getSoftMaxLanes()).toBe(2);
	});

	it.each(['Direct P2P', 'Local network'] as const)('keeps the minimum lanes under reorder pressure on %s', connectionType => {
		const ctrl = new AdaptiveLaneController({
			connectionType, isIos: false, isAndroid: false, initialRttMs: 20,
			initialTransport: 'UDP', totalBytes: 200 * 1024 * 1024
		});
		const snapshot = makeSnapshot({
			connectionType, transportDetail: 'UDP', rttMs: 20, activeLaneIds: [1, 2, 3, 4],
			activeLanes: DIRECT_LANES, receiverReorderBytes: 3.5 * 1024 * 1024
		});
		for (const now of [0, 3000, 5000]) expect(ctrl.step(snapshot, now).type).toBe('noop');
	});

	it('triggers emergency scale-down on pure reorder pressure and picks the worst-performing bulk lane', () => {
		const ctrl = new AdaptiveLaneController({
			connectionType: 'Secure Relay',
			isIos: false,
			isAndroid: false,
			totalBytes: 200 * 1024 * 1024
		});

		const metrics = [
			{ laneId: 1, goodputBps: 1_500_000, stallAgeMs: 50, health: 'healthy' as const },
			{ laneId: 2, goodputBps: 120_000, stallAgeMs: 1_800, health: 'healthy' as const },
			{ laneId: 3, goodputBps: 1_400_000, stallAgeMs: 60, health: 'healthy' as const }
		];

		let t = 1_000;
		ctrl.step(makeSnapshot({ rttMs: 150, activeLaneIds: [1, 2, 3], activeLanes: 3 }), t);
		t = 8_000; // warmup done
		// High disk backlog alone (pure reorder = 200K) must NOT trigger false scale-down!
		expect(
			ctrl.step(
				makeSnapshot({
					rttMs: 150,
					activeLaneIds: [1, 2, 3],
					activeLanes: 3,
					avgLaneBufferRatio: 0.1,
					receiverReorderBytes: 200 * 1024,
					receiverBacklogBytes: 3.5 * 1024 * 1024,
					negotiatedMaxReorderBytes: 4 * 1024 * 1024,
					laneHealthMetrics: metrics
				}),
				t
			).type
		).toBe('noop');

		// Strike 1: pure reorder = 85%
		t = 10_500;
		expect(
			ctrl.step(
				makeSnapshot({
					rttMs: 150,
					activeLaneIds: [1, 2, 3],
					activeLanes: 3,
					receiverReorderBytes: 3.5 * 1024 * 1024,
					negotiatedMaxReorderBytes: 4 * 1024 * 1024,
					laneHealthMetrics: metrics
				}),
				t
			).type
		).toBe('noop');

		// Strike 2 (+2.5s): pure reorder still 85% -> scales DOWN worst bulk lane (lane 2, NOT lane 3!)
		t = 13_000;
		const act = ctrl.step(
			makeSnapshot({
				rttMs: 150,
				activeLaneIds: [1, 2, 3],
				activeLanes: 3,
				receiverReorderBytes: 3.5 * 1024 * 1024,
				negotiatedMaxReorderBytes: 4 * 1024 * 1024,
				laneHealthMetrics: metrics
			}),
			t
		);
		expect(act).toMatchObject({
			type: 'scale_down',
			laneId: 2,
			targetLanes: 2,
			reason: 'high_reorder_backlog'
		});
	});

	it('defers upward probe judgment during recovery/reorder contamination so healthy probed lanes are never falsely killed', () => {
		const ctrl = new AdaptiveLaneController({
			connectionType: 'Secure Relay',
			isIos: true,
			isAndroid: false,
			totalBytes: 160 * 1024 * 1024
		});

		ctrl.step(makeSnapshot({ rttMs: 200 }), 1_000);
		const up = ctrl.step(makeSnapshot({ rttMs: 200 }), 7_000);
		expect(up).toMatchObject({ type: 'scale_up', laneId: 3 });

		// Lane 3 opens at t=8000ms, then recoveryActive contaminates goodput through t=14000ms
		expect(
			ctrl.step(
				makeSnapshot({
					rttMs: 200,
					activeLaneIds: [1, 2, 3],
					activeLanes: 3,
					confirmedGoodputBps: 50_000,
					recoveryActive: true,
					reorderBlocked: true
				}),
				8_000
			).type
		).toBe('noop');
		expect(
			ctrl.step(
				makeSnapshot({
					rttMs: 200,
					activeLaneIds: [1, 2, 3],
					activeLanes: 3,
					confirmedGoodputBps: 50_000,
					recoveryActive: true,
					reorderBlocked: true
				}),
				14_000
			).type
		).toBe('noop');

		// Contamination clears at t=15000ms; clean stabilization window starts fresh -> NOT prematurely killed!
		expect(
			ctrl.step(
				makeSnapshot({
					rttMs: 200,
					activeLaneIds: [1, 2, 3],
					activeLanes: 3,
					confirmedGoodputBps: 900_000,
					recoveryActive: false,
					reorderBlocked: false
				}),
				15_000
			).type
		).toBe('noop');
		// After clean eval window (+5500ms -> t=21000ms), keeps lane 3!
		expect(
			ctrl.step(
				makeSnapshot({
					rttMs: 200,
					activeLaneIds: [1, 2, 3],
					activeLanes: 3,
					confirmedGoodputBps: 900_000,
					recoveryActive: false,
					reorderBlocked: false
				}),
				21_000
			).type
		).toBe('noop');
		expect(ctrl.getSoftMaxLanes()).toBe(5);
	});

	it('refuses to scale up when remaining bytes/ETA are small or lanes are not transport-saturated', () => {
		const ctrl = new AdaptiveLaneController({
			connectionType: 'Secure Relay',
			isIos: false,
			isAndroid: false,
			totalBytes: 50 * 1024 * 1024
		});

		ctrl.step(makeSnapshot({ rttMs: 100 }), 1_000);
		// Not saturated (avgLaneBufferRatio = 0.1)
		expect(ctrl.step(makeSnapshot({ rttMs: 100, avgLaneBufferRatio: 0.1 }), 8_000).type).toBe('noop');
		// Almost done (remainingBytes = 3 MiB)
		expect(
			ctrl.step(makeSnapshot({ rttMs: 100, remainingBytes: 3 * 1024 * 1024, etaSeconds: 5 }), 11_000).type
		).toBe('noop');
	});

	it('backs off immediately when a newly probed lane fails to connect', () => {
		const ctrl = new AdaptiveLaneController({
			connectionType: 'Secure Relay',
			isIos: false,
			isAndroid: true,
			totalBytes: 120 * 1024 * 1024
		});
		ctrl.step(makeSnapshot({ rttMs: 100 }), 1_000);
		const up = ctrl.step(makeSnapshot({ rttMs: 100 }), 8_000);
		expect(up).toMatchObject({ type: 'scale_up', laneId: 3 });

		ctrl.notifyLaneOpenFailed(3, 9_000);
		expect(ctrl.getSoftMaxLanes()).toBe(2);
		expect(ctrl.step(makeSnapshot({ rttMs: 100 }), 15_000).type).toBe('noop');
	});

	it('separates paced demandRatio from rawBufferRatio so intentional pacing never triggers false congestion scale-down', () => {
		const ctrl = new AdaptiveLaneController({
			connectionType: 'Secure Relay',
			isIos: false,
			isAndroid: false,
			totalBytes: 120 * 1024 * 1024
		});
		ctrl.step(makeSnapshot({ rttMs: 220, activeLaneIds: [1, 2, 3], activeLanes: 3, confirmedGoodputBps: 1_800_000 }), 1_000);
		// Warmup finishes with peak 1.8 MiB/s
		ctrl.step(makeSnapshot({ rttMs: 220, activeLaneIds: [1, 2, 3], activeLanes: 3, confirmedGoodputBps: 1_800_000, demandRatio: 0.95, rawBufferRatio: 0.2 }), 4_000);

		// Throughput dips to 950 KiB/s (< 65% of 1.8 MiB/s) while pacer holds demandRatio=0.98 but rawBufferRatio=0.25
		for (let t = 5_500; t <= 12_000; t += 1_500) {
			const act = ctrl.step(
				makeSnapshot({
					rttMs: 220,
					activeLaneIds: [1, 2, 3],
					activeLanes: 3,
					confirmedGoodputBps: 950_000,
					avgLaneBufferRatio: 0.98,
					demandRatio: 0.98,
					rawBufferRatio: 0.25
				}),
				t
			);
			expect(act.type).not.toBe('scale_down');
		}
	});

	it('promotes clearly additive probes early via fast-success without waiting the full eval window', () => {
		const ctrl = new AdaptiveLaneController({
			connectionType: 'Secure Relay',
			isIos: true,
			isAndroid: false,
			totalBytes: 120 * 1024 * 1024
		});
		// rtt=220ms -> evalWindow=2640ms, fastWindow=1000ms
		ctrl.step(makeSnapshot({ rttMs: 220, confirmedGoodputBps: 1_000_000 }), 1_000);
		const up = ctrl.step(makeSnapshot({ rttMs: 220, confirmedGoodputBps: 1_000_000, demandRatio: 0.9 }), 3_500);
		expect(up).toMatchObject({ type: 'scale_up', laneId: 3, targetLanes: 3 });

		const metrics = [
			{ laneId: 1, goodputBps: 520_000, stallAgeMs: 50, health: 'healthy' as const },
			{ laneId: 2, goodputBps: 500_000, stallAgeMs: 50, health: 'healthy' as const },
			{ laneId: 3, goodputBps: 450_000, stallAgeMs: 50, health: 'healthy' as const }
		];
		// Lane 3 opens at t=4000ms already warmed
		ctrl.step(
			makeSnapshot({
				rttMs: 220,
				activeLaneIds: [1, 2, 3],
				activeLanes: 3,
				confirmedGoodputBps: 1_470_000,
				demandRatio: 0.9,
				rawBufferRatio: 0.3,
				leadRatio: 0.3,
				totalDiscards: 0,
				laneHealthMetrics: metrics
			}),
			4_000
		);
		// At t=5100ms (+1100ms < 2640ms evalWindow), strong +47% gain with intact incumbents promotes early!
		const promote = ctrl.step(
			makeSnapshot({
				rttMs: 220,
				activeLaneIds: [1, 2, 3],
				activeLanes: 3,
				confirmedGoodputBps: 1_470_000,
				demandRatio: 0.9,
				rawBufferRatio: 0.3,
				leadRatio: 0.3,
				totalDiscards: 0,
				laneHealthMetrics: metrics
			}),
			5_100
		);
		expect(promote.type).toBe('noop');
		expect(ctrl.getDiagSummary(5_100)).toContain('keep:L3(fast +47%)');
	});
});

describe('large iOS TURN transfers', () => {
	const MiB = 1024 * 1024;
	const profile = {
		connectionType: 'Secure Relay' as const, isIos: true, isAndroid: false, totalBytes: 500 * MiB
	};

	function sample(count = 5, overrides: Partial<LaneScalingSnapshot> = {}) {
		const ids = Array.from({ length: count }, (_, i) => i + 1);
		return makeSnapshot({
			rttMs: 631, activeLaneIds: ids, activeLanes: count, totalDiscards: 0,
			confirmedGoodputBps: count * 400_000, demandRatio: 0.92, rawBufferRatio: 0.71,
			leadRatio: 79 / 257, receiverReorderBytes: 175 * 1024,
			laneHealthMetrics: ids.map((laneId) => ({
				laneId, goodputBps: 400_000, health: 'healthy', stallAgeMs: 800
			})),
			...overrides
		});
	}

	function probing() {
		const ctrl = new AdaptiveLaneController(profile);
		ctrl.step(sample(), 0);
		expect(ctrl.step(sample(), 3000)).toMatchObject({ type: 'scale_up', laneId: 6 });
		ctrl.step(sample(6), 4000);
		return ctrl;
	}

	it('requires the full measurement window even with a fast initial gain', () => {
		const ctrl = probing();
		ctrl.step(sample(6), 7000);
		expect(ctrl.getDiagSummary(7000)).toContain('state=probing_up');
		ctrl.step(sample(6), 9500);
		expect(ctrl.getDiagSummary(9500)).toContain('keep:L6');
		expect(ctrl.step(sample(6), 15000).type).toBe('noop');
	});

	it.each([
		{ totalDiscards: 1 }, { rawBufferRatio: 0.8 }, { leadRatio: 0.7 },
		{ transportDetail: 'TURN UDP' }, { recoveryActive: true }, { rttMs: 120 },
		{ flowCreditBytes: MiB }, { receiverReorderBytes: MiB }, { remainingBytes: 60 * MiB },
		{ etaSeconds: 15 }, { laneHealthMetrics: [] }, { demandRatio: 0.5 }
	])('skips the extra connection under %j', (overrides) => {
		const ctrl = new AdaptiveLaneController(profile);
		ctrl.step(sample(), 0);
		expect(ctrl.step(sample(5, overrides), 3000).type).toBe('noop');
	});

	it.each([
		{ confirmedGoodputBps: 2_100_000 }, { totalDiscards: 2 }, { leadRatio: 0.9 },
		{ receiverReorderBytes: 2 * MiB }
	])('drains an unhelpful probe and does not repeat it under %j', (overrides) => {
		const ctrl = probing();
		expect(ctrl.step(sample(6, overrides), 10500)).toMatchObject({
			type: 'scale_down', laneId: 6, targetLanes: 5
		});
		expect(ctrl.step(sample(), 50000).type).toBe('noop');
	});

	it('allows a transient reorder spike to drain before rejecting a profitable probe', () => {
		const ctrl = probing();
		expect(ctrl.step(sample(6, { leadRatio: 0.93 }), 9500).type).toBe('noop');
		expect(ctrl.getDiagSummary(9500)).toContain('state=probing_up');
		ctrl.step(sample(6), 10000);
		expect(ctrl.getDiagSummary(10000)).toContain('keep:L6');
	});

	it('does not drop a second lane if an incumbent disappeared during the trial', () => {
		const ctrl = probing();
		const survivors = sample(6);
		survivors.activeLaneIds.shift();
		survivors.activeLanes--;
		survivors.laneHealthMetrics?.shift();
		survivors.confirmedGoodputBps = 1_900_000;
		expect(ctrl.step(survivors, 9500).type).toBe('noop');
		expect(ctrl.getDiagSummary(9500)).toContain('replacement:L6');
	});

	it('rolls back a sixth lane when prolonged recovery prevents verification', () => {
		const ctrl = probing();
		expect(ctrl.step(sample(6, { recoveryActive: true }), 21000)).toMatchObject({
			type: 'scale_down', laneId: 6, reason: 'unverified_probe'
		});
	});

	it('keeps the previous iOS ceiling for direct or shorter transfers', () => {
		expect(computeAdaptiveLaneLimits({ ...profile, connectionType: 'Direct P2P' }).hardMaxLanes).toBe(5);
		expect(computeAdaptiveLaneLimits({ ...profile, totalBytes: 255 * MiB }).hardMaxLanes).toBe(5);
	});
});

describe('long Android relay setup', () => {
	const profile = {
		connectionType: 'Secure Relay' as const, initialTransport: 'TURN TCP/TLS',
		isIos: false, isAndroid: true, totalBytes: 8 * 1024 * 1024, initialRttMs: 385
	};

	it('prewarms six lanes only on confirmed high RTT Android TCP relays', () => {
		expect(computeAdaptiveLaneLimits(profile)).toEqual({ minLanes: 1, initialLanes: 6, hardMaxLanes: 6 });
		for (const change of [
			{ isIos: true }, { isAndroid: false }, { initialRttMs: null }, { initialRttMs: NaN }, { initialRttMs: 99 },
			{ initialTransport: 'TURN UDP' }, { totalBytes: profile.totalBytes - 1 },
			{ connectionType: 'Direct P2P' as const }
		]) expect(computeAdaptiveLaneLimits({ ...profile, ...change }).initialLanes).toBe(2);
	});

	const four = makeSnapshot({ activeLaneIds: [1, 2, 3, 4], activeLanes: 4 });
	const five = makeSnapshot({ activeLaneIds: [1, 2, 3, 4, 5], activeLanes: 5 });
	const replacing = { ...four, openingLaneIds: [5] };
	it('defers extra TCP probes only while RTT and local queues are both elevated', () => {
		const busy = { ...four, rawBufferRatio: 0.95, rttMs: 650 };
		for (const recovered of [{ rawBufferRatio: 0.4 }, { rttMs: 395 }]) {
			const controller = new AdaptiveLaneController(profile);
			controller.step(busy, 0);
			expect(controller.step(busy, 4000).type).toBe('noop');
			expect(controller.step({ ...busy, ...recovered }, 5200)).toMatchObject({
				type: 'scale_up', laneId: 5
			});
		}
	});

	function probeFifth() {
		const controller = new AdaptiveLaneController(profile);
		controller.step(four, 0);
		expect(controller.step(four, 4000)).toMatchObject({ type: 'scale_up', laneId: 5 });
		return controller;
	}

	it('restarts evaluation for a replacement connecting after the initial deadline', () => {
		const controller = probeFifth();
		controller.step(five, 6500);
		controller.step(replacing, 17000);
		expect(controller.getDiagSummary(17000)).toContain('reopen:L5');
		expect(controller.step(five, 19500).type).toBe('noop');
		expect(controller.getDiagSummary(19500)).toContain('state=probing_up');
	});

	it('grants only one replacement deadline and preserves ordinary opening timeouts', () => {
		for (const snapshot of [four, replacing, { ...four, openingLaneIds: [6] }]) {
			const controller = probeFifth();
			if (snapshot !== replacing) controller.step(five, 6500);
			controller.step(snapshot, 16000);
			expect(controller.getDiagSummary(16000)).toContain('timeout:L5');
		}
		const controller = probeFifth();
		controller.step(five, 6500);
		controller.step(replacing, 17000);
		controller.step(replacing, 28999);
		expect(controller.getDiagSummary(28999)).toContain('reopen:L5');
		controller.step(replacing, 29000);
		expect(controller.getDiagSummary(29000)).toContain('timeout:L5');
	});

	it('does not start a duplicate probe while initial channels are connecting', () => {
		const controller = new AdaptiveLaneController(profile);
		controller.step(makeSnapshot(), 0);
		expect(controller.step(makeSnapshot({ openingLaneIds: [3, 4] }), 4000).type).toBe('noop');
		expect(controller.step(makeSnapshot({ activeLaneIds: [1, 2, 3, 4], activeLanes: 4 }), 5500))
			.toMatchObject({ type: 'scale_up', laneId: 5 });
	});
});

describe('Android TURN TCP startup in the phone pair', () => {
	it('also prewarms the observed Wi-Fi path within the Android limit', () => {
		const profile = { connectionType: 'Secure Relay' as const, initialTransport: 'TURN TCP/TLS',
			initialRttMs: 117, isAndroid: true, isIos: false, totalBytes: 64 * 1024 * 1024 };
		expect(computeAdaptiveLaneLimits(profile)).toEqual({ initialLanes: 6, minLanes: 1, hardMaxLanes: 8 });
		expect(computeAdaptiveLaneLimits({ ...profile, initialRttMs: 100 }).initialLanes).toBe(6);
	});

	it('starts every bulk lane on a long Android relay', () => {
		const profile = { connectionType: 'Secure Relay' as const, initialTransport: 'TURN TCP/TLS',
			initialRttMs: 390, isAndroid: true, isIos: false, totalBytes: 64 * 1024 * 1024 };
		expect(computeAdaptiveLaneLimits(profile)).toEqual({ initialLanes: 8, minLanes: 1, hardMaxLanes: 8 });
		expect(computeAdaptiveLaneLimits({ ...profile, initialRttMs: 249 }).initialLanes).toBe(6);
		expect(computeAdaptiveLaneLimits({ ...profile, totalBytes: 32 * 1024 * 1024 - 1 }).initialLanes).toBe(6);
	});

	it('overlaps L2 only on fresh Android relay retries from 8 MiB', () => {
		const size = 8 * 1024 * 1024;
		expect(earlyBulkLaneCount(size, false, true, true)).toBe(2);
		expect(earlyBulkLaneCount(size - 1, false, true, true)).toBe(1);
		expect(earlyBulkLaneCount(size, true, true, true)).toBe(0);
		expect(earlyBulkLaneCount(size, false, false, true)).toBe(1);
		expect(earlyBulkLaneCount(size, false, true, false)).toBe(1);
		expect(earlyBulkLaneCount(123, false, true, true)).toBe(0);
	});

	it('opens the long relay lane set with L0 on large Android relay retries', () => {
		const size = 32 * 1024 * 1024;
		expect(earlyBulkLaneCount(size, false, true, true)).toBe(8);
		expect(earlyBulkLaneCount(size - 1, false, true, true)).toBe(2);
		expect(earlyBulkLaneCount(size, false, false, true)).toBe(1);
		expect(earlyBulkLaneCount(size, false, true, false)).toBe(1);
		expect(earlyBulkLaneCount(size, true, true, true)).toBe(0);
	});
});

describe('long Android TURN TCP probe recheck', () => {
	function probe() {
		const ctrl = new AdaptiveLaneController({
			isAndroid: true, isIos: false, connectionType: 'Secure Relay',
			initialTransport: 'TURN TCP/TLS', initialRttMs: 367, totalBytes: 64 * 1024 * 1024
		});
		const base = makeSnapshot({ activeLanes: 5, activeLaneIds: [1, 2, 3, 4, 5],
			rttMs: 367, confirmedGoodputBps: 937 * 1024, demandRatio: 0.94, totalDiscards: 0 });
		ctrl.step(base, 0);
		expect(ctrl.step(base, 4000)).toMatchObject({ type: 'scale_up', laneId: 6 });
		const candidate = { ...base, activeLaneIds: [...base.activeLaneIds, 6], activeLanes: 6,
			confirmedGoodputBps: 1001 * 1024,
			laneHealthMetrics: [{ laneId: 6, goodputBps: 194 * 1024, stallAgeMs: 0, health: 'healthy' as const }] };
		ctrl.step(candidate, 7000);
		return (now: number, overrides: Partial<LaneScalingSnapshot> = {}) => ctrl.step({ ...candidate, ...overrides }, now);
	}

	it('keeps a borderline sixth lane only if delivery reaches the original target', () => {
		const step = probe();
		expect(step(11500).type).toBe('noop');
		expect(step(12500, { confirmedGoodputBps: 1050 * 1024 }).type).toBe('noop');
		expect(step(14500).type).toBe('noop');
	});

	it('ends the review within two seconds even on repeated near misses', () => {
		const step = probe();
		expect(step(11500).type).toBe('noop');
		expect(step(12500).type).toBe('noop');
		expect(step(13500)).toMatchObject({ type: 'scale_down', laneId: 6 });
	});

	it.each([{ totalDiscards: 1 }, { leadRatio: 0.7 }, { confirmedGoodputBps: 945 * 1024 },
		{ etaSeconds: 5 }, { transportDetail: 'TURN UDP' }, { rttMs: 120 }, { demandRatio: 0.5 }])(
		'does not prolong a trial under %j', overrides => {
			expect(probe()(11500, overrides)).toMatchObject({ type: 'scale_down', laneId: 6 });
		});
});

describe('Android TCP delivery beyond the six initial associations', () => {
	const profile = {
		connectionType: 'Secure Relay' as const, initialTransport: 'TURN TCP/TLS',
		initialRttMs: 120, isAndroid: true, isIos: false, totalBytes: 32 * 1024 * 1024
	};
	const activeLaneIds = [1, 2, 3, 4, 5, 6];
	const healthy = activeLaneIds.map(laneId => ({
		laneId, health: 'healthy' as const, stallAgeMs: 180, goodputBps: 400 * 1024, tcpRelay: true
	}));
	const base = makeSnapshot({
		activeLaneIds, activeLanes: 6, rttMs: 125, laneHealthMetrics: healthy,
		rawBufferRatio: 0.4, demandRatio: 0.9, leadRatio: 0.2, totalDiscards: 0
	});

	it('keeps the old maximum for smaller files, unconfirmed routes and iOS', () => {
		for (const change of [{ totalBytes: profile.totalBytes - 1 }, { initialTransport: null },
			{ initialRttMs: 99 }, { isIos: true }, { connectionType: 'Direct P2P' as const }]) {
			expect(computeAdaptiveLaneLimits({ ...profile, ...change }).hardMaxLanes).toBeLessThanOrEqual(6);
		}
	});

	it.each([{ rttMs: 151 }, { rawBufferRatio: 0.8 }, { demandRatio: 0.4 }, { totalDiscards: 1 },
		{ laneHealthMetrics: healthy.slice(1) }, { flowCreditBytes: 2 * 1024 * 1024 }, { leadRatio: 0.6 },
		{ laneHealthMetrics: [{ ...healthy[0], tcpRelay: false }, ...healthy.slice(1)] },
		{ laneHealthMetrics: [{ ...healthy[0], stallAgeMs: 800 }, ...healthy.slice(1)] },
		{ laneHealthMetrics: [{ ...healthy[0], goodputBps: 45000 }, ...healthy.slice(1)] }
	])('holds a probe until all incumbents are ready, case %#', overrides => {
		const controller = new AdaptiveLaneController(profile);
		controller.step(base, 0);
		expect(controller.step({ ...base, ...overrides }, 3000).type).toBe('noop');
		expect(controller.step(base, 4500)).toMatchObject({ type: 'scale_up', laneId: 7 });
	});

	it('opens an eighth slot only after a verified gain on the seventh', () => {
		const controller = new AdaptiveLaneController(profile);
		controller.step(base, 0);
		expect(controller.step(base, 3000)).toMatchObject({ type: 'scale_up', laneId: 7 });
		const seven = { ...base, activeLaneIds: [...activeLaneIds, 7], activeLanes: 7,
			laneHealthMetrics: [...healthy, { ...healthy[0], laneId: 7 }],
			confirmedGoodputBps: 2800 * 1024 };
		expect(controller.step(seven, 4000).type).toBe('noop');
		expect(controller.step(seven, 6000).type).toBe('noop');
		expect(controller.getDiagSummary(6000)).toContain('keep:L7');
		expect(controller.step(seven, 7500)).toMatchObject({ type: 'scale_up', laneId: 8 });
		const eight = { ...seven, activeLaneIds: [...seven.activeLaneIds, 8], activeLanes: 8,
			laneHealthMetrics: [...seven.laneHealthMetrics, { ...healthy[0], laneId: 8 }],
			confirmedGoodputBps: 3200 * 1024 };
		controller.step(eight, 8000);
		controller.step(eight, 10000);
		expect(controller.getDiagSummary(10000)).toContain('keep:L8');
		expect(controller.step(eight, 15000).type).toBe('noop');
	});

	it('treats the seventh lane as a replacement when one incumbent disappears', () => {
		const controller = new AdaptiveLaneController(profile);
		controller.step(base, 0);
		controller.step(base, 3000);
		const replaced = { ...base, activeLaneIds: [7, ...activeLaneIds.slice(1)],
			laneHealthMetrics: [{ ...healthy[0], laneId: 7 }, ...healthy.slice(1)] };
		controller.step(replaced, 4000);
		expect(controller.step(replaced, 6000).type).toBe('noop');
		expect(controller.getDiagSummary(6000)).toContain('replacement:L7');
	});

	it('measures the extra slot against incumbents even while aggregate goodput is ramping', () => {
		const controller = new AdaptiveLaneController(profile);
		controller.step(base, 0);
		expect(controller.step(base, 3000)).toMatchObject({ type: 'scale_up', laneId: 7 });
		const seven = { ...base, activeLaneIds: [...activeLaneIds, 7], activeLanes: 7,
			laneHealthMetrics: [...healthy, { ...healthy[0], laneId: 7 }],
			confirmedGoodputBps: 2450 * 1024 };
		controller.step(seven, 4000);
		expect(controller.step(seven, 6000)).toMatchObject({ type: 'scale_down', laneId: 7 });
	});
});

it('changes the lane budget only for confirmed route changes', () => {
	const ctrl = new AdaptiveLaneController({
		connectionType: 'Local network', isIos: false, isAndroid: false, totalBytes: 120 * 1024 * 1024
	});
	ctrl.updateConnectionType('Secure Relay');
	expect(ctrl.getLimits().hardMaxLanes).toBe(8);
	expect(ctrl.getSoftMaxLanes()).toBe(8);
	ctrl.updateConnectionType('Local network');
	expect(ctrl.getSoftMaxLanes()).toBe(2);
	ctrl.updateConnectionType('Unknown');
	expect(ctrl.getSoftMaxLanes()).toBe(2);
});

it('backs off a quarantined probe without closing a healthy incumbent', () => {
	const ctrl = new AdaptiveLaneController({
		connectionType: 'Secure Relay', isIos: false, isAndroid: true, totalBytes: 120 * 1024 * 1024
	});
	ctrl.step(makeSnapshot(), 1000);
	expect(ctrl.step(makeSnapshot(), 5000)).toMatchObject({ type: 'scale_up', laneId: 3 });
	expect(ctrl.step(makeSnapshot({ quarantinedLaneIds: [3] }), 6000)).toEqual({ type: 'noop' });
	expect(ctrl.getSoftMaxLanes()).toBe(2);
	expect(ctrl.getDiagSummary(6000)).toContain('abort:L3(probed_quarantined)');
	expect(ctrl.step(makeSnapshot(), 12000)).toEqual({ type: 'noop' });
});
