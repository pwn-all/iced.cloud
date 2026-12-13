import { describe, expect, it } from 'vitest';
import {
	AdaptiveLaneController,
	computeAdaptiveLaneLimits,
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
