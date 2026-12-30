import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { HostFileSender, directRateSettings } from './transferEngine';
import { CHUNK_PAYLOAD_BYTES, FRAME_CONTROL, readConnectionPath, DIRECT_COLD_HIGH_WATER, DIRECT_COLD_PACING_BPS, RELAY_TCP_INIT_HIGH_WATER } from './protocolFrames';

function report(id: string, local: string, rtt: number, drops: number, remote = 'host') {
	return new Map<string, Record<string, unknown>>([
		['t', { type: 'transport', selectedCandidatePairId: id }],
		['stale', { type: 'candidate-pair', id: 'stale', state: 'succeeded', nominated: true,
			currentRoundTripTime: 10, packetsDiscardedOnSend: 99999 }],
		[id, { id, type: 'candidate-pair', state: 'succeeded', localCandidateId: 'l',
			remoteCandidateId: 'r', currentRoundTripTime: rtt / 1000, packetsDiscardedOnSend: drops }],
		['l', { candidateType: local === 'host' ? 'host' : 'relay', relayProtocol: local, protocol: 'udp' }],
		['r', { candidateType: remote }]
	]);
}

function attach(sender: HostFileSender, getStats: () => Promise<unknown>, id = 1) {
	const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0 });
	sender.attachLane(id, { getStats } as RTCPeerConnection, dc as RTCDataChannel, {} as AsyncTransferSession);
	return sender['lanes'].get(id)!;
}

// These cases cover the per-lane direct logic that paths above
// DIRECT_RATE_MAX_RTT_MS still use. directRate.test.ts covers the shared one.
beforeEach(() => {
	directRateSettings.enabled = false;
});
afterEach(() => {
	vi.useRealTimers();
	directRateSettings.enabled = true;
});

describe('bulk ICE route isolation', () => {
	it('ignores stale nominated pairs when the selected report is missing', async () => {
		const stats = report('new', 'tls', 8, 2);
		stats.delete('new');
		const path = await readConnectionPath({ getStats: async () => stats } as unknown as RTCPeerConnection);
		expect(path.pairId).toBeNull();
		expect(path.discards).toBeNull();
	});

	it('uses the lane route for TCP, UDP and direct caps and resets samples on pair changes', async () => {
		const sender = new HostFileSender();
		sender['currentCachedConn'] = { connectionType: 'Direct P2P', localRelayProtocol: null, rttMs: 2, transportDetail: 'UDP' };
		let stats = report('a', 'tls', 190, 300);
		const lane = attach(sender, async () => stats);
		await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
		expect(lane.minRttMs).toBe(190);
		expect(lane.highWater).toBe(RELAY_TCP_INIT_HIGH_WATER);
		const provenCap = () => {
			lane.lastAuthBytes += 1048576;
			lane.recentAuthRateBps = 10 * 1048576;
			return sender['getLaneOutstandingLimit'](lane);
		};
		expect(provenCap()).toBe(36);
		for (const n of [303, 1, 3]) {
			stats = report('a', 'tls', 260, n);
			await sender['refreshLanePath'](lane);
		}
		expect(sender['cumulativeDiscards']).toBe(5);
		expect(lane.discardPending).toBe(true);
		lane.relayWindow = { limit: 16, target: 18, lastChangeAt: performance.now(), reason: 'hold' };
		expect(sender['getLaneOutstandingLimit'](lane)).toBe(16);
		lane.ackP50Ms = 345;
		sender['remoteRelayProtocol'] = 'tls';
		stats = report('b', 'udp', 255, 500);
		await sender['refreshLanePath'](lane);
		expect(lane.minRttMs).toBe(255);
		expect(lane.relayWindow).toBeUndefined();
		expect(lane.discardPending).toBe(false);
		expect(lane.ackP50Ms).toBeNull();
		expect(lane.recentAuthRateBps).toBe(0);
		expect(sender['getLaneOutstandingLimit'](lane)).toBe(12);
		expect(provenCap()).toBe(48);
		stats = report('c', 'host', 1, 1);
		await sender['refreshLanePath'](lane);
		expect(lane.pacingRateBps).toBe(DIRECT_COLD_PACING_BPS);
		expect(provenCap()).toBe(96);
		expect(sender['cumulativeDiscards']).toBe(5);
		expect(lane.pathEpoch).toBe(3);
	});

	it('ignores late results from a replaced PC', async () => {
		const sender = new HostFileSender();
		let reply!: (stats: unknown) => void;
		const old = attach(sender, () => new Promise(resolve => { reply = resolve; }));
		const current = attach(sender, async () => report('active', 'host', 2, 1));
		reply(report('old', 'tcp', 200, 999));
		await vi.waitFor(() => expect(current.pathEpoch).toBe(1));
		expect(old.pathEpoch).toBe(0);
		expect(current.minRttMs).toBe(2);
	});

	it('relaxes a discard ceiling only after a clean interval with recent progress', async () => {
		const sender = new HostFileSender();
		let n = 0;
		const lane = attach(sender, async () => report('x', 'tcp', 2, n));
		await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
		vi.useFakeTimers();
		n++;
		await sender['refreshLanePath'](lane);
		const cap = lane.discardCeilingHw;
		await vi.advanceTimersByTimeAsync(10001);
		await sender['refreshLanePath'](lane);
		expect(lane.discardCeilingHw).toBe(cap);
		lane.lastAuthProgressAt = performance.now();
		lane.recentAuthRateBps = 500_000;
		await sender['refreshLanePath'](lane);
		expect(lane.discardCeilingHw).toBe(cap + 16384);
		expect(lane.highWater).toBe(cap);
	});

	it('probes only fast direct lanes with fresh delivery, spare buffers and credit', async () => {
		const sender = new HostFileSender();
		const lane = attach(sender, async () => report('x', 'host', 2, 0));
		await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
		lane.ackP50Ms = 12;
		sender['flowCreditBytes'] = sender['negotiatedMaxCreditBytes'];
		const probe = () => {
			lane.lastAuthBytes += 1048576;
			sender['probeDirectRate'](lane, lane.probeAuthAt + 200);
		};
		probe();
		expect(lane.pacingRateBps).toBe(DIRECT_COLD_PACING_BPS * 6);
		const prior = lane.pacingRateBps;
		lane.ackP50Ms = 120;
		probe();
		lane.ackP50Ms = 10;
		sender['flowCreditBytes'] = 0;
		probe();
		sender['flowCreditBytes'] = sender['negotiatedMaxCreditBytes'];
		lane.packetsDiscardedOnSend++;
		probe();
		expect(lane.pacingRateBps).toBe(prior);
	});

	it('limits the larger gain to startup and backs off batch size under pressure', async () => {
		const sender = new HostFileSender();
		let stats = report('near', 'host', 5, 0);
		const lane = attach(sender, async () => stats);
		await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
		sender['flowCreditBytes'] = sender['negotiatedMaxCreditBytes'];
		lane.ackP50Ms = 15;
		lane.lastAuthBytes += 1048576;
		lane.probeAuthAt = lane.openedAt + 2000;
		sender['probeDirectRate'](lane, lane.probeAuthAt + 200);
		expect(lane.pacingRateBps).toBe(DIRECT_COLD_PACING_BPS * 2);
		const limit = () => sender['directBatchLimit'](lane);
		expect(limit()).toBe(4);
		lane.pacingRateBps = 16 * 1024 * 1024;
		expect(limit()).toBe(8);
		sender['recoveryActive'] = true;
		expect(limit()).toBe(4);
		sender['recoveryActive'] = false;
		sender['receiverReorderBytes'] = sender['negotiatedMaxReorderBytes'];
		expect(limit()).toBe(4);
		sender['receiverReorderBytes'] = 0;
		lane.packetsDiscardedOnSend = 1;
		expect(limit()).toBe(4);
		stats = report('relay', 'udp', 2, 0);
		await sender['refreshLanePath'](lane);
		lane.pacingRateBps = 16 * 1024 * 1024;
		expect(limit()).toBe(4);
	});

	it.each(['cold', 'delivering', 'later spike', 'udp'])('handles late ICE timing on a %s lane', async (mode) => {
		const sender = new HostFileSender();
		const protocol = mode === 'udp' ? 'udp' : 'tcp';
		let rtt = mode === 'later spike' ? 45 : 0;
		const lane = attach(sender, async () => report('a', protocol, rtt, 0));
		await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
		const initial = lane.highWater;
		if (mode === 'delivering') lane.lastAuthBytes += 16320;
		lane.pacingRateBps = 500000;
		rtt = 380;
		await sender['refreshLanePath'](lane);
		expect(lane.highWater).toBe(mode === 'cold' ? 32 * 1024 : initial);
		expect(lane.pacingRateBps).toBe(500000);
		expect(lane.pathEpoch).toBe(1);
	});

	it('never expands a two-frame queue after a local discard', async () => {
		const sender = new HostFileSender();
		let drops = 0;
		const lane = attach(sender, async () => report('a', 'tcp', 390, drops));
		await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
		lane.highWater = 32 * 1024;
		drops++;
		await sender['refreshLanePath'](lane);
		expect(lane.highWater).toBe(32 * 1024);
		expect(lane.discardCeilingHw).toBe(32 * 1024);
	});

	it.each(['frozen', 'drain', 'ack', 'silent sibling', 'new send', 'udp', 'pending', 'complete'])(
		'checks isolated relay replacement after rescue (%s)', async (mode) => {
			const sender = new HostFileSender();
			const path = async () => report('selected', mode === 'udp' ? 'udp' : 'tcp', 390, 0);
			const lane = attach(sender, path, 6);
			const sibling = attach(sender, path, 2);
			await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
			const request = vi.fn(() => true);
			sender['onRequestLaneReplacement'] = request;
			const t = lane.openedAt + 7000;
			Object.assign(lane, { health: 'suspect', lastAuthBytes: 1000, lastAuthProgressAt: t,
				lastSentAt: t, highWater: 48 * 1024 });
			Object.assign(lane.dc, { bufferedAmount: 65448 });
			sibling.lastAuthBytes = 4096;
			const tick = (ms: number) => {
				if (mode !== 'silent sibling') sibling.lastAuthProgressAt = t + ms;
				sender['evaluateLaneHealthAndRecovery'](t + ms, 1, 0, false);
			};
			tick(3000);
			tick(5800);
			expect(request).not.toHaveBeenCalled();
			if (mode === 'ack') lane.lastAuthProgressAt = t + 5890;
			if (mode === 'new send') lane.lastSentAt = t + 5890;
			if (mode === 'drain') Object.assign(lane.dc, { bufferedAmount: 49086 });
			if (mode === 'pending') sender['outstandingChunks'].set('1:0', {
				key: '1:0', fileId: 1, chunkIndex: 0, bytes: Uint8Array.of(1), isFinal: false,
				firstSentAt: t, lastSentAt: t, lastLaneId: 6, attempts: 1
			});
			if (mode === 'complete') Object.assign(sender, {
				fileTransitionActive: true, currentTotalBytes: 1024, receiverConfirmedBytes: 1024
			});
			tick(5900);
			expect(request).toHaveBeenCalledTimes(mode === 'frozen' ? 1 : 0);
			if (mode === 'frozen') {
				expect(request).toHaveBeenCalledWith(6, 'quarantined_stall');
				tick(9000);
				expect(request).toHaveBeenCalledTimes(1);
			}
			if (mode === 'udp') {
				tick(9000);
				expect(request).toHaveBeenCalledTimes(1);
			}
		}
	);

	it.each(['delivered', 'stale', 'queued', 'reserved', 'outstanding', 'replacing', 'expired', 'udp'])(
		'reuses a recovered relay only before replacement and after unique delivery (%s)', async (mode) => {
			const sender = new HostFileSender();
			const lane = attach(sender, async () => report('selected', mode === 'udp' ? 'udp' : 'tcp', 385, 0));
			await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
			vi.useFakeTimers({ toFake: ['performance'] });
			vi.advanceTimersByTime(12000);
			const t = performance.now();
			Object.assign(lane, { health: 'quarantined', lastAuthBytes: 16320, quarantinedAt: t,
				lastAuthProgressAt: t - 5900,
				replacementRequested: mode === 'replacing' });
			if (mode === 'queued') Object.assign(lane.dc, { bufferedAmount: 16362 });
			if (mode === 'reserved') lane.reservedWireBytes = 16362;
			if (mode === 'outstanding') sender['outstandingChunks'].set('1:0', {
				key: '1:0', fileId: 1, chunkIndex: 0, bytes: Uint8Array.of(1), isFinal: false,
				firstSentAt: t, lastSentAt: t, lastLaneId: 1, attempts: 1
			});
			vi.advanceTimersByTime(420);
			const feedback = { type: 'progress', lane_auth_bytes: { 1: mode === 'stale' ? 16320 : 32640 } };
			const session = { openFrame: async () => ({
				header: { frame_type: FRAME_CONTROL }, plaintext: new TextEncoder().encode(JSON.stringify(feedback))
			}) } as unknown as AsyncTransferSession;
			await sender.handleReceiverControlFrame(session, new Uint8Array());
			const request = vi.fn(() => true);
			sender['onRequestLaneReplacement'] = request;
			sender['evaluateLaneHealthAndRecovery'](t + (mode === 'expired' ? 3000 : 630), 1, 0, false);
			expect(lane.health).toBe(mode === 'delivered' ? 'healthy' : 'quarantined');
			expect(lane.quarantinedAt).toBe(mode === 'delivered' ? 0 : t);
			expect(request).toHaveBeenCalledTimes(mode === 'delivered' || mode === 'replacing' ? 0 : 1);
		}
	);

	it('counts ownership through retry, orphaning, replacement, ACK and clear', () => {
		const chunks = new HostFileSender()['outstandingChunks'];
		const rec = { key: '1:0', lastLaneId: 1, fileId: 1, chunkIndex: 0, bytes: Uint8Array.of(1),
			firstSentAt: 0, lastSentAt: 0, attempts: 1, isFinal: false };
		chunks.set(rec.key, rec);
		chunks.move(rec, -1);
		expect(chunks.count(1)).toBe(0);
		chunks.move(rec, 2);
		chunks.set(rec.key, { ...rec, lastLaneId: 3 });
		expect(chunks.count(2)).toBe(0);
		expect(chunks.count(3)).toBe(1);
		chunks.delete(rec.key);
		chunks.delete(rec.key);
		expect(chunks.count(3)).toBe(0);
		chunks.set(rec.key, rec);
		chunks.clear();
		expect(chunks.count(2)).toBe(0);
	});
});

describe('long TURN TCP queue during startup', () => {
	it.each([120, 249, 250, 380])('starts from the selected pair at %i ms', async rtt => {
		const sender = new HostFileSender();
		let path = report('probe', 'tls', rtt, 0);
		const lane = attach(sender, async () => path, 1);
		await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
		expect(lane.highWater).toBe(rtt < 250 ? RELAY_TCP_INIT_HIGH_WATER : 32 * 1024);
		expect(lane.discardCeilingHw).toBeGreaterThan(lane.highWater);
		path = report('nearby', 'tcp', 120, 0);
		await sender['refreshLanePath'](lane);
		expect(lane.highWater).toBe(RELAY_TCP_INIT_HIGH_WATER);
		path = report('direct', 'host', 380, 0);
		await sender['refreshLanePath'](lane);
		expect(lane.highWater).toBe(DIRECT_COLD_HIGH_WATER);
		sender.cancel();
	});
});

describe('route during the primary handshake', () => {
	it.each(['connected', 'completed', 'checking', 'disconnected', 'failed'] as const)(
		'reads a selected TCP pair during DTLS only when ICE is ready (%s)', async iceConnectionState => {
			const getStats = vi.fn(async () => report('selected', 'tcp', 380, 0));
			const pc = { connectionState: 'connecting', iceConnectionState, getStats } as unknown as RTCPeerConnection;
			const path = await readConnectionPath(pc);
			const ready = iceConnectionState === 'connected' || iceConnectionState === 'completed';
			expect(getStats).toHaveBeenCalledTimes(ready ? 1 : 0);
			expect(path.details.connectionType).toBe(ready ? 'Secure Relay' : 'Connecting');
		}
	);
});

describe('long TCP admission budget', () => {
	it('bounds startup and late ACKs without changing the normal probe window', async () => {
		const sender = new HostFileSender();
		const lane = attach(sender, async () => report('long', 'tcp', 380, 0));
		await vi.waitFor(() => expect(lane.pathEpoch).toBe(1));
		const limit = () => sender['getLaneOutstandingLimit'](lane);
		// Slow start: four frames, then one more per authenticated frame.
		expect(limit()).toBe(4);
		expect(sender['getLaneOutstandingLimit'](lane, true)).toBe(12);
		lane.lastAuthBytes = 2 * CHUNK_PAYLOAD_BYTES;
		expect(limit()).toBe(6);
		lane.lastAuthBytes = 256 * 1024;
		expect(limit()).toBeGreaterThanOrEqual(14);
		lane.relayWindow = { limit: 16, target: 16, reason: 'hold', lastChangeAt: 100 };
		lane.ackLatenciesMs = [790, 820, 930, 1010];
		lane.ackP50Ms = 820;
		lane.recentAuthRateBps = 36 * 1024;
		expect(limit()).toBe(2);
		sender['negotiatedPayloadBytes'] = 8192;
		expect(limit()).toBe(3);
		lane.ackP50Ms = 750;
		expect(limit()).toBe(16);
		lane.ackP50Ms = 850;
		lane.recentAuthRateBps = 128 * 1024;
		expect(limit()).toBe(16);
	});
});

describe('long TCP relay lanes after an SCTP timeout', () => {
	async function relayLanes() {
		const sender = new HostFileSender();
		const lanes = [1, 2, 3].map((id) => attach(sender, async () => report('long' + id, 'tcp', 380, 0), id));
		await vi.waitFor(() => expect(lanes.every((l) => l.pathEpoch === 1)).toBe(true));
		const replaced: Array<[number, string]> = [];
		sender['onRequestLaneReplacement'] = (laneId: number, reason: string) => {
			replaced.push([laneId, reason]);
			return true;
		};
		sender['currentTotalBytes'] = 64 * 1024 * 1024;
		sender['currentGoodputBps'] = 2 * 1024 * 1024;
		for (const lane of lanes) {
			Object.assign(lane, { relayStartDone: true, pathStartedAt: 0, minRttMs: 380, highWater: 32 * 1024,
				recentAuthRateBps: 420 * 1024 });
		}
		return { sender, lanes, replaced };
	}

	it('replaces a lane stuck below half its siblings with a full browser queue', async () => {
		const { sender, lanes, replaced } = await relayLanes();
		Object.assign(lanes[1], { recentAuthRateBps: 150 * 1024 });
		lanes[1].dc = Object.assign(lanes[1].dc, { bufferedAmount: 32 * 1024 });
		let now = 10_000;
		for (; now < 30_000 && !replaced.length; now += 250) sender['recycleCrippledRelayLanes'](now);
		expect(replaced).toEqual([[2, 'relay_recycle']]);
		// The EWMA needs about five seconds of full queue, then the hold time.
		expect(now).toBeGreaterThan(18_000);
		expect(lanes[1].health).toBe('quarantined');
		expect(lanes[0].health).toBe('healthy');
	});

	it('keeps a slow lane whose queue drains, and stops near the end of the file', async () => {
		const { sender, lanes, replaced } = await relayLanes();
		Object.assign(lanes[1], { recentAuthRateBps: 150 * 1024 });
		for (let now = 10_000; now < 40_000; now += 250) sender['recycleCrippledRelayLanes'](now);
		expect(replaced).toEqual([]);
		lanes[1].dc = Object.assign(lanes[1].dc, { bufferedAmount: 32 * 1024 });
		sender['receiverConfirmedBytes'] = 60 * 1024 * 1024;
		for (let now = 40_000; now < 70_000; now += 250) sender['recycleCrippledRelayLanes'](now);
		expect(replaced).toEqual([]);
	});

	it('caps a late lane only when the whole relay is narrow', async () => {
		const { sender, lanes } = await relayLanes();
		const lane = lanes[1];
		Object.assign(lane, { relayWindow: { limit: 20, target: 20, reason: 'hold', lastChangeAt: 0 },
			ackLatenciesMs: [900, 950, 1000, 1100], ackP50Ms: 1000, recentAuthRateBps: 60 * 1024,
			lastAuthBytes: 1024 * 1024 });
		expect(sender['getLaneOutstandingLimit'](lane)).toBe(20);
		for (const l of lanes) l.recentAuthRateBps = 60 * 1024;
		expect(sender['getLaneOutstandingLimit'](lane)).toBeLessThan(5);
	});
});

describe('WebSocket relay lane window', () => {
	function relayLane() {
		const sender = new HostFileSender();
		const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0 });
		expect(sender.attachLane(1, {} as RTCPeerConnection, dc as RTCDataChannel, {} as AsyncTransferSession, true)).toBe(true);
		return { sender, lane: sender['lanes'].get(1)! };
	}

	it('starts at 4 MiB, then keeps twice the rate-delay product of the lane', () => {
		const { sender, lane } = relayLane();
		// A small credit keeps the even-share floor below the product here.
		sender['negotiatedMaxCreditBytes'] = 1024 * 1024;
		const limit = () => sender['getLaneOutstandingLimit'](lane);
		expect(lane.relayWs).toBe(true);
		expect(limit()).toBe(256);
		Object.assign(lane, { lastAuthBytes: 1024 * 1024, recentAuthRateBps: 3 * 1024 * 1024, ackP25Ms: 1100, ackP50Ms: 1200 });
		// 2 x 3 MiB/s x 1.1 s / 16,320 B
		expect(limit()).toBe(Math.ceil(2 * 3 * 1024 * 1024 * 1.1 / CHUNK_PAYLOAD_BYTES));
	});

	it('gives lanes that keep up an even share of credit and bounds one that falls behind', () => {
		const sender = new HostFileSender();
		const lanes = [1, 2].map((id) => {
			const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0 });
			sender.attachLane(id, {} as RTCPeerConnection, dc as RTCDataChannel, {} as AsyncTransferSession, true);
			return sender['lanes'].get(id)!;
		});
		sender['negotiatedMaxCreditBytes'] = 16 * 1024 * 1024;
		const limit = (i: number) => sender['getLaneOutstandingLimit'](lanes[i]);
		for (const lane of lanes) {
			Object.assign(lane, { lastAuthBytes: 1024 * 1024, recentAuthRateBps: 3_000_000, ackP25Ms: 500, ackP50Ms: 900 });
		}
		expect(limit(0)).toBe(Math.floor(8 * 1024 * 1024 / CHUNK_PAYLOAD_BYTES));
		// One lane now delivers 0.5 MB/s with 10 s ACKs: about two ACK cycles of it.
		Object.assign(lanes[1], { recentAuthRateBps: 500_000, relayPeakBps: 500_000, ackP50Ms: 10_000 });
		expect(limit(1)).toBe(Math.max(48, Math.ceil(2 * 500_000 * 0.5 / CHUNK_PAYLOAD_BYTES)));
		expect(limit(0)).toBe(Math.floor(8 * 1024 * 1024 / CHUNK_PAYLOAD_BYTES));
	});

	it('keeps the first window while the rate is unknown or nothing queues up in the lane', () => {
		const { sender, lane } = relayLane();
		const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0 });
		sender.attachLane(2, {} as RTCPeerConnection, dc as RTCDataChannel, {} as AsyncTransferSession, true);
		const late = sender['lanes'].get(2)!;
		sender['negotiatedMaxCreditBytes'] = 16 * 1024 * 1024;
		const limit = () => sender['getLaneOutstandingLimit'](late);
		Object.assign(lane, { lastAuthBytes: 1024 * 1024, recentAuthRateBps: 12_000_000, ackP25Ms: 230, ackP50Ms: 250 });
		// Its first confirmations have just arrived and say nothing about its speed yet.
		Object.assign(late, { lastAuthBytes: 65_536, recentAuthRateBps: 180_000 });
		expect(limit()).toBe(256);
		Object.assign(late, { recentAuthRateBps: 2_000_000, ackP25Ms: 240, ackP50Ms: 400 });
		expect(limit()).toBe(256);
		// Data queues up in it: twice what it delivers per cycle, no more.
		Object.assign(late, { relayPeakBps: 2_000_000, ackP50Ms: 3_000 });
		expect(limit()).toBe(Math.ceil(2 * 2_000_000 * 0.25 / CHUNK_PAYLOAD_BYTES));
	});

	it('remembers the lowest ACK delay and the peak rate', () => {
		const { sender, lane } = relayLane();
		sender['negotiatedMaxCreditBytes'] = 1024 * 1024;
		const limit = () => sender['getLaneOutstandingLimit'](lane);
		Object.assign(lane, { lastAuthBytes: 1024 * 1024, recentAuthRateBps: 2 * 1024 * 1024, ackP25Ms: 500, ackP50Ms: 600 });
		const first = limit();
		// A queue now inflates the ACKs and the rate sample dips.
		Object.assign(lane, { recentAuthRateBps: 1024 * 1024, ackP25Ms: 2000, ackP50Ms: 2100 });
		expect(limit()).toBe(first);
	});
});
