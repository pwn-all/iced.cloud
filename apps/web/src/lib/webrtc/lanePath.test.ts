import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { HostFileSender } from './transferEngine';
import { readConnectionPath, DIRECT_COLD_PACING_BPS, RELAY_TCP_INIT_HIGH_WATER } from './protocolFrames';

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

afterEach(() => vi.useRealTimers());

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
		lane.ackP50Ms = 345;
		sender['remoteRelayProtocol'] = 'tls';
		stats = report('b', 'udp', 255, 500);
		await sender['refreshLanePath'](lane);
		expect(lane.minRttMs).toBe(255);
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
