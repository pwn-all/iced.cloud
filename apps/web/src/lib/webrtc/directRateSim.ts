/**
 * Discrete-time model of direct bulk lanes for tuning `DirectRateController`.
 *
 * Each lane is an SCTP association with NewReno-style congestion control
 * (ten-packet initial window, +1 MTU per two acknowledged packets in slow
 * start, +1 MTU per window in congestion avoidance, halving on loss with
 * a one-RTT repair, ordered delivery). All lanes share one tail-drop
 * bottleneck with a fixed propagation delay. The application keeps at most
 * `localFrames` frames queued per lane, honors the controller's pacing rate
 * and window, and the receiver confirms frames in batches.
 *
 * It ignores browser timer jitter, receiver CPU and timeouts, so use it to
 * compare controller variants, then confirm in browsers.
 */
import { DirectRateController, type DirectSendStamp } from './directRate';

const MTU = 1_191;
const PACKET_WIRE = 1_270;

interface Frame {
	id: number;
	bytes: number;
	packetsLeft: number;
	packetsDone: number;
	stamp: DirectSendStamp;
	lane: number;
	lost: boolean;
}

interface Lane {
	cwnd: number;
	ssthresh: number;
	inflightPackets: number;
	local: Frame[];
	sending: Frame[];
	order: Frame[];
	ackedSinceGrowth: number;
	recoverUntil: number;
}

interface Packet {
	frame: Frame;
	lane: number;
	at: number;
}

export interface SimOptions {
	mbit: number;
	rttMs: number;
	bufferMs: number;
	ms: number;
	lanes?: number;
	frameBytes?: number;
	ackEvery?: number;
	lossRate?: number;
	seed?: number;
	/** Extra receiver-side delay before each confirmation batch, uniform 0..ackDelayMs. */
	ackDelayMs?: number;
	trace?: (line: string) => void;
}

export interface SimResult {
	deliveredBytes: number;
	drops: number;
	maxQueueMs: number;
	mbitAt: number[];
	mode: string;
	controller: DirectRateController;
}

export function simulateDirectLanes(o: SimOptions): SimResult {
	const frameBytes = o.frameBytes ?? 65_472;
	const packetsPerFrame = Math.ceil(frameBytes / (MTU - 28));
	const capacity = (o.mbit * 1e6) / 8 / 1000 / PACKET_WIRE; // packets per ms
	const bufferPackets = Math.max(8, Math.floor(capacity * o.bufferMs));
	const laneCount = o.lanes ?? 4;
	const ackEvery = o.ackEvery ?? 2;
	let seed = o.seed ?? 7;
	const rand = () => ((seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648) / 2_147_483_648);
	const cc = new DirectRateController();
	cc.setPathRtt(o.rttMs);
	const lanes: Lane[] = Array.from({ length: laneCount }, () => ({
		cwnd: 10 * MTU, ssthresh: Infinity, inflightPackets: 0, local: [], sending: [], order: [],
		ackedSinceGrowth: 0, recoverUntil: 0
	}));
	const queue: Packet[] = [];
	const wire: Packet[] = [];
	const repairs: Packet[] = [];
	// SCTP acknowledgments travel back for another half RTT.
	const sacks: Packet[] = [];
	let service = 0;
	let nextFrame = 0;
	let nextSend = 0;
	let appInflight = 0;
	let drops = 0;
	let delivered = 0;
	let maxQueue = 0;
	const confirmed: Frame[] = [];
	const pendingAcks: Array<{ f: Frame; at: number }> = [];
	const mbitAt: number[] = [];
	let lastSecondBytes = 0;

	const netInflight = () => appInflight - lanes.reduce((n, l) => n + l.local.reduce((m, f) => m + f.bytes, 0), 0);

	for (let now = 1; now <= o.ms; now++) {
		// Bottleneck
		service += capacity;
		while (queue.length && service >= 1) {
			const p = queue.shift()!;
			service -= 1;
			wire.push({ ...p, at: now + o.rttMs / 2 });
		}
		if (!queue.length) service = Math.min(service, 1);
		// Arrivals at the receiver (acknowledged half an RTT later)
		while (wire.length && wire[0].at <= now) {
			const p = wire.shift()!;
			p.frame.packetsDone++;
			sacks.push({ ...p, at: now + o.rttMs / 2 });
		}
		while (sacks.length && sacks[0].at <= now) {
			const p = sacks.shift()!;
			const lane = lanes[p.lane];
			// RFC 4960 7.2.1: grow only while the window is fully used, that is,
			// while the association has data waiting for window space.
			const fullyUsed = lane.local.length > 0 || lane.sending.length > 0 ||
				lane.inflightPackets * MTU + MTU >= lane.cwnd;
			lane.inflightPackets--;
			if (!fullyUsed) continue;
			// Window growth on acknowledgment
			if (lane.cwnd < lane.ssthresh) {
				lane.ackedSinceGrowth++;
				if (lane.ackedSinceGrowth >= 2) {
					lane.cwnd += MTU;
					lane.ackedSinceGrowth = 0;
				}
			} else {
				lane.ackedSinceGrowth += MTU;
				if (lane.ackedSinceGrowth >= lane.cwnd) {
					lane.cwnd += MTU;
					lane.ackedSinceGrowth = 0;
				}
			}
		}
		while (repairs.length && repairs[0].at <= now) {
			const p = repairs.shift()!;
			p.frame.packetsDone++;
			sacks.push({ ...p, at: now + o.rttMs / 2 });
		}
		sacks.sort((a, b) => a.at - b.at);
		// Ordered delivery and batched confirmations
		for (const lane of lanes) {
			while (lane.order.length && lane.order[0].packetsDone >= packetsPerFrame) {
				const f = lane.order.shift()!;
				confirmed.push(f);
			}
		}
		if (confirmed.length >= ackEvery) {
			const at = now + o.rttMs / 2 + (o.ackDelayMs ? rand() * o.ackDelayMs : 0);
			for (const f of confirmed.splice(0)) pendingAcks.push({ f, at });
		}
		pendingAcks.sort((a, b) => a.at - b.at);
		while (pendingAcks.length && pendingAcks[0].at <= now) {
			const batch: Frame[] = [];
			while (pendingAcks.length && pendingAcks[0].at <= now) batch.push(pendingAcks.shift()!.f);
			for (const f of batch) {
				cc.onDelivered(f.stamp, f.bytes, now, !f.lost);
				appInflight -= f.bytes;
				delivered += f.bytes;
			}
			const prevBw = cc.snapshot().btlBwBps;
			cc.onAckBatchEnd(now, netInflight());
			if (o.trace && cc.snapshot().btlBwBps > prevBw * 1.05) {
				const x = cc as unknown as Record<string, number>;
				o.trace(`  bw ${(prevBw * 8 / 1e6).toFixed(1)}->${(cc.snapshot().btlBwBps * 8 / 1e6).toFixed(1)}Mb at ${now} roundRate=${(x.lastRoundRate * 8 / 1e6).toFixed(1)} rtt=${x.minRtt} burstUntil=${x.burstUntil} delivered=${delivered} batch=${batch.length}`);
			}
		}
		// SCTP transmission from each lane's queue
		for (let li = 0; li < lanes.length; li++) {
			const lane = lanes[li];
			while (lane.inflightPackets * MTU + MTU <= lane.cwnd) {
				if (!lane.sending.length) {
					const f = lane.local.shift();
					if (!f) break;
					lane.sending.push(f);
				}
				const f = lane.sending[0];
				f.packetsLeft--;
				lane.inflightPackets++;
				const lossy = o.lossRate !== undefined && rand() < o.lossRate;
				if (queue.length >= bufferPackets || lossy) {
					if (!lossy) drops++;
					f.lost = true;
					if (now >= lane.recoverUntil) {
						lane.ssthresh = Math.max(4 * MTU, lane.cwnd / 2);
						lane.cwnd = lane.ssthresh;
						lane.recoverUntil = now + o.rttMs;
					}
					repairs.push({ frame: f, lane: li, at: now + 1.5 * o.rttMs + queue.length / capacity });
					repairs.sort((a, b) => a.at - b.at);
				} else {
					queue.push({ frame: f, lane: li, at: 0 });
				}
				if (f.packetsLeft <= 0) lane.sending.shift();
			}
		}
		maxQueue = Math.max(maxQueue, queue.length);
		// Application sender
		const hw = cc.getMode() === 'startup' ? 2 : 1;
		if (now < nextSend) cc.noteBlocked(true, 1);
		else if (netInflight() + frameBytes > cc.cwndBytes() || lanes.every((l) => l.local.length >= hw)) cc.noteBlocked(false, 1);
		while (now >= nextSend && netInflight() + frameBytes <= cc.cwndBytes()) {
			let best: Lane | null = null;
			let bestScore = Infinity;
			for (const lane of lanes) {
				if (lane.local.length >= hw) continue;
				const score = lane.local.length * 10 + lane.order.length;
				if (score < bestScore) {
					best = lane;
					bestScore = score;
				}
			}
			if (!best) break;
			const stamp = cc.onSend(now, netInflight());
			const f: Frame = {
				id: nextFrame++, bytes: frameBytes, packetsLeft: packetsPerFrame, packetsDone: 0,
				stamp, lane: lanes.indexOf(best), lost: false
			};
			best.local.push(f);
			best.order.push(f);
			appInflight += frameBytes;
			nextSend = Math.max(nextSend, now - 4) + (frameBytes * 1000) / cc.pacingRateBps();
		}
		if (o.trace && now % 200 === 0) {
			const sn = cc.snapshot();
			o.trace(`t=${now} ${sn.mode} bw=${(sn.btlBwBps * 8 / 1e6).toFixed(1)}Mb pace=${(sn.pacingRateBps * 8 / 1e6).toFixed(1)} cwnd=${Math.round(sn.cwndBytes / 1024)}K net=${Math.round(netInflight() / 1024)}K sctp=${lanes.map((l) => Math.round(l.cwnd / 1024)).join('/')}K q=${(queue.length / capacity).toFixed(0)}ms rnd=${sn.rounds}`);
		}
		if (now % 1000 === 0) {
			mbitAt.push(Math.round(((delivered - lastSecondBytes) * 8) / 1e5) / 10);
			lastSecondBytes = delivered;
		}
	}
	return {
		deliveredBytes: delivered,
		drops,
		maxQueueMs: maxQueue / capacity,
		mbitAt,
		mode: cc.getMode(),
		controller: cc
	};
}
