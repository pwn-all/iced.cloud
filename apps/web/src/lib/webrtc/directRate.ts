/**
 * Iced Rate Control (IRC): one delivery-rate controller for all
 * direct (non-relay) bulk lanes to a peer.
 *
 * Chromium's dcSCTP runs NewReno per association. Its slow start reaches line
 * rate within a few RTTs, but one burst loss at the bottleneck halves the
 * window, then congestion avoidance adds one MTU per RTT and repeated losses
 * end in retransmission timeouts. Lab measurements at 70 ms and 100 Mbit/s:
 * an unpaced association averaged 5.6 Mbit/s over 64 MiB, a fixed 88 Mbit/s
 * pacer with an unbounded local queue 15.7, the same pacer with at most one
 * queued frame per association 80 Mbit/s and no drops.
 *
 * So the browser queue of every lane stays near one frame, which keeps SCTP
 * application-limited, and this controller alone decides the rate:
 *
 * - Estimate bandwidth from deliveries over a full round and a longer window.
 * - Leave startup on loss or when delivery stops growing fast enough.
 * - After draining, probe periodically and back off on loss or when delivery
 *   persistently falls behind pacing.
 *
 * The controller never changes framing, crypto or receiver limits. Receiver
 * credit, reorder lead and retransmission keep their existing checks.
 */

export type DirectRateMode = 'startup' | 'drain' | 'cruise';

export interface DirectSendStamp {
	delivered: number;
	deliveredTime: number;
	firstSentTime: number;
	sentTime: number;
	appLimited: boolean;
}

export interface DirectRateSnapshot {
	mode: DirectRateMode;
	btlBwBps: number;
	minRttMs: number;
	pacingRateBps: number;
	cwndBytes: number;
	rounds: number;
	samples: number;
	congestion: number;
	medianRttMs: number;
}

/** Startup window gain. SCTP slow start grows about 1.5x per RTT, so this rarely binds before the pipe fills. */
export const DIRECT_STARTUP_GAIN = 2;
/** Startup lets SCTP slow start run at its own pace. The window bounds the overshoot. */
const STARTUP_PACING_GAIN = 2.5;
const DRAIN_GAIN = 0.5;
const CWND_GAIN = 2;
const PROBE_UP_GAIN = 1.25;
/**
 * Drains part of what a probe queued. A deeper drain would leave the SCTP
 * associations without data, and their windows stop growing.
 */
const PROBE_DOWN_GAIN = 0.9;
/** Multiplicative decrease of the estimate on loss. */
const BW_BETA = 0.85;
/** A probe that raised delivery by 10% probes again on the next round. */
const PROBE_GROWTH = 1.1;
/** Rounds at the estimate between probes. */
const CRUISE_ROUNDS = 6;
const BW_WINDOW_ROUNDS = 10;
/** Keep a wall-clock floor so short LAN rounds do not forget the peak within milliseconds. */
const BW_WINDOW_MIN_MS = 2_000;
const MIN_RTT_WINDOW_MS = 10_000;
const FULL_BW_GROWTH = 1.25;
const FULL_BW_ROUNDS = 2;
/** First window before any sample: four 64 KiB frames per lane on a four-lane start. */
export const DIRECT_INITIAL_CWND_BYTES = 512 * 1024;
const MIN_CWND_BYTES = 256 * 1024;
const DEFAULT_RTT_MS = 100;
const MIN_PACING_BPS = 256 * 1024;
const MAX_PACING_BPS = 1600 * 1024 * 1024;
const FEEDBACK_GAP_WINDOW_MS = 2_000;
const DELIVERY_LOG_MS = 5_000;
const WINDOW_MIN_MS = 50;
const STARTUP_DAMP_BYTES = 1024 * 1024;
const PACE_GAP_RATIO = 0.93;
const STARTUP_DAMPED_GAIN = 1.35;
const DAMPED_FULL_BW_GROWTH = 1.12;

interface BwSample {
	round: number;
	at: number;
	bw: number;
}

export class DirectRateController {
	private mode: DirectRateMode = 'startup';
	private delivered = 0;
	private deliveredTime = 0;
	private firstSentTime = 0;
	private appLimitedUntil = 0;
	private bwSamples: BwSample[] = [];
	private btlBw = 0;
	private minRtt = Infinity;
	private minRttAt = 0;
	private pathRtt: number | null = null;
	private rounds = 0;
	private nextRoundDelivered = 0;
	private roundStartAt = 0;
	private fullBw = 0;
	private fullBwCount = 0;
	private samples = 0;
	private congestionEvents = 0;
	// Current round
	private roundMaxBw = 0;
	private roundAppLimited = false;
	private roundLoss = false;
	// Cruise cycle: 0 = probe up, 1 = probe down, 2.. = cruise
	private cycleRound = 0;
	private probeBaseBw = 0;
	// Recent confirmation delays of first attempts, for the median
	private rttRing: number[] = [];
	private rttRingPos = 0;
	// Feedback gaps
	private lastBatchAt = 0;
	private feedbackGaps: Array<{ at: number; gap: number }> = [];
	// Delivered total at each receiver confirmation, for windowed rates
	private deliveryLog: Array<{ t: number; d: number; limited: boolean }> = [];
	private batchAppLimited = false;
	private roundStarted = false;
	private localAllowance = 0;
	private roundStartDelivered = 0;
	/** Until then, rate samples may contain a burst released by an SCTP repair. */
	private burstUntil = 0;
	// Time in the current round when only pacing held the sender back, and
	// when the window, browser queues or the receiver did.
	private paceLimitedMs = 0;
	private otherLimitedMs = 0;
	private paceGapRounds = 0;
	private lastRoundRate = 0;
	private probeRounds = 0;

	constructor(private readonly initialCwnd = DIRECT_INITIAL_CWND_BYTES) {}

	/** Candidate-pair RTT seeds the first rate before any confirmation. */
	setPathRtt(rttMs: number | null): void {
		if (rttMs !== null && Number.isFinite(rttMs) && rttMs > 0) {
			this.pathRtt = this.pathRtt === null ? rttMs : Math.min(this.pathRtt, rttMs);
		}
	}

	onSend(now: number, inflightBytes: number): DirectSendStamp {
		if (inflightBytes <= 0) {
			// Restart the rate interval after an idle period so idle time is not counted.
			this.firstSentTime = now;
			this.deliveredTime = now;
		}
		if (this.appLimitedUntil > 0 && this.delivered >= this.appLimitedUntil) this.appLimitedUntil = 0;
		return {
			delivered: this.delivered,
			deliveredTime: this.deliveredTime,
			firstSentTime: this.firstSentTime,
			sentTime: now,
			appLimited: this.appLimitedUntil > 0
		};
	}

	/** Report why the sender waited: only pacing, or anything else. */
	noteBlocked(byPacing: boolean, ms: number): void {
		if (!(ms > 0)) return;
		if (byPacing) this.paceLimitedMs += ms;
		else this.otherLimitedMs += ms;
	}

	/** The receiver, the source or a file boundary limits sending, not this controller. */
	markAppLimited(inflightBytes: number): void {
		this.appLimitedUntil = Math.max(1, this.delivered + Math.max(0, inflightBytes));
	}

	/**
	 * A lane stalled behind a retransmission or a local socket dropped data.
	 */
	onLossSignal(): void {
		this.roundLoss = true;
	}

	/** One newly confirmed frame. Call `onAckBatchEnd` after the feedback message. */
	onDelivered(stamp: DirectSendStamp | undefined, bytes: number, now: number, firstAttempt: boolean): void {
		this.delivered += bytes;
		this.deliveredTime = now;
		if (!stamp) return;
		if (firstAttempt) {
			// bufferedAmount falls when dcSCTP accepts a message, not when it leaves,
			// so the send time is the only reliable reference.
			const from = stamp.sentTime;
			// The ICE RTT on the same 5-tuple bounds any real confirmation delay.
			// A shorter sample comes from a late bufferedAmount update.
			const floor = this.pathRtt !== null ? 0.85 * this.pathRtt : 0;
			if (now >= from && now - from >= floor) {
				const rtt = Math.max(0.5, now - from);
				// Ordered delivery holds frames behind a lost packet and releases
				// them at once after the repair. That burst is not path capacity.
				if (Number.isFinite(this.minRtt) && rtt > 2 * this.minRtt + 20) {
					this.burstUntil = Math.max(this.burstUntil, now + 2 * this.minRtt + 50);
				}
				if (rtt <= this.minRtt || now - this.minRttAt > MIN_RTT_WINDOW_MS) {
					this.minRtt = rtt;
					this.minRttAt = now;
				}
				if (this.rttRing.length < 64) this.rttRing.push(rtt);
				else this.rttRing[this.rttRingPos++ % 64] = rtt;
			}
		}
		if (stamp.appLimited) this.batchAppLimited = true;
		if (stamp.delivered >= this.nextRoundDelivered) {
			this.nextRoundDelivered = this.delivered;
			this.roundStarted = true;
		}
	}

	/**
	 * Frames queued in the browser per lane are not in the network but count
	 * as sent. The engine reports how much it lets the lanes hold.
	 */
	setLocalAllowance(bytes: number): void {
		this.localAllowance = Math.max(0, bytes);
	}

	onAckBatchEnd(now: number, inflightBytes: number): void {
		if (this.lastBatchAt > 0) {
			this.feedbackGaps.push({ at: now, gap: now - this.lastBatchAt });
			while (this.feedbackGaps.length > 1 && now - this.feedbackGaps[0].at > FEEDBACK_GAP_WINDOW_MS) {
				this.feedbackGaps.shift();
			}
		}
		this.lastBatchAt = now;
		this.deliveryLog.push({ t: now, d: this.delivered, limited: this.batchAppLimited });
		if (this.batchAppLimited) this.roundAppLimited = true;
		this.batchAppLimited = false;
		while (this.deliveryLog.length > 2 && now - this.deliveryLog[1].t > DELIVERY_LOG_MS) this.deliveryLog.shift();
		if (this.appLimitedUntil > 0 && this.delivered >= this.appLimitedUntil) this.appLimitedUntil = 0;
		if (this.roundStarted) {
			this.roundStarted = false;
			this.sampleWindowRate(now);
			// Exact delivery during the round. Noisier than the window, but it
			// shows the effect of the previous round's rate without dilution.
			const dt = now - this.roundStartAt;
			this.lastRoundRate = this.roundStartAt > 0 && dt > 0
				? ((this.delivered - this.roundStartDelivered) * 1000) / dt : 0;
			// A full round of exact delivery is as good a sample as the window.
			if (this.lastRoundRate > 0 && dt >= this.rttMs() && now >= this.burstUntil &&
				(!this.roundAppLimited || this.lastRoundRate > this.btlBw)) {
				this.updateBw(this.lastRoundRate, now);
			}
			this.roundStartDelivered = this.delivered;
			this.endRound(now);
		} else if (this.mode === 'drain' && inflightBytes <= this.bdp() + this.extraBytes()) {
			this.enterCruise();
		}
	}

	/**
	 * One bandwidth sample per round: delivery between two confirmations at
	 * least two RTTs or eight confirmation intervals apart. Single
	 * confirmations batch up to 256 KiB, so shorter spans overstate the rate.
	 */
	private sampleWindowRate(now: number): void {
		const span = Math.max(2 * this.rttMs(), 8 * this.feedbackGapP75(), WINDOW_MIN_MS);
		let from = -1;
		for (let i = this.deliveryLog.length - 2; i >= 0; i--) {
			if (now - this.deliveryLog[i].t >= span) {
				from = i;
				break;
			}
		}
		if (from < 0) return;
		const start = this.deliveryLog[from];
		let limited = false;
		for (let i = from + 1; i < this.deliveryLog.length; i++) limited ||= this.deliveryLog[i].limited;
		const bw = ((this.delivered - start.d) * 1000) / (now - start.t);
		if (!Number.isFinite(bw) || bw <= 0) return;
		this.samples++;
		this.roundMaxBw = Math.max(this.roundMaxBw, bw);
		if (now >= this.burstUntil && (!limited || bw >= this.btlBw)) this.updateBw(bw, now);
	}

	private endRound(now: number): void {
		this.rounds++;
		if (this.roundLoss) this.congestionEvents++;
		if (this.mode === 'startup') {
			if (this.roundLoss) {
				this.enterDrain();
			} else if (!this.roundAppLimited && this.lastRoundRate > 0) {
				const rate = Math.max(this.lastRoundRate, this.btlBw);
				const growth = this.bdp() < STARTUP_DAMP_BYTES ? FULL_BW_GROWTH : DAMPED_FULL_BW_GROWTH;
				if (rate >= this.fullBw * growth) {
					this.fullBw = rate;
					this.fullBwCount = 0;
				} else if (++this.fullBwCount >= FULL_BW_ROUNDS) {
					this.enterDrain();
				}
			}
		} else if (this.mode === 'drain') {
			this.enterCruise();
		} else {
			if (this.roundLoss) {
				// The estimate exceeds what the path delivers now. A round behind a
				// retransmission delivers little, so decrease multiplicatively instead
				// of adopting that round's rate. Drain before the next probe.
				this.resetBw(Math.max(Math.min(this.roundMaxBw, this.btlBw), BW_BETA * this.btlBw), now);
				this.cycleRound = 1;
			} else if (this.cycleRound === 0) {
				// SCTP grows its own window only while it has data waiting, so a
				// probe must be sustained: keep it while each round delivers 10%
				// more than the best before. Its effect shows a round later, so
				// give it at least two rounds.
				this.probeRounds++;
				if (this.lastRoundRate >= PROBE_GROWTH * this.probeBaseBw) {
					this.probeBaseBw = this.lastRoundRate;
					if (this.lastRoundRate > this.btlBw) this.updateBw(this.lastRoundRate, now);
					this.probeRounds = 1;
				} else if (this.probeRounds >= 2) {
					this.cycleRound = 1;
				}
			} else if (this.cycleRound === 1) {
				this.cycleRound = 2;
			} else {
				// Sent at the pace all round, yet delivered clearly less: the
				// estimate is above capacity and the excess is queueing.
				const roundMs = Math.max(1, now - this.roundStartAt);
				const paceBound = this.paceLimitedMs > 0.5 * roundMs && this.otherLimitedMs < 0.2 * roundMs &&
					!this.roundAppLimited;
				const gap = paceBound && this.lastRoundRate > 0 && this.lastRoundRate < PACE_GAP_RATIO * this.pacingRateBps();
				this.paceGapRounds = gap ? this.paceGapRounds + 1 : 0;
				if (this.paceGapRounds >= 2) {
					this.resetBw(Math.max(this.lastRoundRate, BW_BETA * this.btlBw), now);
					this.paceGapRounds = 0;
				}
				this.cycleRound = (this.cycleRound + 1) % (CRUISE_ROUNDS + 2);
				if (this.cycleRound === 0) {
					this.probeBaseBw = Math.max(this.btlBw, this.lastRoundRate);
					this.probeRounds = 0;
				}
			}
		}
		this.paceLimitedMs = 0;
		this.otherLimitedMs = 0;
		this.roundMaxBw = 0;
		this.roundAppLimited = false;
		this.roundLoss = false;
		this.roundStartAt = now;
	}

	private enterDrain(): void {
		this.mode = 'drain';
	}

	private enterCruise(): void {
		this.mode = 'cruise';
		// Begin with the drain phase, then cruise, before the first probe.
		this.cycleRound = 1;
		this.probeBaseBw = this.btlBw;
	}

	private updateBw(bw: number, now: number): void {
		const last = this.bwSamples[this.bwSamples.length - 1];
		if (last && last.round === this.rounds) {
			if (bw > last.bw) {
				last.bw = bw;
				last.at = now;
			}
		} else {
			this.bwSamples.push({ round: this.rounds, at: now, bw });
		}
		while (this.bwSamples.length > 1) {
			const oldest = this.bwSamples[0];
			if (this.rounds - oldest.round < BW_WINDOW_ROUNDS || now - oldest.at < BW_WINDOW_MIN_MS) break;
			this.bwSamples.shift();
		}
		let max = 0;
		for (const sample of this.bwSamples) max = Math.max(max, sample.bw);
		this.btlBw = max;
	}

	private resetBw(bw: number, now: number): void {
		this.bwSamples = [{ round: this.rounds, at: now, bw }];
		this.btlBw = bw;
	}

	private minRttFloor(): number {
		if (Number.isFinite(this.minRtt)) return this.minRtt;
		return this.pathRtt ?? 0;
	}

	private rttMs(): number {
		if (Number.isFinite(this.minRtt)) return Math.max(1, this.minRtt);
		return this.pathRtt ?? DEFAULT_RTT_MS;
	}

	/** Path RTT for the BDP: the ICE RTT, which excludes receiver and feedback delay. */
	private pathRttMs(): number {
		return this.pathRtt ?? this.rttMs();
	}

	private bdp(): number {
		return this.btlBw > 0 ? (this.btlBw * this.pathRttMs()) / 1000 : this.initialCwnd;
	}

	/**
	 * Bytes delivered but not yet confirmed: receiver processing and feedback
	 * batching beyond the path RTT, at most half the RTT plus 20 ms.
	 */
	private extraBytes(): number {
		const path = this.pathRttMs();
		// The receiver confirms in batches (every 256 KiB of small frames), so the
		// typical confirmation delay, not the minimum, sets the hidden in-flight data.
		// In browsers the typical confirmation takes up to twice the path RTT
		// (receiver work, batching, worker queues). A window sized from the
		// minimum would bind below capacity, so use the median. Pacing, not the
		// window, keeps the queue small once the estimate is right.
		const extra = Math.max(0, this.medianRttMs() - path) + this.feedbackGapP75();
		return (this.btlBw * Math.min(extra, Math.max(2 * path, 100))) / 1000;
	}

	private medianRttMs(): number {
		if (!this.rttRing.length) return this.rttMs();
		const sorted = [...this.rttRing].sort((a, b) => a - b);
		return sorted[Math.floor((sorted.length - 1) / 2)];
	}

	/** 75th percentile of recent intervals between receiver confirmations. */
	private feedbackGapP75(): number {
		if (!this.feedbackGaps.length) return 0;
		const gaps = this.feedbackGaps.map((g) => g.gap).sort((a, b) => a - b);
		return gaps[Math.floor((gaps.length - 1) * 0.75)];
	}

	private pacingGain(): number {
		if (this.mode === 'startup') return STARTUP_PACING_GAIN;
		if (this.mode === 'drain') return DRAIN_GAIN;
		if (this.cycleRound === 0) return PROBE_UP_GAIN;
		if (this.cycleRound === 1) return PROBE_DOWN_GAIN;
		return 1;
	}

	pacingRateBps(): number {
		const bw = this.btlBw > 0
			? this.btlBw
			: (this.initialCwnd * 1000) / Math.max(1, this.pathRtt ?? DEFAULT_RTT_MS);
		let rate = bw * this.pacingGain();
		// Delivery samples trail SCTP slow start by a round. During startup the
		// window, not the lagging estimate, limits the rate.
		// During startup the window limits the rate and SCTP slow start sets the
		// pace. Pacing only spreads the window over half an RTT, at least 20 ms.
		if (this.mode === 'startup') rate = Math.max(rate, (2 * this.cwndBytes() * 1000) / Math.max(20, this.pathRttMs()));
		return Math.max(MIN_PACING_BPS, Math.min(MAX_PACING_BPS, Math.round(rate)));
	}

	cwndBytes(): number {
		if (this.btlBw <= 0) return this.initialCwnd + this.localAllowance;
		const gain = this.mode === 'startup' ? this.startupGain() : CWND_GAIN;
		// The slow-start overshoot is whatever the window allows beyond the BDP,
		// so keep the confirmation allowance small until the pipe is measured.
		const extra = this.extraBytes();
		const target = Math.round(gain * this.bdp() + extra + this.localAllowance);
		return Math.max(MIN_CWND_BYTES, target);
	}

	/** Minimum confirmation delay after a frame left the browser queue, or the ICE RTT before samples. */
	baseRttMs(): number {
		return this.minRttFloor();
	}

	/**
	 * The last startup round overshoots by (growth - 1) x BDP before any
	 * signal returns. Below 1 MiB that is small in bytes, so double. Above
	 * it, grow more gently so the overshoot fits a typical bottleneck buffer.
	 */
	private startupGain(): number {
		return this.bdp() < STARTUP_DAMP_BYTES ? DIRECT_STARTUP_GAIN : STARTUP_DAMPED_GAIN;
	}

	getMode(): DirectRateMode {
		return this.mode;
	}

	snapshot(): DirectRateSnapshot {
		return {
			mode: this.mode,
			btlBwBps: Math.round(this.btlBw),
			minRttMs: Math.round(this.minRttFloor() * 10) / 10,
			pacingRateBps: this.pacingRateBps(),
			cwndBytes: this.cwndBytes(),
			rounds: this.rounds,
			samples: this.samples,
			congestion: this.congestionEvents,
			medianRttMs: Math.round(this.medianRttMs())
		};
	}
}
