/**
 * Iced Rate Control (IRC): one delivery-rate and delay controller for all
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
 * - Bandwidth comes from receiver-authenticated deliveries, sampled like BBR:
 *   each frame remembers the delivered total at send time, and its
 *   confirmation yields delivered delta / max(send interval, ack interval).
 *   Intervals shorter than the minimum RTT are discarded, as in Linux.
 * - Network delay is measured from the moment the frame left the browser
 *   queue (the engine reports it), so a full SCTP window is not mistaken for
 *   a queue at the bottleneck.
 * - STARTUP doubles the rate each round. Rising round-minimum delay, a loss
 *   signal or two rounds without 25% growth end it. DRAIN then empties the
 *   queue that the last round built, and CRUISE paces at the estimate with
 *   a short probe and drain every few rounds. Persistent queueing shrinks
 *   the estimate to the delivered rate.
 * - In-flight data stays below 1.5 BDP plus the bytes that can arrive between
 *   two receiver confirmations.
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
	queueMs: number;
	congestion: number;
	medianRttMs: number;
}

/** Startup window gain. SCTP slow start grows about 1.5x per RTT, so this rarely binds before the pipe fills. */
export const DIRECT_STARTUP_GAIN = 2;
/** Startup lets SCTP slow start run at its own pace. The window bounds the overshoot. */
const STARTUP_PACING_GAIN = 2.5;
const DRAIN_GAIN = 0.5;
/** Cruise window: one BDP plus a quarter, so a probe or an estimate error queues little. */
const CWND_GAIN = 2;
const PROBE_CWND_GAIN = 2;
const QUEUE_CAP_GAIN = 1.1;
const PROBE_UP_GAIN = 1.25;
/**
 * Drains part of what a probe queued. A deeper drain would leave the SCTP
 * associations without data, and their windows stop growing.
 */
const PROBE_DOWN_GAIN = 0.9;
/** Multiplicative decrease of the estimate on a loss or queue signal. */
const BW_BETA = 0.85;
/** Gentler decrease for a standing queue without loss. */
const QUEUE_BETA = 0.95;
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
/** Queue delay that counts as congestion: max(4 ms, 20% of the base RTT). */
const QUEUE_MIN_MS = 8;
const QUEUE_RTT_FRACTION = 0.2;
const FEEDBACK_GAP_WINDOW_MS = 2_000;
const DELIVERY_LOG_MS = 5_000;
const WINDOW_MIN_MS = 50;
const STUN_RECENT_MS = 1_500;
const USE_DELAY_SIGNAL = false;
/** Startup ends when a round delivers less than this share of what was in flight a round earlier. */
const VEGAS_RATIO = 0.8;
/** Browser confirmation delays make the in-flight/RTT comparison unreliable. */
const USE_VEGAS_EXIT = false;
const VEGAS_MIN_BYTES = 256 * 1024;
const STARTUP_DAMP_BYTES = 1024 * 1024;
const PACE_GAP_RATIO = 0.93;
const STARTUP_DAMPED_GAIN = 1.35;
const DAMPED_FULL_BW_GROWTH = 1.12;
/** Raise the ping minimum only after 20 s without a sample near it (route change). */
const PING_MIN_REFRESH_MS = 20_000;
const PING_QUEUE_SAMPLES = 3;
const PING_STALE_MS = 400;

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
	private roundMinRtt = Infinity;
	private roundMaxBw = 0;
	private roundAppLimited = false;
	private roundLoss = false;
	private lastQueueMs = 0;
	private queueRounds = 0;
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
	private stunMin = Infinity;
	private pingMin = Infinity;
	private pingMinAt = 0;
	private pings: Array<{ at: number; ms: number }> = [];
	private roundMinPingQueue = Infinity;
	// Time-weighted network in-flight during the current and the previous round
	private inflightIntegral = 0;
	private inflightAt = 0;
	private roundAvgInflight = 0;
	private prevRoundAvgInflight = 0;
	private standingRounds = 0;
	/** Until then, rate samples may contain a burst released by an SCTP repair. */
	private burstUntil = 0;
	// Time in the current round when only pacing held the sender back, and
	// when the window, browser queues or the receiver did.
	private paceLimitedMs = 0;
	private otherLimitedMs = 0;
	private paceGapRounds = 0;
	private queueCapUntilRound = 0;
	private stunRecent: Array<{ at: number; ms: number }> = [];
	private lastRoundRate = 0;
	private probeRounds = 0;

	constructor(private readonly initialCwnd = DIRECT_INITIAL_CWND_BYTES) {}

	/**
	 * Average STUN consent RTT of one lane since its previous poll. These
	 * probes cross the bottleneck queue but none of the browser or receiver
	 * queues, so their excess over the minimum measures the network queue.
	 */
	onStunRtt(avgMs: number, now: number): void {
		if (!Number.isFinite(avgMs) || avgMs <= 0) return;
		this.stunMin = Math.min(this.stunMin, avgMs);
		this.stunRecent.push({ at: now, ms: avgMs });
		while (this.stunRecent.length > 1 && now - this.stunRecent[0].at > STUN_RECENT_MS) this.stunRecent.shift();
	}

	/** Bottleneck queue delay from recent STUN RTTs, or 0 without recent samples. */
	networkQueueMs(now: number): number {
		if (!Number.isFinite(this.stunMin)) return 0;
		let latest = -1;
		let ms = 0;
		for (const s of this.stunRecent) {
			if (now - s.at <= STUN_RECENT_MS && s.at >= latest) {
				latest = s.at;
				ms = s.ms;
			}
		}
		return latest < 0 ? 0 : Math.max(0, ms - this.stunMin);
	}

	/**
	 * Round trip of a ping on the control lane. L0 carries no bulk data, so
	 * the excess over the minimum is the bottleneck queue (plus scheduling
	 * jitter, which the short-window minimum removes).
	 */
	onPingRtt(ms: number, now: number): void {
		if (!Number.isFinite(ms) || ms <= 0) return;
		if (ms <= this.pingMin || now - this.pingMinAt > PING_MIN_REFRESH_MS) {
			this.pingMin = ms;
			this.pingMinAt = now;
		} else if (ms <= this.pingMin * 1.1) {
			this.pingMinAt = now;
		}
		this.pings.push({ at: now, ms });
		if (this.pings.length > 64) this.pings.shift();
	}

	/** Queue delay on the path from the last few pings, 0 without recent pings. */
	pingQueueMs(now: number): number {
		if (!Number.isFinite(this.pingMin)) return -1;
		let best = Infinity;
		let count = 0;
		for (let i = this.pings.length - 1; i >= 0 && count < PING_QUEUE_SAMPLES; i--) {
			const p = this.pings[i];
			if (now - p.at > PING_STALE_MS) break;
			best = Math.min(best, p.ms);
			count++;
		}
		return count ? Math.max(0, best - this.pingMin) : -1;
	}

	/** Queue delay that counts as congestion on this path. */
	private queueLimitMs(): number {
		const base = Number.isFinite(this.pingMin) ? this.pingMin : this.pathRttMs();
		return Math.max(QUEUE_MIN_MS, QUEUE_RTT_FRACTION * base);
	}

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
	 * Treated like a queue signal for the current round.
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
				this.roundMinRtt = Math.min(this.roundMinRtt, rtt);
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
		if (this.inflightAt > 0) this.inflightIntegral += inflightBytes * Math.max(0, now - this.inflightAt);
		this.inflightAt = now;
		const pingQueue = this.pingQueueMs(now);
		if (pingQueue >= 0) this.roundMinPingQueue = Math.min(this.roundMinPingQueue, pingQueue);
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
			this.prevRoundAvgInflight = this.roundAvgInflight;
			this.roundAvgInflight = dt > 0 ? this.inflightIntegral / dt : inflightBytes;
			this.inflightIntegral = 0;
			this.endRound(now, inflightBytes);
		} else if (this.mode === 'drain' && inflightBytes <= this.bdp() + this.extraBytes()) {
			this.enterCruise(now);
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

	private endRound(now: number, inflightBytes: number): void {
		this.rounds++;
		const base = this.minRttFloor();
		const queueMs = Number.isFinite(this.roundMinRtt) && base > 0 ? Math.max(0, this.roundMinRtt - base) : 0;
		this.lastQueueMs = queueMs;
		// The control-lane ping is the queue signal. Without pings (an older
		// receiver), the confirmation delay is too noisy to act on.
		// The lowest queue seen during the round: scheduling jitter on either
		// side only adds delay, so a queue that persists all round is real.
		const pingQueue = Number.isFinite(this.roundMinPingQueue) ? this.roundMinPingQueue : 0;
		// Browser-side probes still pick up scheduling and worker delays, so the
		// queue is reported but only losses change the rate.
		const queued = USE_DELAY_SIGNAL && pingQueue > this.queueLimitMs();
		const heavyQueue = USE_DELAY_SIGNAL && pingQueue > 3 * this.queueLimitMs();
		const congested = this.roundLoss || queued;
		if (congested) this.congestionEvents++;
		this.queueRounds = queued ? this.queueRounds + 1 : 0;

		// Data in flight a round ago should arrive within the base RTT. When
		// delivery falls well short of it, the rest waits in a queue.
		const expected = this.prevRoundAvgInflight > 0 ? (this.prevRoundAvgInflight * 1000) / this.rttMs() : 0;
		const standing = !this.roundAppLimited && expected > 0 && this.lastRoundRate > 0 &&
			this.prevRoundAvgInflight > VEGAS_MIN_BYTES && this.lastRoundRate < VEGAS_RATIO * expected;
		this.standingRounds = standing ? this.standingRounds + 1 : 0;
		if (this.mode === 'startup') {
			if (congested || (USE_VEGAS_EXIT && standing)) {
				this.enterDrain(now);
			} else if (!this.roundAppLimited && this.lastRoundRate > 0) {
				const rate = Math.max(this.lastRoundRate, this.btlBw);
				const growth = this.bdp() < STARTUP_DAMP_BYTES ? FULL_BW_GROWTH : DAMPED_FULL_BW_GROWTH;
				if (rate >= this.fullBw * growth) {
					this.fullBw = rate;
					this.fullBwCount = 0;
				} else if (++this.fullBwCount >= FULL_BW_ROUNDS) {
					this.enterDrain(now);
				}
			}
		} else if (this.mode === 'drain') {
			if (inflightBytes <= this.bdp() + this.extraBytes() || !queued) this.enterCruise(now);
		} else {
			if (this.roundLoss || heavyQueue || (queued && this.queueRounds >= 2)) {
				// The estimate exceeds what the path delivers now. A round behind a
				// retransmission delivers little, so decrease multiplicatively instead
				// of adopting that round's rate. Drain before the next probe.
				const beta = this.roundLoss || heavyQueue ? BW_BETA : QUEUE_BETA;
				this.resetBw(Math.max(Math.min(this.roundMaxBw, this.btlBw), beta * this.btlBw), now);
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
				if (USE_VEGAS_EXIT && this.standingRounds >= 2) {
					// A queue that persists at the estimated rate: the estimate is high.
					this.resetBw(QUEUE_BETA * this.btlBw, now);
					this.standingRounds = 0;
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
		this.roundMinRtt = Infinity;
		this.roundMinPingQueue = Infinity;
		this.roundMaxBw = 0;
		this.roundAppLimited = false;
		this.roundLoss = false;
		this.roundStartAt = now;
		this.roundStartDelivered = this.delivered;
	}

	private enterDrain(_now: number): void {
		this.mode = 'drain';
	}

	private enterCruise(now: number): void {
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
		const gain = this.mode === 'startup' ? this.startupGain()
			: this.rounds < this.queueCapUntilRound ? QUEUE_CAP_GAIN
			: this.mode === 'cruise' && this.cycleRound === 0 ? PROBE_CWND_GAIN : CWND_GAIN;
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
			queueMs: Math.round(this.pingQueueMs(performance.now()) * 10) / 10,
			congestion: this.congestionEvents,
			medianRttMs: Math.round(this.medianRttMs())
		};
	}
}
