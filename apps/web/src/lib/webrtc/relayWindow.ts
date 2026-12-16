import { LONG_RELAY_RTT_MS } from './relayFlow';

// Evaluate the receiver once per telemetry tick. Lead includes chunks still in
// flight. A high lead by itself is a weaker signal than a full reorder buffer.
export type RelayPressure = 'clear' | 'hold' | 'backoff';

export function relayPressure(s: {
	creditRatio: number; // remaining / negotiated
	reorderRatio: number;
	leadRatio: number;
	creditBlocked: boolean;
	reorderBlocked: boolean;
	recoveryActive: boolean;
	retryQueueLength: number;
	appLimited: boolean;
}): RelayPressure {
	if (
		s.creditBlocked || s.reorderBlocked || s.recoveryActive || s.retryQueueLength > 0 ||
		s.creditRatio <= 0.125 || s.reorderRatio >= 0.6 || s.leadRatio >= 0.9
	) return 'backoff';
	if (
		!s.appLimited && s.creditRatio >= 1 / 3 && s.reorderRatio <= 0.25 && s.leadRatio < 0.7
	) return 'clear';
	return 'hold';
}

export interface RelayWindowSample {
	now: number;
	baseFrames: number; // fallback until first-attempt ACK percentiles are reliable
	baseRttMs: number; // trusted propagation estimate, including a confirmed control path change
	rttMs: number;
	ackP25Ms: number | null;
	ackP50Ms: number | null;
	ackCount: number;
	lastAuthProgressAt: number;
	rateBps: number; // authenticated bytes per second on this lane
	payloadBytes: number;
	outstanding: number;
	bufferRatio: number;
	pressure: RelayPressure;
	dropped: boolean; // new local discards
}

export interface RelayWindowState {
	limit: number;
	target: number;
	reason: 'fallback' | 'hold' | 'recover' | 'probe' | 'trim' | 'backoff' | 'drop';
	lastChangeAt: number;
	pressureSince?: number;
	underusedSince?: number;
	limitedSince?: number;
}

function clampFrames(frames: number): number {
	return Number.isFinite(frames) ? Math.max(14, Math.min(36, Math.ceil(frames))) : 14;
}

/** Update only proven TCP/TLS bulk lanes. Discard state on a path change. */
export function updateRelayWindow(
	previous: RelayWindowState | undefined,
	s: RelayWindowSample
): RelayWindowState {
	const { now, ackP25Ms: low, ackP50Ms: median } = s;
	const base = Math.max(25, s.baseRttMs);
	const interval = Math.max(500, Math.min(1200, 2 * base));
	const fallback = clampFrames(s.baseFrames);
	const limit = previous?.limit ?? fallback;
	const lastChangeAt = previous?.lastChangeAt ?? now;
	const ready = now - lastChangeAt >= interval;
	const fresh = s.lastAuthProgressAt > lastChangeAt && now - s.lastAuthProgressAt <= interval;
	const measured = s.ackCount >= 8 && low !== null && median !== null &&
		low > 0 && median >= low && Number.isFinite(median) &&
		s.rateBps > 0 && Number.isFinite(s.rateBps) && s.payloadBytes > 0;

	// SACK delay is already in these samples. Bound the median's contribution
	// above p25, then cap the entire feedback time against propagation RTT to
	// prevent queueing from manufacturing a larger bandwidth-delay product.
	const feedbackMs = measured
		? Math.max(base, Math.min(median, low + Math.max(40, base / 4), 2 * base + 100))
		: 0;
	const target = measured
		? clampFrames((s.rateBps * feedbackMs * 1.25) / (1000 * s.payloadBytes))
		: fallback;
	const next: RelayWindowState = { limit, target, lastChangeAt, reason: 'hold' };
	const rttHigh = s.rttMs > base + Math.max(30, base * 0.35);
	const ackHigh = measured && (low > 2 * base + 100 || median > low * 1.5 + 40);

	// A temporarily full browser queue is normal during a burst. Require
	// corroborating delay or sustained receiver pressure before cutting.
	if (s.dropped || s.pressure === 'backoff' || (s.bufferRatio >= 0.85 && (rttHigh || ackHigh))) {
		next.pressureSince = previous?.pressureSince ?? now;
		if (s.dropped || (ready && now - next.pressureSince >= interval)) {
			next.limit = clampFrames(limit - (s.dropped ? 3 : 2));
			next.lastChangeAt = now;
			next.reason = s.dropped ? 'drop' : 'backoff';
		}
		return next;
	}
	// The first successful delivery can precede the rate estimate by several
	// ticks. Keep tracking the legacy window until ACK measurements take over.
	if (!previous || previous.reason === 'fallback') {
		if (!measured) next.reason = 'fallback';
		if (s.pressure === 'clear' && !ackHigh && !rttHigh && fresh) {
			next.limit = Math.max(limit, Math.min(fallback, target));
			if (next.limit !== limit) next.lastChangeAt = now;
		}
		return next;
	}
	if (!measured || !fresh || s.pressure !== 'clear' || ackHigh) return next;

	// When both the original propagation-based estimate and measured delivery
	// call for more room, restore one slot after a fresh feedback interval.
	// Sampling a partially drained queue between ACK bursts is common on TURN.
	// Growth beyond either estimate still needs a separate saturation probe.
	const plausibleRtt = s.rttMs <= Math.min(median + 40, 2 * base + 100);
	if ((rttHigh || s.bufferRatio > 1 / 3) && ready && plausibleRtt && limit < Math.min(target, fallback) &&
		s.outstanding >= limit - 1 && s.bufferRatio <= 0.5) {
		next.limit = limit + 1;
		next.lastChangeAt = now;
		next.reason = 'recover';
		return next;
	}

	// A busy bulk pair can report substantially higher RTT than the independent
	// control path. Above the legacy estimate require repeated saturation and
	// fresh ACKs before trying one frame on a nearly empty browser queue.
	if (rttHigh) {
		if (
			plausibleRtt &&
			s.outstanding >= limit - 1 && s.bufferRatio <= 1 / 3 && target > limit
		) {
			next.limitedSince = previous.limitedSince ?? now;
			// A single ACK just before a tick can free one slot. Keep its history,
			// but require a full window and a drained local queue at probe time.
			if (s.outstanding >= limit && s.bufferRatio <= 0.125 &&
				now - next.limitedSince >= interval && s.lastAuthProgressAt > next.limitedSince) {
				next.limit = limit + 1;
				next.lastChangeAt = now;
				next.reason = 'probe';
				delete next.limitedSince;
			}
		}
		return next;
	}

	// Allow one frame of sampling skew. Wait for new authenticated progress
	// after each change, even when an old rate sample still looks excellent.
	if (s.outstanding >= limit - 1 && s.bufferRatio <= 1 / 3 && ready && target > limit) {
		next.limit = Math.min(target, limit + (s.outstanding >= limit ? 3 : 1));
		next.lastChangeAt = now;
		next.reason = 'probe';
	} else if (target < limit - 2 && s.outstanding < limit * 0.75) {
		// Avoid following single ACK bursts or a brief dip in the delivery rate.
		next.underusedSince = previous?.underusedSince ?? now;
		if (now - next.underusedSince >= 2 * interval && now - lastChangeAt >= 2 * interval) {
			next.limit = limit - 1;
			next.lastChangeAt = now;
			next.reason = 'trim';
		}
	}
	return next;
}

// Temporary admission ceiling for a long-haul lane whose authenticated ACKs
// are consistently late. Do not teach the normal probe controller a lower
// floor, or a short queue episode could permanently suppress its recovery.
export function delayedRelayLimit(
	limit: number, baseMs: number | null, medianMs: number | null,
	samples: number, bytesPerSec: number, payloadBytes: number
): number {
	if (!baseMs || baseMs < LONG_RELAY_RTT_MS || !medianMs || samples < 4 || medianMs < baseMs * 2 ||
		!(bytesPerSec > 0 && bytesPerSec < 128 * 1024)) return limit;
	// Round up with room for coalesced ACKs and two frames for refill.
	const budget = Math.ceil(1.75 * baseMs * bytesPerSec / (1000 * payloadBytes));
	return Math.min(limit, Math.max(2, budget));
}
