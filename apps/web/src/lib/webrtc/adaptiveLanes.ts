import type { ConnectionTypeLabel } from './transferEngine';

export const SHORT_DIRECT_RTT_MS = 35;

export interface AdaptiveLaneProfile {
	connectionType: ConnectionTypeLabel;
	isIos: boolean;
	isAndroid: boolean;
	initialRttMs?: number | null;
	initialTransport?: string | null;
	totalBytes: number;
}

export interface AdaptiveLaneLimits {
	minLanes: number;
	initialLanes: number;
	hardMaxLanes: number;
}

export interface LaneHealthMetric {
	laneId: number;
	goodputBps: number;
	stallAgeMs: number;
	tcpRelay?: boolean;
	health: 'healthy' | 'suspect' | 'quarantined';
}

export interface LaneScalingSnapshot {
	/** Healthy, active bulk data lanes (`laneId >= 1`, excluding control lane `L0`). */
	activeLaneIds: number[];
	/** Initial or replacement connections that do not yet have an open data channel. */
	openingLaneIds?: number[];
	drainingLaneIds: number[];
	quarantinedLaneIds?: number[];
	activeLanes: number;
	confirmedGoodputBps: number;
	avgLaneBufferRatio: number;
	/** True scheduler demand ratio (pace + buffer + outstanding waits / window); used for scale-UP. */
	demandRatio?: number;
	/** True instantaneous mean (buffered + reserved) / highWater across active bulk lanes; used for congestion scale-DOWN. */
	rawBufferRatio?: number;
	/** Current reorder lead fraction (`leadChunks / maxLeadChunks`), `0..1`. */
	leadRatio?: number;
	/** Cumulative local socket discards across all lane incarnations. */
	totalDiscards?: number;
	flowCreditBytes: number;
	negotiatedMaxCreditBytes: number;
	/** Pure receiver out-of-order reassembly bytes (excludes normal disk write coalescing). */
	receiverReorderBytes?: number;
	receiverBacklogBytes: number;
	negotiatedMaxReorderBytes: number;
	remainingBytes: number;
	etaSeconds: number;
	rttMs: number | null;
	connectionType: ConnectionTypeLabel;
	transportDetail: string | null;
	manifestReady: boolean;
	paused: boolean;
	retryQueueLength: number;
	recoveryActive?: boolean;
	reorderBlocked?: boolean;
	fileTransitionActive?: boolean;
	laneHealthMetrics?: LaneHealthMetric[];
}

export type AdaptiveLaneAction =
	| { type: 'noop' }
	| { type: 'scale_up'; laneId: number; targetLanes: number; reason: string }
	| { type: 'scale_down'; laneId: number; targetLanes: number; reason: string };

/** Minimum file size before dedicated control + parallel bulk striping is worthwhile (4 MiB). */
export const ADAPTIVE_STRIPE_MIN_BYTES = 4 * 1024 * 1024;
/** Below this size the extra relay handshakes can outlast the payload. */
export const ANDROID_RELAY_WARMUP_BYTES = 8 * 1024 * 1024;
/** Minimum remaining payload before opening a brand-new WebRTC bulk lane (4 MiB). */
const MIN_REMAINING_BYTES_TO_SCALE_UP = 4 * 1024 * 1024;
/** Minimum remaining ETA (seconds) before paying ICE/DTLS setup cost for a new lane. */
const MIN_ETA_SECONDS_TO_SCALE_UP = 5;
/** Minimum relative goodput improvement required to keep a newly probed lane (+10%). */
const MIN_PROBE_GAIN_RATIO = 1.1;
/** Maximum time to wait for a newly requested bulk DataChannel to open. */
export const LANE_OPEN_TIMEOUT_MS = 12_000;
/** Cooldown after a failed open or congestion scale-down before probing upward again. */
const PROBE_COOLDOWN_MS = 20_000;
/** Shorter cooldown after an inconclusive/no-gain probe so links recover quickly without thrashing. */
const PROBE_NO_GAIN_COOLDOWN_MS = 8_000;
/** Maximum warmup wait for a newly opened probe lane before starting clean goodput measurement. */
const PROBE_WARMUP_MAX_MS = 2_200;
/** Brief pause after a successful scale-up before starting the next upward probe. */
const POST_GAIN_SETTLE_MS = 800;
/** Hard protocol maximum bulk lane_id (matches Rust `derive_lane` 1..=8 and signaling `MAX_PARALLEL_LANE_ID = 8`). */
export const MAX_SECONDARY_LANE_ID = 8;
/** Bulk lanes for direct UDP transfers paced by the shared controller. */
export const DIRECT_LANES = 4;
/** Initial ICE RTT up to which direct transfers use the shared rate controller. */
export const DIRECT_RATE_MAX_RTT_MS = 50;
/**
 * Above this RTT one SCTP association on a direct path settles near
 * 1.22 MSS / (RTT sqrt(p)) after random loss: about 5 Mbit/s at 100 ms
 * and 0.05% loss. Throughput then grows with the number of associations,
 * so long direct paths start with more lanes instead of probing up to them.
 */
export const LOSSY_DIRECT_RTT_MS = 50;
const LOSSY_DIRECT_LANES = 6;

/**
 * Compute hardware-safe BULK data lane bounds (`L1..LN`, excluding dedicated control `L0`)
 * from route, startup RTT, transfer size and platform limits.
 * Total PeerConnections = `1 (control PC0) + bulkLanes` (or `1` total when `< 4 MiB`).
 */
export function computeAdaptiveLaneLimits(profile: AdaptiveLaneProfile): AdaptiveLaneLimits {
	if (profile.totalBytes < ADAPTIVE_STRIPE_MIN_BYTES) {
		return { minLanes: 0, initialLanes: 0, hardMaxLanes: 0 };
	}
	// A host pair can also span a routed network. On long direct paths
	// a first probe can arrive after a medium-sized file has finished.
	const rtt = profile.initialRttMs ?? 0;
	// Direct UDP lanes share one rate controller (directRate.ts). Extra
	// associations add SCTP window and loss resilience, not rate, so keep a
	// fixed set instead of probing lanes on and off.
	if (!profile.isIos && profile.initialTransport !== 'TURN TCP/TLS' && Number.isFinite(rtt) && rtt > 0 &&
		rtt <= DIRECT_RATE_MAX_RTT_MS &&
		(profile.connectionType === 'Local network' || profile.connectionType === 'Direct P2P')) {
		// Each association starts with a ten-packet window and halves its own
		// window on loss. Long paths need more of them to ramp up and to keep
		// one loss from cutting a large share of the rate.
		const lanes = DIRECT_LANES;
		return { minLanes: lanes, initialLanes: lanes, hardMaxLanes: lanes };
	}
	const longDirect = !profile.isIos && profile.initialTransport === 'UDP' &&
		Number.isFinite(rtt) && rtt > SHORT_DIRECT_RTT_MS && profile.totalBytes >= 8 * 1024 * 1024 &&
		(profile.connectionType === 'Local network' || profile.connectionType === 'Direct P2P');
	if (profile.connectionType === 'Local network') {
		return longDirect
			? { minLanes: 1, initialLanes: 4, hardMaxLanes: 4 }
			: { minLanes: 1, initialLanes: 1, hardMaxLanes: 2 };
	}
	if (profile.isIos) {
		// Reserve one extra probe for long relay transfers. The controller
		// checks feedback and remaining work before opening a sixth bulk PC.
		const longRelay =
			profile.connectionType === 'Secure Relay' && profile.totalBytes >= 256 * 1024 * 1024;
		const iosLongDirect = profile.connectionType === 'Direct P2P' && profile.initialTransport === 'UDP' &&
			Number.isFinite(rtt) && rtt > LOSSY_DIRECT_RTT_MS && profile.totalBytes >= 8 * 1024 * 1024;
		return { minLanes: 1, initialLanes: iosLongDirect ? 4 : 2, hardMaxLanes: longRelay ? 6 : 5 };
	}
	if (profile.isAndroid) {
		// A long TCP relay setup can consume much of a mobile transfer.
		// Keep the initial burst bounded. Additional lanes need clean delivery.
		const slowSetup = profile.connectionType === 'Secure Relay' &&
			profile.initialTransport === 'TURN TCP/TLS' &&
			Number.isFinite(profile.initialRttMs) && (profile.initialRttMs ?? 0) >= 100 &&
			profile.totalBytes >= ANDROID_RELAY_WARMUP_BYTES;
		const allowProbes = slowSetup && profile.totalBytes >= 32 * 1024 * 1024;
		const longSetup = allowProbes && (profile.initialRttMs ?? 0) >= LONG_RELAY_SETUP_RTT_MS;
		return {
			minLanes: 1,
			initialLanes: longSetup ? ANDROID_LONG_RELAY_LANES : slowSetup ? ANDROID_RELAY_LANES :
				longDirect ? (rtt > LOSSY_DIRECT_RTT_MS ? LOSSY_DIRECT_LANES : 4) : 2,
			hardMaxLanes: allowProbes || (longDirect && rtt > LOSSY_DIRECT_RTT_MS) ? MAX_SECONDARY_LANE_ID : 6
		};
	}
	// Desktop <-> Desktop: 1 control PC + up to 8 bulk PCs (`L1..L8`, max 9 PCs total)
	// A nearby desktop path can also benefit from a third lane on large transfers.
	// Subsequent additions still need demand and a measured goodput gain.
	const near = profile.connectionType === 'Direct P2P' &&
		profile.totalBytes >= 128 * 1024 * 1024 &&
		typeof profile.initialRttMs === 'number' && profile.initialRttMs > 0 && profile.initialRttMs <= 10;
	return {
		minLanes: 1,
		initialLanes: near ? 3 : longDirect ? (rtt > LOSSY_DIRECT_RTT_MS ? LOSSY_DIRECT_LANES : 4) : 2,
		hardMaxLanes: MAX_SECONDARY_LANE_ID
	};
}

/** From this size a forced TCP relay to a phone opens the long relay lane set with L0. */
export const ANDROID_RELAY_EARLY_BYTES = 32 * 1024 * 1024;
/** Initial bulk lanes for an Android TCP relay from 100 ms (see computeAdaptiveLaneLimits). */
const ANDROID_RELAY_LANES = 6;
/**
 * Bulk lanes for a long Android TCP relay. Chromium pins each relay TCP
 * socket at a 128 KiB buffer, so the receiver advertises a window of about
 * 130-150 KB and one lane cannot exceed that per round trip, whatever the
 * path. At 400 ms six lanes stop near 2.2 MiB/s.
 */
const ANDROID_LONG_RELAY_LANES = MAX_SECONDARY_LANE_ID;
const LONG_RELAY_SETUP_RTT_MS = 250;

// Before L0 opens, only a forced relay retry can guarantee that the
// route is not LAN. A phone reaches that retry when it offered no UDP
// path, which in practice means a cellular network and a long relay.
// Every TCP relay lane then costs several round trips of TURN, ICE,
// DTLS and SCTP setup, so open the long relay set alongside L0 instead
// of waiting for L0 to measure the route first.
export function earlyBulkLaneCount(
	totalBytes: number, resume: boolean, tcpOnly: boolean, androidPair: boolean
): number {
	if (resume || totalBytes < ADAPTIVE_STRIPE_MIN_BYTES) return 0;
	if (!tcpOnly || !androidPair || totalBytes < ANDROID_RELAY_WARMUP_BYTES) return 1;
	return totalBytes >= ANDROID_RELAY_EARLY_BYTES ? ANDROID_LONG_RELAY_LANES : 2;
}

/**
 * Compute RTT-adaptive probe stabilization window so TCP/BBR/SCTP slow-start has enough RTTs
 * to ramp before judging whether a new lane increased real goodput.
 */
export function computeEvalIntervalMs(rttMs: number | null): number {
	const rtt = typeof rttMs === 'number' && Number.isFinite(rttMs) && rttMs > 0 ? rttMs : 150;
	return Math.max(1_800, Math.min(5_500, Math.round(rtt * 12)));
}

/**
 * Universal, self-regulating AIMD / goodput-probing controller for parallel PQ WebRTC lanes:
 * - Scales UP (+1 lane) when active lanes are transport-saturated, credit & reorder backlog are healthy,
 *   and enough payload remains to benefit.
 * - Evaluates confirmed receiver-authenticated goodput after an RTT-scaled stabilization window:
 *   keeps the lane ONLY if goodput improved by >= 10%; otherwise gracefully scales DOWN and sets a soft ceiling.
 * - Immediately scales DOWN if receiver reorder backlog stays high (excessive inter-lane skew)
 *   or if multi-flow congestion degrades confirmed goodput significantly while buffers remain full.
 */
export class AdaptiveLaneController {
	private profile: AdaptiveLaneProfile;
	private limits: AdaptiveLaneLimits;
	private softMaxLanes: number;
	private state: 'warmup' | 'stable' | 'probing_up' = 'warmup';
	private startedAtMs: number | null = null;
	private nextProbeAllowedAtMs = 0;
	private cooldownRelaxedAtMs = 0;

	// Probe tracking
	private triedExtraIosLane = false;
	private probeLaneId: number | null = null;
	private probeFromLanes = 1;
	private probeTargetLanes = 2;
	private probeBaselineGoodputBps = 0;
	private probeRequestedAtMs = 0;
	private probeReopened = false;
	private probeOpenedAtMs: number | null = null;
	private probeCleanStartAtMs: number | null = null;
	private probeStartDiscards = 0;
	private probeReviewUntilMs: number | null = null;
	private probeIncumbentIds: number[] = [];

	// Stability & congestion tracking
	private peakStableGoodputBps = 0;
	private peakUpdatedAtMs = 0;
	private peakLaneSignature = '';
	private highBacklogStrikes = 0;
	private degradationStrikes = 0;
	private lastEvalAtMs = 0;
	private lastDegradationCheckAtMs = 0;
	private lastActionSummary = 'init';
	private lastRttMs: number | null = null;
	private lastBufRatio = 0;
	private lastDemandRatio = 0;

	constructor(profile: AdaptiveLaneProfile) {
		this.profile = { ...profile };
		this.limits = computeAdaptiveLaneLimits(this.profile);
		this.softMaxLanes = this.limits.hardMaxLanes;
	}

	getLimits(): AdaptiveLaneLimits {
		return { ...this.limits };
	}

	getSoftMaxLanes(): number {
		return this.softMaxLanes;
	}

	getDiagSummary(nowMs: number): string {
		const cdSec =
			this.nextProbeAllowedAtMs > nowMs
				? Math.ceil((this.nextProbeAllowedAtMs - nowMs) / 1000)
				: 0;
		const evalMs = computeEvalIntervalMs(this.lastRttMs);
		return `state=${this.state} · cap=${this.softMaxLanes}/${this.limits.hardMaxLanes} · eval=${(evalMs / 1000).toFixed(1)}s · dem=${this.lastDemandRatio.toFixed(2)} · bufR=${this.lastBufRatio.toFixed(2)} · peak=${Math.round(this.peakStableGoodputBps / 1024)}K/s · strikes=${this.highBacklogStrikes}/${this.degradationStrikes} · cd=${cdSec}s · last=${this.lastActionSummary}`;
	}

	/** Update connection type dynamically once authoritative WebRTC stats resolve (e.g. Local network vs Secure Relay). */
	updateConnectionType(connectionType: ConnectionTypeLabel): void {
		if (connectionType === 'Connecting' || connectionType === 'Unknown' || connectionType === 'Disconnected') {
			return;
		}
		if (this.profile.connectionType === connectionType) return;
		this.profile = { ...this.profile, connectionType };
		this.limits = computeAdaptiveLaneLimits(this.profile);
		this.softMaxLanes = Math.min(this.softMaxLanes, this.limits.hardMaxLanes);
		if (this.limits.hardMaxLanes > this.softMaxLanes) {
			this.softMaxLanes = this.limits.hardMaxLanes;
		}
	}

	/** Notify controller that a probe lane failed immediately during signaling/ICE setup. */
	notifyLaneOpenFailed(laneId: number, nowMs: number): void {
		if (this.state === 'probing_up' && this.probeLaneId === laneId) {
			this.state = 'stable';
			this.probeLaneId = null;
			this.probeOpenedAtMs = null;
			this.probeCleanStartAtMs = null;
			this.softMaxLanes = Math.max(this.limits.minLanes, this.probeFromLanes);
			this.nextProbeAllowedAtMs = nowMs + PROBE_COOLDOWN_MS;
			this.cooldownRelaxedAtMs = this.nextProbeAllowedAtMs;
			this.lastActionSummary = `fail_open:L${laneId}`;
		}
	}

	private pickNextFreeLaneId(usedIds: Set<number>): number | null {
		for (let lid = 1; lid <= MAX_SECONDARY_LANE_ID; lid++) {
			if (!usedIds.has(lid)) return lid;
		}
		return null;
	}

	private pickLaneToClose(
		activeLaneIds: number[],
		preferredLaneId: number | null,
		metrics?: LaneHealthMetric[]
	): number | null {
		const bulkIds = activeLaneIds.filter((id) => id > 0);
		if (bulkIds.length === 0) return null;
		if (preferredLaneId !== null && preferredLaneId > 0 && bulkIds.includes(preferredLaneId)) {
			return preferredLaneId;
		}
		// Pick the worst-performing bulk lane (highest stallAgeMs, or lowest authenticated goodputBps)
		if (metrics && metrics.length > 0) {
			const byId = new Map<number, LaneHealthMetric>();
			for (const m of metrics) {
				if (bulkIds.includes(m.laneId)) byId.set(m.laneId, m);
			}
			const candidates = bulkIds
				.map((id) => byId.get(id))
				.filter((m): m is LaneHealthMetric => m !== undefined);
			if (candidates.length > 0) {
				candidates.sort((a, b) => {
					// Quarantined/suspect worst first, then longest stall, then lowest goodput, then highest laneId
					const healthRank = (h: LaneHealthMetric['health']) =>
						h === 'quarantined' ? 2 : h === 'suspect' ? 1 : 0;
					const hr = healthRank(b.health) - healthRank(a.health);
					if (hr !== 0) return hr;
					if (Math.abs(b.stallAgeMs - a.stallAgeMs) >= 500) {
						return b.stallAgeMs - a.stallAgeMs;
					}
					if (a.goodputBps !== b.goodputBps) {
						return a.goodputBps - b.goodputBps;
					}
					return b.laneId - a.laneId;
				});
				return candidates[0].laneId;
			}
		}
		const secondaries = [...bulkIds].sort((a, b) => b - a);
		return secondaries[0] ?? null;
	}

	step(snapshot: LaneScalingSnapshot, nowMs: number): AdaptiveLaneAction {
		if (
			snapshot.paused ||
			!snapshot.manifestReady ||
			this.limits.hardMaxLanes <= 0 ||
			snapshot.activeLanes <= 0
		) {
			return { type: 'noop' };
		}

		this.updateConnectionType(snapshot.connectionType);
		this.lastRttMs = snapshot.rttMs;
		const demandRatio =
			typeof snapshot.demandRatio === 'number' ? snapshot.demandRatio : snapshot.avgLaneBufferRatio;
		const rawBufRatio =
			typeof snapshot.rawBufferRatio === 'number'
				? snapshot.rawBufferRatio
				: snapshot.avgLaneBufferRatio;
		this.lastDemandRatio = demandRatio;
		this.lastBufRatio = rawBufRatio;
		const evalWindowMs = computeEvalIntervalMs(snapshot.rttMs);
		const baselineRttMs =
			typeof snapshot.rttMs === 'number' && Number.isFinite(snapshot.rttMs) && snapshot.rttMs > 0
				? Math.max(50, Math.min(450, snapshot.rttMs))
				: 150;
		const quarantined = snapshot.quarantinedLaneIds ?? [];
		const usedLaneIds = new Set<number>([
			...snapshot.activeLaneIds,
			...snapshot.drainingLaneIds,
			...quarantined
		]);
		const laneSignature = [...snapshot.activeLaneIds].sort((a, b) => a - b).join(',');

		if (this.startedAtMs === null) {
			this.startedAtMs = nowMs;
			this.lastEvalAtMs = nowMs;
			this.peakUpdatedAtMs = nowMs;
			this.peakLaneSignature = laneSignature;
			return { type: 'noop' };
		}

		// Wait while any previously scaled-down lane is draining or during inter-file EOF transition
		if (snapshot.drainingLaneIds.length > 0 || snapshot.fileTransitionActive) {
			this.peakUpdatedAtMs = nowMs;
			return { type: 'noop' };
		}

		// Pure reorder pressure (excludes normal 1 MiB sequential disk-write coalescing!)
		const pureReorderBytes =
			typeof snapshot.receiverReorderBytes === 'number'
				? snapshot.receiverReorderBytes
				: snapshot.receiverBacklogBytes;
		const backlogRatio =
			snapshot.negotiatedMaxReorderBytes > 0
				? pureReorderBytes / snapshot.negotiatedMaxReorderBytes
				: 0;
		const leadRatio = typeof snapshot.leadRatio === 'number' ? snapshot.leadRatio : 0;
		const isContaminated = Boolean(
			snapshot.recoveryActive ||
				snapshot.reorderBlocked ||
				snapshot.retryQueueLength > 0 ||
				quarantined.length > 0
		);

		// 1) Initial warmup: let initial bulk lanes ramp & produce real authenticated goodput.
		// Exits early once clean authenticated delivery + transport demand are already established!
		if (this.state === 'warmup') {
			const warmupMs = Math.max(1_200, Math.min(2_800, Math.round(evalWindowMs * 0.7)));
			const fastWarmupMs = Math.max(1_000, Math.min(1_800, Math.round(baselineRttMs * 5)));
			const elapsed = nowMs - this.startedAtMs;
			const readyEarly =
				elapsed >= fastWarmupMs &&
				snapshot.confirmedGoodputBps >= 256 * 1024 &&
				demandRatio >= 0.45 &&
				!isContaminated &&
				(snapshot.totalDiscards ?? 0) === 0;
			if (elapsed < warmupMs && !readyEarly) {
				return { type: 'noop' };
			}
			this.state = 'stable';
			this.peakStableGoodputBps = snapshot.confirmedGoodputBps;
			this.peakUpdatedAtMs = nowMs;
			this.peakLaneSignature = laneSignature;
			this.lastEvalAtMs = nowMs - 2_000;
		}

		// 2) Active upward probe evaluation
		if (this.state === 'probing_up') {
			const extraIosProbe = this.profile.isIos && this.probeTargetLanes > 5;
			const extraAndroidProbe = this.profile.isAndroid && !this.profile.isIos && this.probeTargetLanes > 6;
			const extraMobileProbe = extraIosProbe || extraAndroidProbe;
			const probedLaneActive =
				this.probeLaneId !== null && snapshot.activeLaneIds.includes(this.probeLaneId);
			const probedLaneQuarantined =
				this.probeLaneId !== null && quarantined.includes(this.probeLaneId);

			if (probedLaneQuarantined) {
				// The newly probed lane itself stalled/quarantined -> abort probe without dropping below initialLanes
				const failedId = this.probeLaneId;
				const minFloor = Math.max(this.limits.minLanes, this.limits.initialLanes);
				this.state = 'stable';
				this.softMaxLanes = Math.max(minFloor, this.probeFromLanes);
				this.nextProbeAllowedAtMs = nowMs + PROBE_COOLDOWN_MS;
				this.cooldownRelaxedAtMs = this.nextProbeAllowedAtMs;
				this.probeLaneId = null;
				this.probeOpenedAtMs = null;
				this.probeCleanStartAtMs = null;
				this.lastActionSummary = `abort:L${failedId}(probed_quarantined)`;
				return { type: 'noop' };
			}

			if (!probedLaneActive) {
				// A replacement can be negotiating under an already used ID.
				// Give it one opening deadline, independent of time spent sending
				// on the original channel. Repeated ticks must never renew it.
				if (
					!this.probeReopened && this.probeOpenedAtMs !== null &&
					this.probeLaneId !== null && snapshot.openingLaneIds?.includes(this.probeLaneId)
				) {
					this.probeReopened = true;
					this.probeRequestedAtMs = nowMs;
					this.probeOpenedAtMs = null;
					this.probeCleanStartAtMs = null;
					this.probeReviewUntilMs = null;
					this.lastActionSummary = `reopen:L${this.probeLaneId}`;
				}
				if (nowMs - this.probeRequestedAtMs >= LANE_OPEN_TIMEOUT_MS) {
					const failedId = this.probeLaneId;
					this.state = 'stable';
					this.softMaxLanes = Math.max(this.limits.minLanes, snapshot.activeLanes);
					this.nextProbeAllowedAtMs = nowMs + PROBE_COOLDOWN_MS;
					this.cooldownRelaxedAtMs = this.nextProbeAllowedAtMs;
					this.probeLaneId = null;
					this.probeOpenedAtMs = null;
					this.probeCleanStartAtMs = null;
					this.lastActionSummary = `timeout:L${failedId}`;
				}
				return { type: 'noop' };
			}

			const probedMetric = snapshot.laneHealthMetrics?.find((m) => m.laneId === this.probeLaneId);
			const perLaneRef =
				this.probeFromLanes > 0
					? Math.round((this.probeBaselineGoodputBps / this.probeFromLanes) * 0.35)
					: 0;
			const warmupFloor = Math.max(128 * 1024, Math.min(256 * 1024, perLaneRef));

			if (this.probeOpenedAtMs === null) {
				this.probeOpenedAtMs = nowMs;
				this.probeCleanStartAtMs =
					!isContaminated && (!probedMetric || probedMetric.goodputBps >= warmupFloor)
						? nowMs
						: null;
				return { type: 'noop' };
			}

			// Contamination guard: if another lane triggered recovery/reorder stall, do NOT falsely blame the healthy probed lane!
			if (isContaminated) {
				this.probeCleanStartAtMs = null;
				if (nowMs - this.probeOpenedAtMs >= evalWindowMs * 2.5 + PROBE_WARMUP_MAX_MS) {
					// Do not keep an unverified extra connection under prolonged pressure.
					const closeId = extraMobileProbe && snapshot.activeLanes > this.probeFromLanes
						? this.probeLaneId : null;
					this.state = 'stable';
					this.probeLaneId = null;
					this.probeOpenedAtMs = null;
					this.probeCleanStartAtMs = null;
					this.lastEvalAtMs = nowMs;
					if (closeId !== null) {
						this.softMaxLanes = this.probeFromLanes;
						this.lastActionSummary = `down:L${closeId}(unverified)`;
						return { type: 'scale_down', laneId: closeId, targetLanes: this.probeFromLanes, reason: 'unverified_probe' };
					}
					this.lastActionSummary = 'probe_deferred(contaminated)';
				}
				return { type: 'noop' };
			}

			// Delivery-aware WARMING phase: wait until the new probe lane actually warms up and confirms
			// meaningful authenticated delivery (or max 3.5s warmup cap) BEFORE starting evalWindowMs!
			if (this.probeCleanStartAtMs === null) {
				const isWarmed =
					!probedMetric ||
					probedMetric.goodputBps >= warmupFloor ||
					nowMs - this.probeOpenedAtMs >= PROBE_WARMUP_MAX_MS;
				if (!isWarmed) {
					return { type: 'noop' };
				}
				this.probeCleanStartAtMs = nowMs;
				return { type: 'noop' };
			}

			// Emergency abort probe early ONLY if pure reorder buffer spikes critically without external recovery contamination
			if (backlogRatio >= 0.85 && snapshot.activeLanes > this.limits.minLanes) {
				const closeId = this.pickLaneToClose(
					snapshot.activeLaneIds,
					this.probeLaneId,
					snapshot.laneHealthMetrics
				);
				this.state = 'stable';
				this.softMaxLanes = Math.max(this.limits.minLanes, this.probeFromLanes);
				this.nextProbeAllowedAtMs = nowMs + PROBE_COOLDOWN_MS;
				this.cooldownRelaxedAtMs = this.nextProbeAllowedAtMs;
				this.probeLaneId = null;
				this.probeOpenedAtMs = null;
				this.probeCleanStartAtMs = null;
				if (closeId !== null) {
					this.lastActionSummary = `down:L${closeId}(probe_backlog)`;
					return {
						type: 'scale_down',
						laneId: closeId,
						targetLanes: snapshot.activeLanes - 1,
						reason: 'reorder_pressure_during_probe'
					};
				}
				return { type: 'noop' };
			}

			// Fast early-success promotion when the new lane clearly adds genuine incremental capacity
			// without stealing from incumbents or triggering discards/reorder pressure!
			// Ambiguous or non-gaining probes still wait the full evalWindowMs before judgment.
			const cleanElapsedMs = nowMs - this.probeCleanStartAtMs;
			const fastWindowMs = Math.min(evalWindowMs, Math.max(1_000, Math.round(baselineRttMs * 4.5)));
			let earlySuccess = false;
			if (
				!extraIosProbe &&
				cleanElapsedMs >= fastWindowMs &&
				cleanElapsedMs < evalWindowMs &&
				probedMetric &&
				probedMetric.goodputBps >= Math.max(128 * 1024, warmupFloor) &&
				snapshot.confirmedGoodputBps >= this.probeBaselineGoodputBps * 1.15 &&
				(snapshot.totalDiscards ?? 0) <= this.probeStartDiscards &&
				backlogRatio < 0.4 &&
				leadRatio < 0.75
			) {
				let incumbentSum = 0;
				let incumbentFound = 0;
				if (snapshot.laneHealthMetrics && this.probeIncumbentIds.length > 0) {
					for (const id of this.probeIncumbentIds) {
						const m = snapshot.laneHealthMetrics.find((x) => x.laneId === id);
						if (m) {
							incumbentSum += m.goodputBps;
							incumbentFound += 1;
						}
					}
				}
				if (incumbentFound === 0 || incumbentSum >= this.probeBaselineGoodputBps * 0.88) {
					earlySuccess = true;
				}
			}

			// Wait full clean RTT-scaled stabilization window unless earlySuccess fired
			// On high RTT paths the sender reports a five-second moving average.
			// Wait for a full post-warmup window before judging the extra PC.
			const requiredMs = extraIosProbe ? Math.max(5_000, evalWindowMs) : evalWindowMs;
			if (!earlySuccess && cleanElapsedMs < requiredMs) {
				return { type: 'noop' };
			}

			const gainThreshold = this.probeBaselineGoodputBps * MIN_PROBE_GAIN_RATIO;
			// On a long Android relay path the last lane can take several
			// seconds to establish. Give a near miss one bounded recheck
			// before draining it and paying setup again. Keep the 10% bar.
			if (
				this.profile.isAndroid && !this.profile.isIos && baselineRttMs >= 250 &&
				snapshot.connectionType === 'Secure Relay' && snapshot.transportDetail === 'TURN TCP/TLS' &&
				snapshot.activeLanes === this.probeTargetLanes && this.probeTargetLanes === 6 &&
				probedMetric?.health === 'healthy' && probedMetric.goodputBps >= warmupFloor &&
				snapshot.confirmedGoodputBps >= this.probeBaselineGoodputBps * 1.05 &&
				snapshot.confirmedGoodputBps < gainThreshold &&
				snapshot.totalDiscards === this.probeStartDiscards && backlogRatio < 0.25 && leadRatio < 0.65 &&
				demandRatio >= 0.75 && snapshot.flowCreditBytes >= 2 * 1024 * 1024 && snapshot.etaSeconds >= 10
			) {
				this.probeReviewUntilMs ??= nowMs + Math.min(2000, 5 * baselineRttMs);
				if (nowMs < this.probeReviewUntilMs) {
					this.lastActionSummary = `recheck:L${this.probeLaneId}`;
					return { type: 'noop' };
				}
			}
			// A single delayed chunk can temporarily push the lead above 85%.
			// Give a profitable probe one second to drain before rejecting it.
			if (
				extraIosProbe &&
				cleanElapsedMs < requiredMs + 1_000 &&
				snapshot.confirmedGoodputBps >= gainThreshold &&
				snapshot.totalDiscards === this.probeStartDiscards &&
				(leadRatio >= 0.85 || backlogRatio >= 0.4)
			) {
				return { type: 'noop' };
			}
			const keptLaneId = this.probeLaneId;
			const prevLanes = this.probeFromLanes;
			this.state = 'stable';
			this.probeLaneId = null;
			this.probeOpenedAtMs = null;
			this.probeCleanStartAtMs = null;
			this.lastEvalAtMs = nowMs;

			if (extraMobileProbe && snapshot.activeLanes <= prevLanes) {
				// An incumbent disappeared during the trial. The new lane now
				// replaces it, so rolling back would remove capacity twice.
				this.softMaxLanes = Math.min(prevLanes, this.limits.hardMaxLanes);
				this.lastActionSummary = `replacement:L${keptLaneId}`;
				return { type: 'noop' };
			}
			const extraProbeHealthy =
				!extraMobileProbe ||
				(probedMetric &&
					(!extraAndroidProbe || (probedMetric.tcpRelay && probedMetric.health === 'healthy')) &&
					probedMetric.goodputBps >= warmupFloor &&
					snapshot.totalDiscards === this.probeStartDiscards &&
					backlogRatio < 0.4 &&
					leadRatio < 0.85);
			const gained = snapshot.confirmedGoodputBps >= gainThreshold && backlogRatio < 0.78;
			if (extraProbeHealthy && (earlySuccess || gained)) {
				// Meaningful goodput gain! Keep the lane and allow next probe after brief settle
				this.peakStableGoodputBps = snapshot.confirmedGoodputBps;
				this.peakUpdatedAtMs = nowMs;
				this.peakLaneSignature = laneSignature;
				this.highBacklogStrikes = 0;
				this.degradationStrikes = 0;
				const settleMs = earlySuccess
					? Math.max(400, Math.min(POST_GAIN_SETTLE_MS, Math.round(baselineRttMs * 2)))
					: POST_GAIN_SETTLE_MS;
				this.nextProbeAllowedAtMs = nowMs + settleMs;
				const pct = Math.round((snapshot.confirmedGoodputBps / Math.max(1, this.probeBaselineGoodputBps) - 1) * 100);
				this.lastActionSummary = earlySuccess
					? `keep:L${keptLaneId}(fast +${pct}%)`
					: `keep:L${keptLaneId}(+${pct}%)`;
				return { type: 'noop' };
			}

			// Diminishing returns or congestion -> gracefully scale back down & lock soft ceiling.
			// Smart incumbent replacement: if the newly probed lane is >= 1.5x faster than the slowest
			// established lane, KEEP the fast new lane and drain the slowest incumbent instead!
			this.softMaxLanes = Math.max(this.limits.minLanes, prevLanes);
			this.nextProbeAllowedAtMs = nowMs + PROBE_NO_GAIN_COOLDOWN_MS;
			this.cooldownRelaxedAtMs = this.nextProbeAllowedAtMs;
			let preferredVictim: number | null = keptLaneId;
			if (!extraMobileProbe && keptLaneId !== null && snapshot.laneHealthMetrics && snapshot.laneHealthMetrics.length >= 2) {
				const probedM = snapshot.laneHealthMetrics.find((m) => m.laneId === keptLaneId);
				const incumbents = snapshot.laneHealthMetrics.filter(
					(m) => m.laneId !== keptLaneId && snapshot.activeLaneIds.includes(m.laneId)
				);
				if (probedM && incumbents.length > 0) {
					const slowestIncumbent = incumbents.reduce((a, b) => (a.goodputBps <= b.goodputBps ? a : b));
					if (probedM.goodputBps >= Math.max(256 * 1024, slowestIncumbent.goodputBps * 1.5)) {
						preferredVictim = null; // pickLaneToClose will pick the slowest incumbent!
					}
				}
			}
			const closeId = this.pickLaneToClose(
				snapshot.activeLaneIds,
				preferredVictim,
				snapshot.laneHealthMetrics
			);
			if (closeId !== null && snapshot.activeLanes > this.limits.minLanes) {
				const tag = !extraProbeHealthy
					? 'probe_pressure'
					: closeId !== keptLaneId
						? `swap_out:L${closeId}(keep_L${keptLaneId})`
						: `no_gain:${Math.round(snapshot.confirmedGoodputBps / 1024)}K<${Math.round(gainThreshold / 1024)}K`;
				this.lastActionSummary = `down:L${closeId}(${tag})`;
				return {
					type: 'scale_down',
					laneId: closeId,
					targetLanes: snapshot.activeLanes - 1,
					reason: extraProbeHealthy ? 'no_goodput_gain' : 'probe_pressure'
				};
			}
			return { type: 'noop' };
		}

		// 3) Stable state: relax soft ceiling gently after cooldown expires so links that improve can re-probe
		if (
			this.softMaxLanes < this.limits.hardMaxLanes &&
			this.cooldownRelaxedAtMs > 0 &&
			nowMs >= this.cooldownRelaxedAtMs
		) {
			this.softMaxLanes = Math.min(this.limits.hardMaxLanes, this.softMaxLanes + 1);
			this.cooldownRelaxedAtMs = nowMs + PROBE_COOLDOWN_MS;
		}

		// Reset reference peak & strikes whenever active lane composition changes
		if (laneSignature !== this.peakLaneSignature) {
			this.peakLaneSignature = laneSignature;
			this.peakStableGoodputBps = snapshot.confirmedGoodputBps;
			this.peakUpdatedAtMs = nowMs;
			this.degradationStrikes = 0;
		}

		// Track rolling aging peak goodput using an independent timestamp (half-life = 2 * evalWindowMs)
		// so a transient early surge NEVER becomes a permanent stale baseline!
		if (!isContaminated && snapshot.confirmedGoodputBps > 0) {
			const dtPeak = Math.max(0, nowMs - this.peakUpdatedAtMs);
			const halfLifeMs = Math.max(4_000, evalWindowMs * 2);
			const decayedPeak =
				this.peakStableGoodputBps > 0 && dtPeak > 0
					? this.peakStableGoodputBps * Math.pow(0.5, dtPeak / halfLifeMs)
					: this.peakStableGoodputBps;
			this.peakStableGoodputBps = Math.max(snapshot.confirmedGoodputBps, Math.round(decayedPeak));
			this.peakUpdatedAtMs = nowMs;
		} else {
			this.peakUpdatedAtMs = nowMs;
		}

		// Evaluate congestion/skew & upward probing on periodic ticks (every >= 1s in stable state)
		if (nowMs - this.lastEvalAtMs < 1_000) {
			return { type: 'noop' };
		}
		this.lastEvalAtMs = nowMs;

		// 3a) Emergency scale-down if too many healthy lanes cause persistent reorder skew or REAL transport buffer collapse
		// Uses `rawBufRatio` (actual DataChannel occupancy), NOT `demandRatio` (intentional pacing waits)!
		const minAutoKeepLanes = Math.max(this.limits.minLanes, this.profile.connectionType === 'Local network' ? 1 : 2);
		if (snapshot.activeLanes > minAutoKeepLanes && !isContaminated) {
			if (backlogRatio >= 0.78) {
				this.highBacklogStrikes += 1;
			} else if (backlogRatio < 0.6) {
				this.highBacklogStrikes = 0;
			}

			const degSpacingMs = Math.max(1_500, Math.round(evalWindowMs * 0.65));
			if (nowMs - this.lastDegradationCheckAtMs >= degSpacingMs) {
				this.lastDegradationCheckAtMs = nowMs;
				const isCongestionDrop =
					this.peakStableGoodputBps > 0 &&
					snapshot.confirmedGoodputBps > 0 &&
					snapshot.confirmedGoodputBps < this.peakStableGoodputBps * 0.65 &&
					rawBufRatio >= 0.75;
				if (isCongestionDrop) {
					this.degradationStrikes += 1;
				} else if (
					this.peakStableGoodputBps > 0 &&
					snapshot.confirmedGoodputBps >= this.peakStableGoodputBps * 0.78
				) {
					this.degradationStrikes = 0;
				}
			}

			if (this.highBacklogStrikes >= 2 || this.degradationStrikes >= 3) {
				const reason = this.highBacklogStrikes >= 2 ? 'high_reorder_backlog' : 'congestion_degradation';
				this.highBacklogStrikes = 0;
				this.degradationStrikes = 0;
				this.peakStableGoodputBps = snapshot.confirmedGoodputBps;
				this.peakUpdatedAtMs = nowMs;
				this.softMaxLanes = Math.max(minAutoKeepLanes, snapshot.activeLanes - 1);
				const softCooldownMs = Math.max(5_000, Math.min(15_000, Math.round(evalWindowMs * 2)));
				this.nextProbeAllowedAtMs = nowMs + softCooldownMs;
				this.cooldownRelaxedAtMs = this.nextProbeAllowedAtMs;
				const closeId = this.pickLaneToClose(
					snapshot.activeLaneIds,
					null,
					snapshot.laneHealthMetrics
				);
				if (closeId !== null) {
					this.lastActionSummary = `down:L${closeId}(${reason})`;
					return {
						type: 'scale_down',
						laneId: closeId,
						targetLanes: snapshot.activeLanes - 1,
						reason
					};
				}
			}
		}

		// 3b) Enforce hard cap if connectionType switched (e.g. settled on Local network)
		if (snapshot.activeLanes > this.limits.hardMaxLanes) {
			const closeId = this.pickLaneToClose(
				snapshot.activeLaneIds,
				null,
				snapshot.laneHealthMetrics
			);
			if (closeId !== null) {
				return {
					type: 'scale_down',
					laneId: closeId,
					targetLanes: snapshot.activeLanes - 1,
					reason: 'profile_ceiling'
				};
			}
		}

		// 3c) Probe UP (+1 bulk lane) only when healthy lanes are transport-demanded & uncontaminated
		const extraIosLane = this.profile.isIos && snapshot.activeLanes >= 5;
		// At most one extra connection attempt per transfer. Leave enough room
		// for its in-flight chunks and for out-of-order delivery on mobile.
		const canTryExtra =
			extraIosLane &&
			!this.triedExtraIosLane &&
			snapshot.transportDetail === 'TURN TCP/TLS' &&
			(snapshot.rttMs ?? 0) >= 250 &&
			snapshot.remainingBytes >= 64 * 1024 * 1024 &&
			snapshot.etaSeconds >= 20 &&
			demandRatio >= 0.75 &&
			rawBufRatio < 0.75 &&
			leadRatio < 0.65 &&
			backlogRatio < 0.25 &&
			snapshot.flowCreditBytes >= 2 * 1024 * 1024 &&
			snapshot.totalDiscards === 0 &&
			snapshot.activeLaneIds.every((id) =>
				snapshot.laneHealthMetrics?.some(
					(m) => m.laneId === id && m.health === 'healthy' && m.goodputBps >= 128 * 1024
				)
			);
		// Busy sender buffers alone can mean useful demand. When the
		// control path is also queuing, defer extra Android relay probes
		// for this tick. Do not lower the cap or block lane recovery.
		const initial = this.profile.initialRttMs;
		const relayQueuing = this.profile.isAndroid && !this.profile.isIos &&
			this.profile.initialTransport === 'TURN TCP/TLS' &&
			snapshot.transportDetail === 'TURN TCP/TLS' &&
			snapshot.activeLanes >= 4 && rawBufRatio >= 0.8 &&
			typeof initial === 'number' && initial >= 100 &&
			(snapshot.rttMs ?? 0) >= initial * 1.35;
		// Two optional Android slots, one at a time. Never pay for them
		// until all six existing lanes report healthy delivery and L0 is clear.
		const extraAndroidLane = this.profile.isAndroid && !this.profile.isIos && snapshot.activeLanes >= 6;
		const canTryAndroid = extraAndroidLane && snapshot.transportDetail === 'TURN TCP/TLS' &&
			typeof initial === 'number' && (snapshot.rttMs ?? 0) > 0 && (snapshot.rttMs ?? 0) <= initial * 1.25 &&
			snapshot.remainingBytes >= 8 * 1024 * 1024 && snapshot.totalDiscards === 0 &&
			demandRatio >= 0.65 && rawBufRatio < 0.8 && leadRatio < 0.5 && backlogRatio < 0.15 &&
			snapshot.flowCreditBytes >= snapshot.negotiatedMaxCreditBytes / 2 &&
			snapshot.activeLaneIds.every((id) => snapshot.laneHealthMetrics?.some(
				(m) => m.laneId === id && m.tcpRelay && m.health === 'healthy' &&
					m.stallAgeMs <= Math.max(750, initial * 3) && m.goodputBps >= 96 * 1024
			));
		const canScaleUp =
			!relayQueuing && (!extraAndroidLane || canTryAndroid) &&
			!snapshot.openingLaneIds?.length &&
			(!extraIosLane || canTryExtra) &&
			!isContaminated &&
			nowMs >= this.nextProbeAllowedAtMs &&
			snapshot.activeLanes < this.softMaxLanes &&
			snapshot.activeLanes < this.limits.hardMaxLanes &&
			snapshot.confirmedGoodputBps > 0 &&
			snapshot.remainingBytes >= MIN_REMAINING_BYTES_TO_SCALE_UP &&
			snapshot.etaSeconds >= MIN_ETA_SECONDS_TO_SCALE_UP &&
			demandRatio >= 0.3 &&
			snapshot.flowCreditBytes >= 1024 * 1024 &&
			backlogRatio < 0.45 &&
			snapshot.retryQueueLength === 0;

		if (canScaleUp) {
			const nextLaneId = this.pickNextFreeLaneId(usedLaneIds);
			if (nextLaneId !== null) {
				if (extraIosLane) this.triedExtraIosLane = true;
				this.state = 'probing_up';
				this.probeLaneId = nextLaneId;
				this.probeFromLanes = snapshot.activeLanes;
				this.probeTargetLanes = snapshot.activeLanes + 1;
				// During startup the aggregate moving average includes time
				// before any bulk delivery. Do not attribute that ramp to L7/L8.
				const incumbents = extraAndroidLane ? snapshot.laneHealthMetrics?.reduce(
					(sum, m) => snapshot.activeLaneIds.includes(m.laneId) ? sum + m.goodputBps : sum, 0
				) : 0;
				this.probeBaselineGoodputBps = Math.max(snapshot.confirmedGoodputBps, incumbents ?? 0);
				this.probeRequestedAtMs = nowMs;
				this.probeReopened = false;
				this.probeOpenedAtMs = null;
				this.probeCleanStartAtMs = null;
				this.probeStartDiscards = snapshot.totalDiscards ?? 0;
				this.probeReviewUntilMs = null;
				this.probeIncumbentIds = [...snapshot.activeLaneIds];
				this.lastActionSummary = `probe_up:L${nextLaneId}(base=${Math.round(snapshot.confirmedGoodputBps / 1024)}K)`;
				return {
					type: 'scale_up',
					laneId: nextLaneId,
					targetLanes: this.probeTargetLanes,
					reason: 'transport_saturated_probe'
				};
			}
		}

		return { type: 'noop' };
	}
}
