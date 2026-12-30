// Real WebRTC DataChannel streaming file & folder transfer engine with:
// - Off-thread Rust/WASM PAKE + X25519 + ML-KEM-768 + XChaCha20-Poly1305 encryption
// - Multi-PeerConnection parallel PQ lane striping (independent SCTP associations & HKDF-SHA384 subkeys)
// - Dynamic work-pull range scheduling + bounded in-order reassembly (zero OOM on mobile)
// - Authoritative W3C `transport.selectedCandidatePairId` route/RTT/TURN-protocol inspection
// - Receiver-confirmed end-to-end goodput & adaptive no-progress ACK watchdog
// - Streaming `file.stream()`, File System Access API / OPFS disk writes, and verified SHA-256 resume

import type { AsyncSha256Handle, AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { type createBoundedSerialQueue, DEFAULT_HOST_CTRL_MAX_FRAMES } from './admissionGuards';
import { isValidPublicId } from '@lib/crypto/p2pCrypto';
import { delayedRelayLimit, relayPressure, updateRelayWindow, type RelayWindowState } from './relayWindow';
import { isRelayOffer, type RelayOffer } from './relayLane';
import { holdTempFile } from './opfsTemp';
import { isIosDevice } from './wakeLock';
import {
	LONG_RELAY_RTT_MS, RELAY_QUEUE_ACK_SAMPLES, SLOW_RELAY_QUEUE_BYTES,
	relayFileReader, tcpFeedbackDelay, tcpQueueCeiling
} from './relayFlow';
import {
	ADAPTIVE_STRIPE_MIN_BYTES, DIRECT_RATE_MAX_RTT_MS, LOSSY_DIRECT_RTT_MS, MAX_SECONDARY_LANE_ID, SHORT_DIRECT_RTT_MS, type LaneHealthMetric, type LaneScalingSnapshot
} from './adaptiveLanes';
import { DirectRateController, type DirectSendStamp } from './directRate';
import {
	isTimerWorkerActive,
	unthrottledClearInterval,
	unthrottledClearTimeout,
	unthrottledSetInterval,
	unthrottledSetTimeout,
	type UnthrottledTimerHandle
} from './unthrottledTimer';

import {
	CHUNK_PAYLOAD_BYTES,
	DIRECT_COLD_HIGH_WATER,
	DIRECT_COLD_PACING_BPS,
	DIRECT_MAX_HIGH_WATER,
	DIRECT_MAX_PACING_BPS,
	DIRECT_MIN_HIGH_WATER,
	DIRECT_MIN_PACING_BPS,
	FALLBACK_MAX_BYTES_DESKTOP,
	FALLBACK_MAX_BYTES_MOBILE,
	FLAG_FINAL_CHUNK,
	FRAME_CONTROL,
	FRAME_CRYPTO_OVERHEAD_BYTES,
	FRAME_FILE_CHUNK,
	FRAME_FILE_COMPLETE,
	FRAME_MANIFEST,
	FRAME_REKEY,
	FRAME_WIRE_OVERHEAD_BYTES,
	MAX_MANIFEST_BYTES,
	MAX_REORDER_WINDOW_CHUNKS,
	RELAY_INIT_HIGH_WATER,
	RELAY_MAX_HIGH_WATER,
	RELAY_MIN_HIGH_WATER,
	RELAY_TCP_INIT_HIGH_WATER,
	RELAY_TCP_INIT_PACING_BPS,
	RELAY_TCP_MAX_HIGH_WATER,
	RELAY_TCP_MAX_PACING_BPS,
	RELAY_TCP_MIN_HIGH_WATER,
	RELAY_TCP_MIN_PACING_BPS,
	RELAY_UDP_INIT_PACING_BPS,
	RELAY_UDP_MAX_PACING_BPS,
	RELAY_UDP_MIN_PACING_BPS,
	computeFilePrefixSha256,
	decodeReceivedBitmap,
	detectConnectionDetails,
	encodeManifest,
	readConnectionPath,
	type ConnectionPath,
	encodeReceivedBitmap,
	getBackpressureWatermarks,
	isBitmapBitSet,
	sanitizeLocalPath,
	encodeRttProbe,
	decodeRttProbe,
	decodeRxReceipt,
	type ConnectionDetails,
	type ConnectionTypeLabel,
	type FileManifest,
	type FileManifestEntry,
	type HostSendOptions,
	type ResumeCheckpoint,
	type SelectedFileItem,
	type TransferTelemetry
} from './protocolFrames';

export {
	CHUNK_PAYLOAD_BYTES,
	FALLBACK_MAX_BYTES_DESKTOP,
	FALLBACK_MAX_BYTES_MOBILE,
	FLAG_FINAL_CHUNK,
	FRAME_CONTROL,
	FRAME_FILE_CHUNK,
	FRAME_FILE_COMPLETE,
	FRAME_MANIFEST,
	FRAME_REKEY,
	FRAME_WIRE_OVERHEAD_BYTES,
	MAX_REORDER_WINDOW_CHUNKS,
	checkFileSelection,
	clearPendingHostRoom,
	collectDroppedFiles,
	collectFileList,
	computeFilePrefixSha256,
	consumePendingHostRoom,
	decodeReceivedBitmap,
	detectConnectionDetails,
	detectConnectionType,
	encodeReceivedBitmap,
	getBackpressureWatermarks,
	getPendingHostRoom,
	getSessionHostRoomMeta,
	isBitmapBitSet,
	openRttChannel,
	openRttEcho,
	sanitizeLocalPath,
	setPendingHostRoom,
	type RttEcho,
	type ConnectionDetails,
	type ConnectionTypeLabel,
	type FileManifest,
	type FileManifestEntry,
	type HostSendOptions,
	type PendingHostRoomHandoff,
	type ResumeCheckpoint,
	type SelectedFileItem,
	type SessionHostRoomMeta,
	type TransferTelemetry
} from './protocolFrames';

const REKEY_TRIGGER_SEQ = 16_000_000n; // Trigger synchronized Rekey before Rust's 1 << 24 (16,777,216) cap
const LANE_DISCARD_POLL_INTERVAL_MS = 500; // Fast 500ms closed-loop polling of packetsDiscardedOnSend & per-lane RTT

const DISK_WRITE_COALESCE_BYTES = 1024 * 1024; // 1 MiB write batching for File System Access / OPFS
const MEMORY_BLOB_PART_BYTES = 8 * 1024 * 1024; // in-memory receive Blob part when OPFS is unavailable
const INITIAL_FLOW_CREDIT_BYTES = 8 * 1024 * 1024; // 8 MiB baseline receiver flow-control window
const MOBILE_FLOW_CREDIT_BYTES = 6 * 1024 * 1024; // 6 MiB conservative mobile RAM budget
const DESKTOP_FLOW_CREDIT_BYTES = 12 * 1024 * 1024; // 12 MiB desktop high-BDP window
const FLOW_CREDIT_GRANT_THRESHOLD = 256 * 1024; // Credit refresh every 256 KiB drained
const CONTROL_FEEDBACK_DELAY_MS = 150;
const TCP_GAP_COALESCE_MS = 8;
const TCP_SACK_THRESHOLD = 128 * 1024;
const SMALL_FILE_BYTES = 64 * 1024;
// File data only. Control, manifests and legacy transfers retain v1 framing.
const DIRECT_FRAME_MIN_BYTES = 8 * 1024 * 1024;
const DIRECT_FRAME_SCALE = 4;
const DIRECT_MESSAGE_BYTES = DIRECT_FRAME_SCALE * (CHUNK_PAYLOAD_BYTES + FRAME_CRYPTO_OVERHEAD_BYTES);
const DIRECT_PAYLOAD_BYTES = DIRECT_MESSAGE_BYTES - FRAME_CRYPTO_OVERHEAD_BYTES;

function supportsDirectFrames(pc: RTCPeerConnection): boolean {
	const limit = pc.sctp?.maxMessageSize;
	return limit === 0 || (typeof limit === 'number' && limit >= DIRECT_MESSAGE_BYTES);
}

// Pace all direct UDP bulk lanes with one delivery-rate controller (directRate.ts).
// Relay lanes keep their dedicated TURN UDP/TCP controllers. Tests of the
// per-lane direct logic switch it off.
export const directRateSettings = { enabled: true };
// Paths at or below DIRECT_RATE_MAX_RTT_MS (initial ICE RTT) use the shared
// controller. Above it, the per-lane windows still ramp SCTP associations
// faster in the lab, so they keep that logic.
/** Burst allowance for the shared direct pacer. Covers timer jitter without dumping a window. */
// A WebSocket relay lane is an ordinary autotuned TCP connection. Keep about
// 1 MiB in the browser queue. Its kernel and the proxies behind it accept far
// more, so bufferedAmount says nothing about how fast a lane drains: on a
// phone one lane ran at 0.5 MB/s next to one at 3 MB/s and queued 15 s of
// data that held the whole file. Size each lane's window to its own rate.
const RELAY_WS_HIGH_WATER = 1024 * 1024;
const RELAY_WS_WINDOW_FRAMES = 1024;
const RELAY_WS_START_FRAMES = 256;
const RELAY_WS_MIN_FRAMES = 48;
/** Frames sealed per worker call. Single frames protect the small sockets of WebRTC relays only. */
const RELAY_WS_BATCH_FRAMES = 16;
/** In-flight data per relay lane, in multiples of its delivery-rate x ACK-delay product. */
const RELAY_WS_WINDOW_GAIN = 2;
// Frames a cold long TCP relay lane may have unconfirmed before its first
// delivery. It fits a stock relay's pinned 128 KiB socket buffer.
const RELAY_START_FRAMES = 4;
const DIRECT_PACE_BURST_MS = 4;
const DIRECT_PACE_MAX_BURST_MS = 12;

/** The route badge names the route of the file data. The control lane can stay on a direct one. */
function shownRoute(connectionType: ConnectionTypeLabel, transportDetail: string | null, relayWs: boolean) {
	return relayWs
		? { connectionType: 'Secure Relay' as const, transportDetail: 'WebSocket' } : { connectionType, transportDetail };
}

const STRIPE_BLOCK_CHUNKS = 8; // ~128 KiB dynamic work-pull block per lane
const CRYPTO_BATCH_CHUNKS = 4;
const FAST_DIRECT_BATCH_CHUNKS = 8;
const FAST_DIRECT_RATE = 16 * 1024 * 1024;
const MOBILE_MAX_REORDER_BYTES = 4 * 1024 * 1024; // 4 MiB hard cap on mobile out-of-order buffer
const DESKTOP_MAX_REORDER_BYTES = 8 * 1024 * 1024; // 8 MiB hard cap on desktop out-of-order buffer
// Relay lanes are autotuned TCP connections. At 300-400 ms the credit and
// reorder windows, not the path, bound them: 4 MiB in flight is ~6 MB/s.
// A receiver raises both once its first relay lane pairs.
const RELAY_MAX_REORDER_BYTES = 16 * 1024 * 1024;
const RELAY_FLOW_CREDIT_BYTES = 16 * 1024 * 1024;
const MAX_WIRE_FRAME_BYTES = 256 * 1024; // Hard receiver cap per incoming wire frame (anti-OOM)
const MAX_QUEUED_RECEIVER_FRAMES = 4096; // Hard receiver cap on total queued encrypted/pending frames
const QUEUED_WIRE_HEADROOM_BYTES = 512 * 1024; // Extra headroom over two credit windows

// Each ordered chunk can return credit, each file an ACK. Leave room for a
// trailing credit after its file ACK and the final transfer ACK.
const MAX_UNACKED_FRAMES = DEFAULT_HOST_CTRL_MAX_FRAMES - 2;
// Chrome can scan the whole file on close. Allow 10 MB/s after confirmed delivery.
const FILE_CLOSE_BYTES_PER_MS = 10_000;
const NO_PROGRESS_WATCHDOG_MS = 45_000; // Adaptive completion watchdog (never kills slow transfers making progress)
const TELEMETRY_INTERVAL_MS = 250;
const SPEED_WINDOW_MS = 3000; // 3-second smoothed goodput window for low/medium RTT links
const HIGH_RTT_SPEED_WINDOW_MS = 5000; // 5-second smoothed goodput window for >= 250ms cellular/WAN links
const STATS_POLL_INTERVAL_MS = 2000;

interface ResumeRequestPayload {
	max_chunk_payload_bytes?: number;
	chunk_payload_bytes?: number;
	completed_file_ids: number[];
	current_file_id: number;
	byte_offset: number;
	expected_chunk_index: number;
	prefix_sha256_hex: string;
}

interface OutstandingChunkRecord {
	key: string;
	fileId: number;
	chunkIndex: number;
	bytes: Uint8Array;
	isFinal: boolean;
	firstSentAt: number;
	lastSentAt: number;
	lastLaneId: number;
	attempts: number;
	/** Delivery-rate stamp from the shared direct controller for the latest send. */
	stamp?: DirectSendStamp;
	/** Where the latest copy ends in the wire bytes of its lane (for receiver receipts). */
	wireEnd?: number;
	arrivedBeforeClose?: boolean;
}

/** Keep the scheduler's outstanding counts in sync with retries and selective ACKs. */
class OutstandingChunks extends Map<string, OutstandingChunkRecord> {
	private readonly counts = new Map<number, number>();

	count(id: number): number {
		return this.counts.get(id) ?? 0;
	}

	private adjust(id: number, delta: number): void {
		if (id < 0) return; // waiting to be reassigned
		const n = this.count(id) + delta;
		if (n) this.counts.set(id, n);
		else this.counts.delete(id);
	}

	override set(key: string, rec: OutstandingChunkRecord): this {
		const old = this.get(key);
		if (old) this.adjust(old.lastLaneId, -1);
		this.adjust(rec.lastLaneId, 1);
		return super.set(key, rec);
	}

	move(rec: OutstandingChunkRecord, id: number): void {
		this.adjust(rec.lastLaneId, -1);
		rec.lastLaneId = id;
		rec.wireEnd = undefined;
		this.adjust(id, 1);
	}

	override delete(key: string): boolean {
		const rec = this.get(key);
		if (rec) this.adjust(rec.lastLaneId, -1);
		return super.delete(key);
	}

	override clear(): void {
		this.counts.clear();
		super.clear();
	}
}

interface ActiveLane {
	path?: ConnectionPath;
	polling?: boolean;
	tcpTurn?: boolean;
	relayWindow?: RelayWindowState;
	discardPending?: boolean;
	pathEpoch: number;
	pathStartedAt: number;
	lastDiscardCounter: number | null;
	lastProbeAt: number;
	laneId: number;
	pc: RTCPeerConnection;
	dc: RTCDataChannel;
	session: AsyncTransferSession;
	closed: boolean;
	draining: boolean;
	health: 'healthy' | 'suspect' | 'quarantined';
	openedAt: number;
	lastSentAt: number;
	initialAuthBytes: number;
	lastAuthBytes: number;
	lastAuthProgressAt: number;
	probeAuthBytes: number;
	probeAuthAt: number;
	recentAuthSamples: Array<{ t: number; bytes: number }>;
	recentAuthRateBps: number;
	frameIntervalMs?: number;
	cleanPeakRateBps: number;
	rttMs: number | null;
	minRttMs: number | null;
	ackLatenciesMs: number[];
	ackP25Ms: number | null;
	ackP50Ms: number | null;
	fullBufStrikes: number;
	packetsDiscardedOnSend: number;
	discardCeilingHw: number;
	pacingRateBps: number;
	nextSendAllowedAt: number;
	lastPacingAdjustAt: number;
	reservedWireBytes: number;
	highWater: number;
	lastHwUpAt: number;
	lastHwDownAt: number;
	quarantinedAt: number;
	frozenQueue?: { since: number; bytes: number };
	frontierProbe?: { fileId: number; started: number; epoch: number };
	replacementRequested: boolean;
	detachListeners?: () => void;
	/** Last cumulative STUN RTT counters of the selected pair, and the latest interval average. */
	stunPrev?: { totalSec: number; responses: number };
	/** Wire bytes sent on this lane and, per frame, where it ends (for receiver receipts). */
	txBytes?: number;
	rxBytes?: number;
	rxQueue?: Map<number, OutstandingChunkRecord>;
	/** Smoothed share of health checks with a full browser queue (SCTP window-limited). */
	backlogEwma?: number;
	crippledSince?: number;
	stunAvgMs?: number;
	stunSamples?: number;
	/** A long TCP relay lane has reached its feedback window after slow start on this path. */
	relayStartDone?: boolean;
	/** Lane over the server's WebSocket relay (relayLane.ts). TCP paces it. */
	relayWs?: boolean;
	relayPeakBps?: number;
	relayMinAckMs?: number;
	relayFilterAt?: number;
}

/**
 * Streaming PQ-encrypted Host sender with:
 * - Multi-PeerConnection dynamic work-pull striping (1 primary lane + adaptive parallel lanes)
 * - Bounded reorder window so mobile receivers never exceed ~2 MiB reorder memory
 * - Receiver-confirmed goodput & adaptive no-progress ACK watchdog
 * - Clean retransmission on healthy lanes if a secondary lane drops
 */
export class HostFileSender {
	controlQueue?: ReturnType<typeof createBoundedSerialQueue>;
	private paused = false;
	private interruptRead?: (error?: Error) => void;
	private cancelled = false;
	private resumeResolvers: Array<() => void> = [];
	private wakeResolvers: Array<() => void> = [];
	private flowCreditBytes = INITIAL_FLOW_CREDIT_BYTES;
	private receivedAck: { files: number; bytes: number } | null = null;
	private receiverDoneDiag: string | null = null;
	private lastAuthAdvanceAt = 0;
	private ackResolver: ((ack: { files: number; bytes: number }) => void) | null = null;
	private ackRejecter: ((err: Error) => void) | null = null;
	private fileIds = new Set<number>();
	private completedFileAckSet = new Set<number>();
	private fileAckWaiters = new Map<number, Array<() => void>>();
	private pendingResumeRequest: ResumeRequestPayload | null = null;
	private resumeReqResolver: ((req: ResumeRequestPayload | null) => void) | null = null;

	// Receiver-confirmed telemetry & reorder window tracking
	private receiverConfirmedBytes = 0;
	private receiverAuthenticatedBytes = 0;
	private receiverReorderBytes = 0;
	private receiverDiskPendingBytes = 0;
	private receiverBacklogBytes = 0;
	private receiverContiguousFileId = 0;
	private receiverContiguousChunkIndex = 0;
	private currentSendingFileId = 0;
	private currentSendingChunkIndex = 0;
	private currentBlockedBy: 'none' | 'paused' | 'credit' | 'reorder' | 'pace' | 'buffer' | 'outstanding' = 'none';
	private holRescueCount = 0;
	private frontierRetries = 0;
	// Shared across lanes. Entries disappear on SACK, contiguous ACK or retirement.
	private frontierPending: string[] = [];
	private cumulativeDiscards = 0;
	private ctrlFramesReceived = 0;
	private remoteRelayProtocol: string | null = null;
	// Separate progress watchdog clocks so reverse control frames never mask a stalled forward data path
	private progressBaselineAt = 0;
	private lastUniqueAuthAt = 0;
	private lastContiguousAt = 0;
	private lastControlAt = 0;
	private manifestReady = false;
	private peerSupportsDirectFrames = false;
	private dedicatedControlLane = false;
	private hasEverOpenedBulkLane = false;
	private zeroBulkLanesSince = 0;
	private lastZeroBulkReplaceReqAt = 0;
	private onRequestLaneReplacement?: (laneId: number, reason: string) => boolean | void;
	private onPeerReady?: (peer: { relayWs: boolean }) => void;
	private peerSupportsRelayWs = false;
	private pendingRelayLimits: { credit: unknown; reorder: unknown } | null = null;
	private relayLimitsApplied = false;
	private controlDc: RTCDataChannel | null = null;
	private controlSession: AsyncTransferSession | null = null;
	private negotiatedMaxCreditBytes = INITIAL_FLOW_CREDIT_BYTES;
	private negotiatedMaxReorderBytes = MOBILE_MAX_REORDER_BYTES;
	private negotiatedMaxReorderChunks = MAX_REORDER_WINDOW_CHUNKS;
	private transportLost = false;
	private currentTotalBytes = 0;
	private currentGoodputBps = 0;
	private negotiatedPayloadBytes = CHUNK_PAYLOAD_BYTES;
	private currentEtaSeconds = 0;
	private currentHighWater = RELAY_INIT_HIGH_WATER;
	private currentCachedConn: ConnectionDetails = {
		connectionType: 'Connecting',
		transportDetail: null,
		localRelayProtocol: null,
		rttMs: null
	};
	private currentTransportLabel: string | null = null;
	private controlRttSamples: number[] = [];
	private controlRttFloorMs = 0;
	private recoveryActive = false;
	private nextHealthCheckAt = 0;
	private fileTransitionActive = false;
	private lastBlockedSampleAt = 0;
	private paceBlockedMs = 0;
	private bufferBlockedMs = 0;
	private outstandingBlockedMs = 0;
	private creditBlockedMs = 0;
	private reorderBlockedMs = 0;
	private blockedWindowTotalMs = 0;
	private blockedBufferFraction = 0;
	private bufferLaneMs = 0;
	private lastBufferShare = 0;
	private lastWaitSummary = '0/0/0/0/0';
	private lastCleanPeakDecayAt = 0;

	// Active parallel lanes (lane 0 = dedicated control plane for >=4 MiB; lanes 1..8 = disposable bulk lanes)
	private lanes = new Map<number, ActiveLane>();
	private lastObservedLaneAuthBytes = new Map<number, number>();
	// Single global map of genuinely unconfirmed (non-contiguous & non-SACKed) chunks
	private outstandingChunks = new OutstandingChunks();
	private retryChunks: Array<{ fileId: number; chunkIndex: number; bytes: Uint8Array; isFinal: boolean }> = [];
	private retryKeys = new Set<string>();
	private lastTelemetry: TransferTelemetry | null = null;
	private progressCb: ((t: TransferTelemetry) => void) | null = null;
	// One controller and one pacing clock for every direct UDP bulk lane.
	private directCc = new DirectRateController();
	private directNextSendAt = 0;
	/** Decided once per transfer from the control connection's ICE RTT. */
	private directCcEnabled = false;
	private directCcDecided = false;
	// L0 round trips for the shared controller: id -> send time.
	private pingSeq = 0;
	private pingSent = new Map<number, number>();
	private pingTimer: UnthrottledTimerHandle | null = null;
	private rttChannel: RTCDataChannel | null = null;
	private retiredLaneIds = new Set<number>();
	private directRecycles = 0;

	private wakeAll(): void {
		const list = this.wakeResolvers.splice(0);
		for (const fn of list) fn();
	}

	// A retry or a falling local bufferedAmount says nothing about delivery to the receiver.
	private receiverProgressTimedOut(now: number, since = 0, closingBytes = 0): boolean {
		const last = Math.max(this.progressBaselineAt, this.lastUniqueAuthAt, this.lastContiguousAt, since);
		const closeMs = this.outstandingChunks.size ? 0 : closingBytes / FILE_CLOSE_BYTES_PER_MS;
		return !this.paused && now - last >= NO_PROGRESS_WATCHDOG_MS + closeMs;
	}

	private isChunkAlreadyConfirmed(fileId: number, chunkIndex: number): boolean {
		return (
			this.completedFileAckSet.has(fileId) ||
			(this.receiverContiguousFileId === fileId &&
				chunkIndex < this.receiverContiguousChunkIndex)
		);
	}

	private effectiveLaneBuffered(lane: ActiveLane): number {
		return lane.dc.bufferedAmount + lane.reservedWireBytes;
	}

	private laneCanAdmitWire(lane: ActiveLane, highWater: number, wireBytes: number): boolean {
		const eff = this.effectiveLaneBuffered(lane);
		return eff === 0 || eff + wireBytes <= highWater;
	}

	private recordBlockedSample(
		now: number,
		nextBlockedBy: 'none' | 'pace' | 'buffer' | 'outstanding' | 'credit' | 'reorder' | 'paused',
		bufferFraction = 0
	): void {
		// Attribute the elapsed interval since the previous transition to the PREVIOUS blocked state!
		if (this.lastBlockedSampleAt > 0) {
			const dt = Math.max(0, Math.min(250, now - this.lastBlockedSampleAt));
			if (this.currentBlockedBy !== 'none') this.directCc.noteBlocked(this.currentBlockedBy === 'pace', dt);
			this.blockedWindowTotalMs += dt;
			this.bufferLaneMs += this.blockedBufferFraction * dt;
			if (this.currentBlockedBy === 'pace') {
				this.paceBlockedMs += dt;
			} else if (this.currentBlockedBy === 'buffer') {
				this.bufferBlockedMs += dt;
			} else if (this.currentBlockedBy === 'outstanding') {
				this.outstandingBlockedMs += dt;
			} else if (this.currentBlockedBy === 'credit') {
				this.creditBlockedMs += dt;
			} else if (this.currentBlockedBy === 'reorder') {
				this.reorderBlockedMs += dt;
			}
		}
		this.lastBlockedSampleAt = now;
		this.blockedBufferFraction = bufferFraction;
		this.currentBlockedBy = nextBlockedBy;
	}

	/**
	 * Advance a bulk lane's smooth wire pacing deadline using a bounded token bucket.
	 * Prevents multi-frame burst dumps into Chromium's UDP/TCP socket while allowing up to
	 * ~4ms burst smoothing so JS timer granularity never artificially caps 10+ MiB/s Direct lanes!
	 */
	private advanceLanePacing(lane: ActiveLane, wireBytes: number, now: number): void {
		if (lane.laneId === 0) return;
		if (this.isDirectCcLane(lane)) {
			const rate = this.directCc.pacingRateBps();
			const frameMs = (wireBytes / rate) * 1000;
			const burstMs = Math.min(DIRECT_PACE_MAX_BURST_MS, Math.max(DIRECT_PACE_BURST_MS, frameMs));
			this.directNextSendAt = Math.max(now - burstMs, this.directNextSendAt) + frameMs;
			this.syncDirectLanes();
			return;
		}
		if (lane.pacingRateBps <= 0) return;
		const frameDelayMs = (wireBytes / lane.pacingRateBps) * 1000;
		const burstAllowanceMs = Math.min(4, frameDelayMs * 1.5);
		const floorTs = now - burstAllowanceMs;
		lane.nextSendAllowedAt = Math.max(floorTs, lane.nextSendAllowedAt) + frameDelayMs;
	}

	/** Direct UDP bulk lanes share `directCc`. Relay and TCP lanes keep their own controllers. */
	private isDirectCcLane(lane: ActiveLane): boolean {
		if (!directRateSettings.enabled || !this.directCcEnabled || lane.laneId === 0 || lane.relayWs) return false;
		const ct = this.laneRoute(lane).connectionType;
		return (ct === 'Local network' || ct === 'Direct P2P') && !this.laneUsesTcp(lane);
	}

	private directLaneCount(): number {
		let n = 0;
		for (const l of this.lanes.values()) {
			if (!l.closed && !l.draining && l.dc.readyState === 'open' && this.isDirectCcLane(l)) n++;
		}
		return n;
	}

	/** Unconfirmed frames on direct lanes. Inflight for the shared window. */
	private directOutstandingFrames(): number {
		let frames = 0;
		for (const l of this.lanes.values()) {
			if (!l.closed && this.isDirectCcLane(l)) frames += this.outstandingChunks.count(l.laneId);
		}
		return frames;
	}

	private directInflightBytes(): number {
		let bytes = 0;
		for (const l of this.lanes.values()) {
			if (l.closed || l.health === 'quarantined' || !this.isDirectCcLane(l) || !l.rxQueue?.size) continue;
			for (const rec of l.rxQueue.values()) bytes += rec.bytes.byteLength;
		}
		return bytes;
	}

	/** Unconfirmed data that has left the browser queue. */
	private directNetInflightBytes(): number {
		let queued = 0;
		for (const l of this.lanes.values()) {
			if (!l.closed && this.isDirectCcLane(l)) queued += l.dc.bufferedAmount;
		}
		return Math.max(0, this.directInflightBytes() - queued);
	}

	// A queued frame makes SCTP grow its window. Keep about one frame per lane,
	// or 4 ms of the shared rate on fast links, so the pacer stays in control.
	private directLaneHighWater(): number {
		const wire = this.negotiatedPayloadBytes + FRAME_WIRE_OVERHEAD_BYTES;
		// SCTP grows its window only while it has data waiting. Refilling a lane
		// takes a crypto worker round trip, an IPC update of bufferedAmount and
		// a scheduler wake-up, so one frame leaves gaps. Keep two frames, or
		// about 20 ms of the lane's share, queued. The shared window still
		// bounds what reaches the network.
		const share = this.directCc.pacingRateBps() / Math.max(1, this.directLaneCount());
		const target = Math.ceil((share * 0.02) / wire) * wire;
		const floor = this.directCc.getMode() === 'startup' ? 3 * wire : 2 * wire;
		return Math.max(floor, Math.min(DIRECT_MAX_HIGH_WATER, target));
	}

	private syncDirectLanes(): void {
		const hw = this.directLaneHighWater();
		const rate = this.directCc.pacingRateBps();
		for (const l of this.lanes.values()) {
			if (l.closed || !this.isDirectCcLane(l)) continue;
			l.pacingRateBps = rate;
			l.highWater = hw;
			l.nextSendAllowedAt = this.directNextSendAt;
		}
	}

	// Round-trip probes on a separate channel of the control connection. The
	// echo needs no crypto worker and waits in no bulk SCTP queue, yet the
	// packets cross the same bottleneck as the bulk lanes.
	private startRttPings(ch: RTCDataChannel | null | undefined): void {
		if (!directRateSettings.enabled || this.pingTimer || !ch) return;
		this.rttChannel = ch;
		ch.onmessage = (ev) => {
			const receipt = decodeRxReceipt(ev.data);
			if (receipt) {
				this.onRxReceipt(receipt);
				return;
			}
			const id = decodeRttProbe(ev.data);
			const sentAt = id === null ? undefined : this.pingSent.get(id);
			if (sentAt === undefined || id === null) return;
			this.pingSent.delete(id);
			const now = performance.now();
			this.directCc.onPingRtt(now - sentAt, now);
		};
		const tick = () => {
			this.pingTimer = null;
			if (this.cancelled || ch.readyState === 'closed' || ch.readyState === 'closing' ||
				this.bulkDeliveryComplete()) return;
			if (ch.readyState === 'open' && this.directLaneCount() > 0 && !this.paused && ch.bufferedAmount < 1024) {
				const id = (++this.pingSeq) >>> 0;
				try {
					ch.send(encodeRttProbe(id));
					const sentAt = performance.now();
					this.pingSent.set(id, sentAt);
					for (const [k, t] of this.pingSent) {
						if (sentAt - t > 5_000) this.pingSent.delete(k);
						else break;
					}
				} catch {
					// Probes are best effort.
				}
			}
			const base = this.directCc.baseRttMs();
			const interval = Math.max(10, Math.min(50, (base > 0 ? base : 100) / 4));
			this.pingTimer = unthrottledSetTimeout(tick, interval);
		};
		this.pingTimer = unthrottledSetTimeout(tick, 10);
	}

	private stopRttPings(): void {
		if (this.pingTimer) unthrottledClearTimeout(this.pingTimer);
		this.pingTimer = null;
		this.pingSent.clear();
		if (this.rttChannel) this.rttChannel.onmessage = null;
		this.rttChannel = null;
	}

	private laneSend(lane: ActiveLane, wire: Uint8Array, rec?: OutstandingChunkRecord): void {
		lane.dc.send(wire as unknown as ArrayBufferView<ArrayBuffer>);
		lane.txBytes = (lane.txBytes ?? 0) + wire.byteLength;
		if (rec) rec.wireEnd = lane.txBytes;
		if (rec?.stamp) (lane.rxQueue ??= new Map()).set(lane.txBytes, rec);
	}

	// Either the optional receipt or authenticated feedback can arrive first.
	private removePendingDelivery(rec: OutstandingChunkRecord): boolean {
		return rec.wireEnd !== undefined &&
			this.lanes.get(rec.lastLaneId)?.rxQueue?.delete(rec.wireEnd) === true;
	}

	// Receiver receipts: cumulative wire bytes per lane, before decryption.
	// Each lane is ordered, so the count identifies exactly which frames arrived.
	private onRxReceipt(totals: Map<number, number>): void {
		const now = performance.now();
		let any = false;
		for (const [laneId, total] of totals) {
			const lane = this.lanes.get(laneId);
			// Unordered receipts have no incarnation. Even an exact byte count can be stale.
			if (!lane || lane.closed || this.retiredLaneIds.has(laneId) || total > (lane.txBytes ?? 0)) continue;
			lane.rxBytes = Math.max(lane.rxBytes ?? 0, total);
			if (!lane.rxQueue) continue;
			for (const [end, rec] of lane.rxQueue) {
				if (end > total) break;
				lane.rxQueue.delete(end);
				this.directCc.onDelivered(rec.stamp!, rec.bytes.byteLength, now, rec.attempts === 1);
				any = true;
			}
		}
		if (!any) return;
		this.directCc.onAckBatchEnd(now, this.directNetInflightBytes());
		this.syncDirectLanes();
		if (this.currentBlockedBy === 'outstanding') this.wakeAll();
	}

	/** The receiver's page holds this chunk, but its disk may still be busy. A copy would only fill its queue. */
	private hasArrived(rec: OutstandingChunkRecord): boolean {
		return rec.arrivedBeforeClose || (this.lanes.get(rec.lastLaneId)?.rxBytes ?? 0) >= (rec.wireEnd ?? Infinity);
	}

	private directCcSummary(): string {
		const s = this.directCc.snapshot();
		return `cc=${s.mode} recycled=${this.directRecycles} bw=${Math.round(s.btlBwBps / 1024)}K/s rtt=${s.minRttMs}/${s.medianRttMs}ms q=${s.queueMs}ms pace=${Math.round(s.pacingRateBps / 1024)}K/s ` +
			`cwnd=${Math.round(s.cwndBytes / 1024)}K infl=${Math.round(this.directInflightBytes() / 1024)}K rnd=${s.rounds} n=${s.samples} cong=${s.congestion}`;
	}

	// Either relay leg can impose TCP head-of-line blocking. Use the same
	// classification for pacing, outstanding windows, scaling and diagnostics.
	private isTcpTurnRoute(cd: ConnectionDetails, remoteRelay = true): boolean {
		return cd.connectionType === 'Secure Relay' && (
			cd.localRelayProtocol === 'tls' || cd.localRelayProtocol === 'tcp' ||
			remoteRelay && (this.remoteRelayProtocol === 'tls' || this.remoteRelayProtocol === 'tcp') ||
			cd.transportDetail === 'TURN TCP/TLS'
		);
	}

	private resolveTransportLabel(cd: ConnectionDetails): string | null {
		if (cd.connectionType !== 'Secure Relay') return cd.transportDetail;
		if (this.isTcpTurnRoute(cd)) return 'TURN TCP/TLS';
		if (cd.localRelayProtocol === 'udp' || this.remoteRelayProtocol === 'udp') return 'TURN UDP';
		return cd.transportDetail;
	}

	private laneRoute(lane: ActiveLane): ConnectionDetails {
		return lane.path?.details ?? this.currentCachedConn;
	}

	private laneUsesTcp(lane: ActiveLane): boolean {
		if (lane.relayWs) return false;
		// v1 only signals the receiver's L0 TURN transport. Use it as a hint
		// when the selected bulk pair actually has a remote relay leg.
		return this.isTcpTurnRoute(this.laneRoute(lane), lane.path?.remoteRelay ?? true);
	}

	private async refreshLanePath(lane: ActiveLane): Promise<void> {
		if (lane.polling || lane.closed || lane.relayWs) return;
		lane.polling = true;
		try {
			const path = await readConnectionPath(lane.pc);
			if (lane.closed || this.lanes.get(lane.laneId) !== lane ||
				!path.pairId || path.details.connectionType === 'Unknown') return;
			const now = performance.now();
			const previous = lane.path;
			const changed = previous?.pairId !== path.pairId;
			lane.path = path;
			// Average STUN consent RTT since the previous poll. It crosses the same
			// bottleneck queue as the data but not the browser or receiver queues.
			if (changed) lane.stunPrev = undefined;
			if (path.stun) {
				const prevStun = lane.stunPrev;
				if (prevStun && path.stun.responses > prevStun.responses && path.stun.totalSec >= prevStun.totalSec) {
					const avg = (1000 * (path.stun.totalSec - prevStun.totalSec)) / (path.stun.responses - prevStun.responses);
					lane.stunAvgMs = avg;
					lane.stunSamples = (lane.stunSamples ?? 0) + (path.stun.responses - prevStun.responses);
					if (this.isDirectCcLane(lane)) this.directCc.onStunRtt(avg, now);
				}
				lane.stunPrev = path.stun;
			}
			const tcp = this.laneUsesTcp(lane);
			const direct = path.details.connectionType !== 'Secure Relay';
			const cap = tcp ? RELAY_TCP_MAX_HIGH_WATER : direct ? DIRECT_MAX_HIGH_WATER : RELAY_MAX_HIGH_WATER;
			if (changed) {
				lane.pathEpoch++;
				lane.relayStartDone = false;
				lane.frozenQueue = undefined;
				lane.lastDiscardCounter = null;
				lane.packetsDiscardedOnSend = 0;
				lane.minRttMs = null;
				lane.rttMs = null;
				lane.lastProbeAt = now;
				if (previous) {
					lane.pathStartedAt = now;
					lane.initialAuthBytes = lane.lastAuthBytes;
					lane.recentAuthSamples = [{ t: now, bytes: lane.lastAuthBytes }];
					lane.recentAuthRateBps = 0;
					lane.frameIntervalMs = undefined;
					lane.cleanPeakRateBps = 0;
					lane.probeAuthBytes = lane.lastAuthBytes;
					lane.probeAuthAt = now;
					lane.ackLatenciesMs.length = 0;
					lane.ackP25Ms = lane.ackP50Ms = null;
				}
			}
			const resetQueue = changed || lane.tcpTurn !== tcp;
			if (resetQueue) {
				lane.tcpTurn = tcp;
				lane.relayWindow = undefined;
				lane.discardPending = false;
				lane.fullBufStrikes = 0;
				lane.discardCeilingHw = changed ? cap : Math.min(cap, lane.discardCeilingHw);
				lane.highWater = Math.min(lane.discardCeilingHw, tcp ? RELAY_TCP_INIT_HIGH_WATER
					: direct ? DIRECT_COLD_HIGH_WATER : RELAY_INIT_HIGH_WATER);
				lane.pacingRateBps = tcp ? RELAY_TCP_INIT_PACING_BPS
					: direct ? DIRECT_COLD_PACING_BPS : RELAY_UDP_INIT_PACING_BPS;
				lane.lastHwUpAt = lane.lastPacingAdjustAt = now;
			}
			const rtt = path.details.rttMs;
			if (rtt !== null && !this.directCcDecided && !tcp &&
				(path.details.connectionType === 'Local network' || path.details.connectionType === 'Direct P2P')) {
				// The control path had no RTT sample yet. Decide once, before data.
				this.directCcDecided = true;
				this.directCcEnabled = rtt <= DIRECT_RATE_MAX_RTT_MS && this.receiverConfirmedBytes === 0;
				if (this.directCcEnabled) this.directCc.setPathRtt(rtt);
			}
			if (rtt !== null) {
				// The selected pair can appear before its first RTT sample.
				// A delayed measurement must not reset a proven queue.
				const coldSample = lane.minRttMs === null && lane.lastAuthBytes === lane.initialAuthBytes;
				if (tcp && rtt >= LONG_RELAY_RTT_MS && (resetQueue || coldSample)) {
					lane.highWater = Math.min(lane.highWater, SLOW_RELAY_QUEUE_BYTES);
				}
				lane.rttMs = rtt;
				lane.minRttMs = Math.min(lane.minRttMs ?? rtt, rtt);
				if (this.isDirectCcLane(lane)) this.directCc.setPathRtt(rtt);
			}
			// A counter is cumulative only within a single selected pair.
			if (path.discards === null) return;
			const prior = lane.lastDiscardCounter;
			lane.lastDiscardCounter = path.discards;
			if (prior === null || path.discards < prior) {
				lane.lastProbeAt = now;
				return;
			}
			const delta = path.discards - prior;
			if (delta > 0) {
				this.cumulativeDiscards += delta;
				lane.packetsDiscardedOnSend += delta;
				if (this.isDirectCcLane(lane)) this.directCc.onLossSignal();
				lane.discardPending = true;
				const minHw = tcp ? RELAY_TCP_MIN_HIGH_WATER
					: direct ? DIRECT_COLD_HIGH_WATER : RELAY_MIN_HIGH_WATER;
				// A discard must never raise a slow relay's two-frame ceiling.
				lane.highWater = Math.min(lane.highWater, Math.max(minHw, lane.highWater - (tcp ? 32 : 64) * 1024));
				lane.discardCeilingHw = Math.min(lane.discardCeilingHw, lane.highWater);
				const minPace = tcp ? RELAY_TCP_MIN_PACING_BPS
					: direct ? DIRECT_MIN_PACING_BPS : RELAY_UDP_MIN_PACING_BPS;
				const reduced = Math.round(lane.pacingRateBps * 0.7);
				lane.pacingRateBps = Math.max(minPace, lane.recentAuthRateBps > 0
					? Math.min(reduced, Math.round(lane.recentAuthRateBps)) : reduced);
				lane.lastProbeAt = lane.lastPacingAdjustAt = lane.lastHwDownAt = now;
			} else if (lane.discardCeilingHw < cap && now - lane.lastProbeAt >= 10_000 &&
				lane.health === 'healthy' && !this.paused && !this.recoveryActive &&
				lane.lastAuthProgressAt > lane.lastProbeAt && now - lane.lastAuthProgressAt < 1_500 &&
				lane.recentAuthRateBps > 0 && lane.dc.bufferedAmount < lane.highWater) {
				// Permit just one more frame. Ordinary rate and backlog gates still decide whether to use it.
				lane.discardCeilingHw = Math.min(cap, lane.discardCeilingHw + 16 * 1024);
				lane.lastProbeAt = now;
			}
		} finally {
			lane.polling = false;
		}
	}

	// Sample at least one baseline RTT on long direct routes so ACK clusters
	// from a single flight cannot trigger several successive increases.
	private probeDirectRate(lane: ActiveLane, now: number): void {
		const dt = now - lane.probeAuthAt;
		const large = this.negotiatedPayloadBytes === DIRECT_PAYLOAD_BYTES;
		const baseMs = lane.minRttMs ?? lane.rttMs ?? 0;
		const interval = large ? Math.max(80, baseMs) : 80;
		if (dt < interval || lane.laneId === 0 || this.isDirectCcLane(lane)) return;
		const delivered = lane.lastAuthBytes - lane.probeAuthBytes;
		lane.probeAuthAt = now;
		lane.probeAuthBytes = lane.lastAuthBytes;
		const route = lane.path?.details;
		const longPath = large && baseMs > SHORT_DIRECT_RTT_MS;
		const ackBudget = large ? Math.max(50, 2 * baseMs + 35) : 50;
		const rttBudget = longPath ? 1.5 * baseMs : large ? SHORT_DIRECT_RTT_MS : 15;
		if (!route || (route.connectionType !== 'Local network' && route.connectionType !== 'Direct P2P') ||
			!lane.rttMs || lane.rttMs > rttBudget || lane.ackP50Ms === null || lane.ackP50Ms > ackBudget ||
			lane.health !== 'healthy' || lane.draining || lane.packetsDiscardedOnSend > 0 ||
			this.paused || this.recoveryActive || this.fileTransitionActive ||
			this.receiverReorderBytes > this.negotiatedMaxReorderBytes / 4 ||
			this.flowCreditBytes < this.negotiatedMaxCreditBytes / 2 ||
			this.effectiveLaneBuffered(lane) > lane.highWater / 3 ||
			dt > Math.max(500, 2 * interval) || now - lane.lastPacingAdjustAt < interval || delivered < 96 * 1024) return;
		const confirmed = 1000 * delivered / dt;
		// Only during initial delivery on an almost empty, short direct path.
		// The high-water and outstanding gates still apply to every batch.
		const fastStart = now - lane.pathStartedAt <= 1500 && lane.ackP50Ms <= 25 &&
			lane.rttMs <= 5 && lane.pacingRateBps < FAST_DIRECT_RATE &&
			this.effectiveLaneBuffered(lane) <= 16 * 1024 && !this.retryChunks.length;
		if (confirmed < lane.pacingRateBps * (fastStart ? 0.5 : 0.7)) return;
		const gain = fastStart ? 6 : longPath ? 1.65 : 2;
		const next = Math.min(DIRECT_MAX_PACING_BPS, lane.pacingRateBps * gain, Math.floor(confirmed * gain));
		if (next > lane.pacingRateBps) {
			lane.pacingRateBps = next;
			lane.lastPacingAdjustAt = now;
		}
	}

	private directBatchLimit(lane: ActiveLane): number {
		const path = lane.path?.details.connectionType;
		return (path === 'Direct P2P' || path === 'Local network') &&
			lane.rttMs !== null && lane.rttMs > 0 && lane.rttMs <= 5 &&
			lane.pacingRateBps >= FAST_DIRECT_RATE && lane.packetsDiscardedOnSend === 0 &&
			lane.health === 'healthy' && !this.recoveryActive && !this.retryChunks.length &&
			this.receiverReorderBytes <= this.negotiatedMaxReorderBytes / 4
			? FAST_DIRECT_BATCH_CHUNKS : CRYPTO_BATCH_CHUNKS;
	}

	private adjustTcpPacing(
		lane: ActiveLane,
		now: number,
		laneRttMs: number,
		siblingMedianRate: number,
		appLimitedNow: boolean,
		reorderHealthy: boolean
	): void {
		const start = this.relayStartWindow(lane);
		if (start !== null) {
			// Delivery lags sends by a round trip while the window doubles, so
			// a full local queue says nothing about the path yet. Pace each
			// round over half the base RTT and let the window bound the rate.
			const baseMs = Math.max(LONG_RELAY_RTT_MS, lane.minRttMs ?? LONG_RELAY_RTT_MS);
			const spread = Math.round((2000 * start * this.negotiatedPayloadBytes) / baseMs);
			lane.pacingRateBps = Math.min(RELAY_TCP_MAX_PACING_BPS, Math.max(lane.pacingRateBps, spread));
			lane.fullBufStrikes = 0;
			lane.lastPacingAdjustAt = now;
			return;
		}
		// Probe only after fresh delivery on a clean, nearly empty lane. A
		// sibling's peak alone cannot qualify a slow lane for faster growth.
		const probe = !appLimitedNow && reorderHealthy && !this.retryChunks.length &&
			lane.packetsDiscardedOnSend === 0 && lane.lastAuthProgressAt > lane.lastPacingAdjustAt &&
			lane.ackLatenciesMs.length >= 8 && lane.recentAuthRateBps >= lane.pacingRateBps * 0.6 &&
			this.effectiveLaneBuffered(lane) <= lane.highWater / 3 &&
			laneRttMs <= (lane.minRttMs ?? laneRttMs) * 1.35 &&
			this.receiverReorderBytes <= this.negotiatedMaxReorderBytes / 4 &&
			this.flowCreditBytes >= this.negotiatedMaxCreditBytes / 3;
		const paceIntervalMs = probe
			? Math.max(300, Math.min(750, laneRttMs * 2))
			: Math.max(500, Math.min(1_000, Math.round(laneRttMs * 3)));
		if (now - lane.lastPacingAdjustAt < paceIntervalMs) return;
		// Sample at most once per pacing interval, including the first full
		// buffer strike. Adjacent telemetry ticks can see the same queue.
		lane.lastPacingAdjustAt = now;
		const bbrGain = probe ? 1.6 : 1.4;
		const siblingHint =
			lane.packetsDiscardedOnSend === 0 ? Math.round(siblingMedianRate * 0.9) : 0;
		const bbrRef = Math.max(lane.recentAuthRateBps, lane.cleanPeakRateBps, siblingHint);
		const bbrCeiling =
			bbrRef > 0
				? Math.max(RELAY_TCP_INIT_PACING_BPS, Math.round(bbrRef * bbrGain))
				: RELAY_TCP_INIT_PACING_BPS * 2;
		const isBufFull = lane.dc.bufferedAmount >= lane.highWater * 0.85;
		if (
			!appLimitedNow &&
			isBufFull &&
			lane.recentAuthRateBps > 0 &&
			lane.recentAuthRateBps < lane.pacingRateBps * 0.55
		) {
			lane.fullBufStrikes += 1;
			if (lane.fullBufStrikes >= 2) {
				lane.fullBufStrikes = 0;
				const adapted = Math.max(
					RELAY_TCP_MIN_PACING_BPS,
					Math.round(Math.max(lane.recentAuthRateBps * 1.35, lane.pacingRateBps * 0.78))
				);
				lane.pacingRateBps = Math.min(RELAY_TCP_MAX_PACING_BPS, adapted);
			}
		} else {
			lane.fullBufStrikes = 0;
			if (!appLimitedNow && reorderHealthy && lane.dc.bufferedAmount < lane.highWater * 0.75) {
				const growth = probe ? 1.5 : lane.packetsDiscardedOnSend === 0 ? 1.28 : 1.2;
				const nextPace = Math.min(
					RELAY_TCP_MAX_PACING_BPS,
					bbrCeiling,
					Math.round(lane.pacingRateBps * growth)
				);
				if (nextPace > lane.pacingRateBps) {
					lane.pacingRateBps = nextPace;
				}
			}
		}
	}

	/**
	 * Record an authentic first-attempt chunk delivery latency (send -> SACK/contiguous confirmation)
	 * and refresh rolling percentiles once per lane and feedback message.
	 */
	private recordLaneAckLatency(lane: ActiveLane, latencyMs: number): void {
		if (!Number.isFinite(latencyMs) || latencyMs <= 0) return;
		const clamped = Math.min(10_000, Math.round(latencyMs));
		lane.ackLatenciesMs.push(clamped);
		if (lane.ackLatenciesMs.length > 24) {
			lane.ackLatenciesMs.shift();
		}
	}

	private refreshAckPercentiles(lane: ActiveLane): void {
		if (lane.ackLatenciesMs.length >= 4) {
			const sorted = [...lane.ackLatenciesMs].sort((a, b) => a - b);
			lane.ackP25Ms = sorted[Math.floor((sorted.length - 1) * 0.25)];
			lane.ackP50Ms = sorted[Math.floor((sorted.length - 1) * 0.5)];
		}
	}

	// A mobile path can change mid-transfer. The lifetime minimum of a
	// bulk lane then understates the new RTT. Sample only the independent
	// control PC and require three polls before trusting an increase.
	private sampleControlRtt(cd: ConnectionDetails): void {
		const rtt = cd.rttMs;
		if (
			!this.dedicatedControlLane || this.getActiveBulkLaneCount() === 0 ||
			!this.isTcpTurnRoute(cd) || !rtt || !Number.isFinite(rtt) || rtt < 0
		) {
			this.controlRttSamples.length = 0;
		} else {
			this.controlRttSamples.push(rtt);
			if (this.controlRttSamples.length > 3) this.controlRttSamples.shift();
		}
		this.controlRttFloorMs = this.controlRttSamples.length === 3
			? Math.min(...this.controlRttSamples) : 0;
	}

	// Never size the window from queue-inflated bulk RTT or ACK percentiles.
	private baseRttMs(lane: ActiveLane): number {
		const route = this.laneRoute(lane);
		const direct = route.connectionType === 'Local network' || route.connectionType === 'Direct P2P';
		const base = lane.minRttMs ?? lane.rttMs ?? route.rttMs ?? (direct ? 80 : 200);
		return this.laneUsesTcp(lane) && lane.health === 'healthy' && !lane.packetsDiscardedOnSend &&
			this.controlRttFloorMs >= base * 1.35 ? this.controlRttFloorMs : base;
	}

	private getLaneOutstandingLimit(lane: ActiveLane, fallbackOnly = false): number {
		const start = fallbackOnly ? null : this.relayStartWindow(lane);
		// Startup ACKs are late while each association is still growing, so
		// the long-haul delay cap must not end slow start. Sustained late ACKs
		// with enough samples do.
		if (start !== null && start < this.steadyLaneOutstandingLimit(lane, false, false)) {
			const base = Math.max(LONG_RELAY_RTT_MS, lane.minRttMs ?? LONG_RELAY_RTT_MS);
			if (lane.ackP50Ms === null || lane.ackLatenciesMs.length < RELAY_QUEUE_ACK_SAMPLES ||
				lane.ackP50Ms <= 2.5 * base) return start;
		}
		if (start !== null) lane.relayStartDone = true;
		return this.steadyLaneOutstandingLimit(lane, fallbackOnly);
	}

	// A long TCP relay starts like TCP slow start: a few frames, then one
	// more for every frame the receiver authenticates, which doubles the
	// window every round trip until the feedback window takes over. Each
	// relay socket then holds at most one round of overshoot. Returns null
	// outside this phase.
	private relayStartWindow(lane: ActiveLane): number | null {
		if (lane.laneId === 0 || lane.relayStartDone || lane.health !== 'healthy' ||
			lane.packetsDiscardedOnSend > 0 || !this.laneUsesTcp(lane) ||
			(lane.minRttMs ?? 0) < LONG_RELAY_RTT_MS ||
			this.negotiatedPayloadBytes === DIRECT_PAYLOAD_BYTES) return null;
		const delivered = Math.max(0, lane.lastAuthBytes - lane.initialAuthBytes);
		return RELAY_START_FRAMES + Math.floor(delivered / this.negotiatedPayloadBytes);
	}

	private steadyLaneOutstandingLimit(lane: ActiveLane, fallbackOnly: boolean, delayCap = true): number {
		const scale = this.negotiatedPayloadBytes === DIRECT_PAYLOAD_BYTES ? DIRECT_FRAME_SCALE : 1;
		if (lane.relayWs) return this.relayWsWindow(lane);
		if (lane.laneId === 0) return 256 / scale;
		if (!fallbackOnly && this.isDirectCcLane(lane)) {
			// One shared window across direct lanes for data that has left the
			// browser queues. Counting queued frames would stop feeding a lane
			// whose SCTP window is still growing. highWater bounds that queue.
			const room = Math.floor((this.directCc.cwndBytes() - this.directNetInflightBytes()) / this.negotiatedPayloadBytes);
			return this.outstandingChunks.count(lane.laneId) + Math.max(this.directOutstandingFrames() ? 0 : 2, room);
		}
		const ct = this.laneRoute(lane).connectionType;
		const isDirect = ct === 'Local network' || ct === 'Direct P2P';
		const isTcpTurn = this.laneUsesTcp(lane);
		const hasDelivered = lane.lastAuthBytes > lane.initialAuthBytes;
		if (!hasDelivered) {
			// Gentle cold-start unconfirmed budget until this incarnation proves real delivery (~1 RTT)
			return (isDirect ? 16 : 12) / scale;
		}
		if (scale === 1 && !fallbackOnly && isTcpTurn && lane.relayWindow && lane.health === 'healthy') {
			if (!delayCap) return lane.relayWindow.limit;
			// With many lanes one lane can be slow while the path is not. Treat
			// the lane as narrow only if the best sibling is slow as well.
			const pathRate = this.bestRelayLaneRate();
			return delayedRelayLimit(
				lane.relayWindow.limit, lane.minRttMs, lane.ackP50Ms,
				lane.ackLatenciesMs.length, Math.max(lane.recentAuthRateBps, pathRate / 2), this.negotiatedPayloadBytes
			);
		}
		// Keep the legacy bound as a fallback until the lane has usable ACK samples.
		const baseRttSec = Math.max(0.025, Math.min(0.6, this.baseRttMs(lane) / 1000));
		const baseFeedbackSec = Math.max(0.22, baseRttSec * 1.35 + 0.15);
		const estRate = Math.max(
			lane.recentAuthRateBps,
			lane.cleanPeakRateBps * 0.75,
			isTcpTurn ? 384 * 1024 : 512 * 1024
		);
		const target = Math.ceil((estRate * baseFeedbackSec * 1.25) / this.negotiatedPayloadBytes);
		if (isTcpTurn) return Math.max(Math.ceil(14 / scale), Math.min(36 / scale, target));
		if (isDirect && scale > 1) {
			// Give a proven path up to one extra frame per 8 ms of baseline
			// delay, bounded by 1.5 MiB per lane and the shared credit and lead.
			const baseMs = lane.minRttMs ?? 0;
			if (baseMs <= SHORT_DIRECT_RTT_MS) return Math.max(5, Math.min(12, target));
			const clean = lane.health === 'healthy' && !lane.packetsDiscardedOnSend &&
				lane.ackP50Ms !== null && lane.ackP50Ms <= 2 * baseMs + 35 &&
				!this.recoveryActive && !this.retryChunks.length;
			const extra = clean ? Math.min(12, Math.floor((baseMs - SHORT_DIRECT_RTT_MS) / 8)) : 0;
			if (this.lanes.size >= 3 && this.getActiveBulkLaneCount() >= 3) {
				// Keep the fixed part of the feedback allowance from multiplying
				// with every warm lane. Expand only with confirmed delivery.
				const frames = Math.ceil(estRate * baseMs * 1.25 / (1000 * this.negotiatedPayloadBytes));
				return Math.max(4, Math.min(12 + extra, target, frames + (clean ? 2 : 0)));
			}
			return Math.max(6, Math.min(12 + extra, target));
		}
		if (isDirect) return Math.max(20, Math.min(96, target));
		return Math.max(Math.ceil(12 / scale), Math.min(48 / scale, target));
	}

	private queueRetryChunk(item: {
		fileId: number;
		chunkIndex: number;
		bytes: Uint8Array;
		isFinal: boolean;
	}): void {
		const key = `${item.fileId}:${item.chunkIndex}`;
		if (this.retryKeys.has(key) || this.isChunkAlreadyConfirmed(item.fileId, item.chunkIndex)) {
			return;
		}
		const rec = this.outstandingChunks.get(key);
		if (rec && this.hasArrived(rec)) return;
		this.retryKeys.add(key);
		this.retryChunks.push(item);
	}

	private sortRetryChunksAscending(): void {
		if (this.retryChunks.length <= 1) return;
		this.retryChunks.sort((a, b) =>
			a.fileId !== b.fileId ? a.fileId - b.fileId : a.chunkIndex - b.chunkIndex
		);
	}

	/** Attach a secondary parallel PeerConnection bulk lane (laneId >= 1) while transfer is running. */
	attachLane(
		laneId: number,
		pc: RTCPeerConnection,
		dc: RTCDataChannel,
		session: AsyncTransferSession,
		relayWs = false
	): boolean {
		if (this.cancelled || laneId === 0 || dc.readyState !== 'open') return false;
		// A late or replacement association cannot change the file's chunk indices.
		if (this.negotiatedPayloadBytes === DIRECT_PAYLOAD_BYTES && !relayWs && !supportsDirectFrames(pc)) return false;
		const existing = this.lanes.get(laneId);
		if (existing && !existing.closed) {
			this.detachLane(laneId);
		}
		const now = performance.now();
		const baselineAuthBytes = this.lastObservedLaneAuthBytes.get(laneId) ?? 0;
		const onLow = () => this.wakeAll();
		const onDrop = () => this.detachLane(laneId);
		const lane: ActiveLane = {
			laneId,
			pc,
			dc,
			session,
			closed: false,
			draining: false,
			health: 'healthy',
			openedAt: now,
			pathEpoch: 0, pathStartedAt: now, lastDiscardCounter: null, lastProbeAt: now,
			lastSentAt: 0,
			initialAuthBytes: baselineAuthBytes,
			lastAuthBytes: baselineAuthBytes,
			lastAuthProgressAt: now,
			probeAuthBytes: baselineAuthBytes, probeAuthAt: now,
			recentAuthSamples: [{ t: now, bytes: baselineAuthBytes }],
			recentAuthRateBps: 0,
			cleanPeakRateBps: 0,
			rttMs: null,
			minRttMs: null,
			ackLatenciesMs: [],
			ackP25Ms: null,
			ackP50Ms: null,
			fullBufStrikes: 0,
			packetsDiscardedOnSend: 0,
			discardCeilingHw: RELAY_TCP_MAX_HIGH_WATER,
			pacingRateBps: RELAY_TCP_INIT_PACING_BPS,
			nextSendAllowedAt: now,
			lastPacingAdjustAt: now,
			reservedWireBytes: 0,
			// Bound the first burst until this connection reports its own selected ICE pair.
			highWater: RELAY_TCP_INIT_HIGH_WATER,
			lastHwUpAt: now,
			lastHwDownAt: now,
			quarantinedAt: 0,
			replacementRequested: false,
			detachListeners: () => {
				dc.removeEventListener('bufferedamountlow', onLow);
				dc.removeEventListener('close', onDrop);
				dc.removeEventListener('error', onDrop);
			}
		};
		if (relayWs) {
			this.usedRelayWs = true;
			lane.relayWs = true;
			lane.highWater = RELAY_WS_HIGH_WATER;
			lane.pacingRateBps = 0;
			lane.discardCeilingHw = RELAY_WS_HIGH_WATER;
		}
		this.lanes.set(laneId, lane);
		if (relayWs) this.applyRelayLimits();
		if (this.isDirectCcLane(lane)) this.syncDirectLanes();
		void this.refreshLanePath(lane);
		this.hasEverOpenedBulkLane = true;
		this.zeroBulkLanesSince = 0;
		dc.addEventListener('bufferedamountlow', onLow);
		dc.addEventListener('close', onDrop);
		dc.addEventListener('error', onDrop);
		this.wakeAll();
		return true;
	}

	/** Tell the receiver over the encrypted control lane how to join a relay lane. */
	async sendRelayOffer(offer: { lane: number; incarnation: number; ticket: string }): Promise<boolean> {
		return this.sendControlJson({ type: 'relay_offer', ...offer });
	}

	/** Sent again when the invitation changes. Older receivers ignore the room ID. */
	async sendResumeTicket(ticket: string, roomId?: string): Promise<boolean> {
		return this.sendControlJson({ type: 'resume_ticket', ticket, room_id: roomId });
	}

	private async sendControlJson(message: object): Promise<boolean> {
		const dc = this.controlDc;
		const session = this.controlSession;
		if (!dc || !session || dc.readyState !== 'open' || this.cancelled) return false;
		const payload = new TextEncoder().encode(JSON.stringify(message));
		const wire = await session.sealFrame(FRAME_CONTROL, 0, 0n, 0, payload);
		if (dc.readyState !== 'open' || this.cancelled) return false;
		dc.send(wire as unknown as ArrayBufferView<ArrayBuffer>);
		return true;
	}

	// The receiver may close its data channels before the final control ACK.
	// Keep L0 and the ACK watchdog alive without opening an unused replacement.
	bulkDeliveryComplete(): boolean {
		return this.fileTransitionActive && this.currentTotalBytes > 0 &&
			this.receiverConfirmedBytes === this.currentTotalBytes &&
			this.outstandingChunks.size === 0 && this.retryChunks.length === 0;
	}

	/** Gracefully detach a dropped secondary lane and requeue ONLY genuinely missing (non-SACKed) chunks onto healthy lanes. */
	detachLane(laneId: number): void {
		if (laneId === 0) return;
		const lane = this.lanes.get(laneId);
		if (!lane || lane.closed) return;
		lane.closed = true;
		lane.reservedWireBytes = 0;
		lane.detachListeners?.();
		if (lane.txBytes) this.retiredLaneIds.add(laneId);
		const missing: OutstandingChunkRecord[] = [];
		for (const rec of this.outstandingChunks.values()) {
			if (rec.lastLaneId === laneId) {
				// Disown orphaned chunks from the closed incarnation so a freshly spawned
				// replacement on the same laneId NEVER inherits stale stall blame!
				rec.arrivedBeforeClose = this.hasArrived(rec);
				this.outstandingChunks.move(rec, -1);
				if (!rec.arrivedBeforeClose && !this.isChunkAlreadyConfirmed(rec.fileId, rec.chunkIndex)) {
					missing.push(rec);
				}
			}
		}
		this.lanes.delete(laneId);
		missing.sort((a, b) =>
			a.fileId !== b.fileId ? a.fileId - b.fileId : a.chunkIndex - b.chunkIndex
		);
		for (const rec of missing) {
			this.queueRetryChunk({
				fileId: rec.fileId,
				chunkIndex: rec.chunkIndex,
				bytes: rec.bytes,
				isFinal: rec.isFinal
			});
		}
		// If ALL bulk lanes just closed while L0 remains open, immediately request a replacement
		// and start the controlled L0 fallback clock so the transfer can NEVER permanently stall!
		if (
			this.dedicatedControlLane &&
			this.hasEverOpenedBulkLane &&
			this.getActiveBulkLaneCount() === 0 &&
			!this.cancelled && !this.bulkDeliveryComplete()
		) {
			const now = performance.now();
			if (this.zeroBulkLanesSince === 0) {
				this.zeroBulkLanesSince = now;
			}
			this.lastZeroBulkReplaceReqAt = now;
			this.onRequestLaneReplacement?.(laneId, 'all_bulk_lanes_lost');
		} else if (lane.relayWs && !this.cancelled && !this.bulkDeliveryComplete()) {
			// Relay transfers have no WebRTC scaler to replenish a lost lane.
			this.onRequestLaneReplacement?.(laneId, 'relay_closed');
		}
		this.wakeAll();
	}

	markTransportLost(): void {
		// Never mark an already receiver-confirmed completed transfer as lost/cancelled if receiver closes tab right after ACK!
		if (this.cancelled || this.receivedAck) return;
		this.transportLost = true;
		this.cancel('transport_lost');
	}

	wasTransportLost(): boolean {
		return this.transportLost;
	}

	/** Stop assigning new chunks to a secondary lane so it can drain gracefully before scale-down close. */
	startDrainingLane(laneId: number): boolean {
		if (laneId === 0) return false;
		const lane = this.lanes.get(laneId);
		if (!lane || lane.closed) return false;
		lane.draining = true;
		return true;
	}

	/** Check whether a draining secondary lane has zero genuinely missing chunks and empty wire buffers. */
	isLaneDrained(laneId: number): boolean {
		const lane = this.lanes.get(laneId);
		if (!lane || lane.closed) return true;
		return (
			this.outstandingChunks.count(laneId) === 0 &&
			lane.dc.bufferedAmount === 0 &&
			lane.reservedWireBytes === 0
		);
	}

	/** Count open, non-draining, non-quarantined bulk data lanes (`laneId >= 1`). */
	getActiveBulkLaneCount(): number {
		let count = 0;
		for (const lane of this.lanes.values()) {
			if (
				lane.laneId > 0 &&
				!lane.closed &&
				!lane.draining &&
				lane.health !== 'quarantined' &&
				lane.dc.readyState === 'open'
			) {
				count += 1;
			}
		}
		return count;
	}

	/** Give WebRTC replacements four seconds before sharing their control channel with file data. */
	isControlPlaneDedicated(): boolean {
		if (!this.dedicatedControlLane || this.controlOnRelay) return false;
		if (this.getActiveBulkLaneCount() > 0) return true;
		if (!this.hasEverOpenedBulkLane) return false;
		if (this.zeroBulkLanesSince === 0) return true;
		return performance.now() - this.zeroBulkLanesSince < 4_000;
	}

	private setPayloadBytes(bytes: number): void {
		this.negotiatedPayloadBytes = bytes;
		this.negotiatedMaxReorderChunks = Math.floor(this.negotiatedMaxReorderBytes / Math.max(bytes, CHUNK_PAYLOAD_BYTES));
	}

	private shouldUseDirectFrames(route: ConnectionDetails, totalBytes: number): boolean {
		// Keep the short-RTT fast start. Above it, adapt pacing and the
		// outstanding window while keeping file offsets stable across lanes.
		// Every receiver that can pair L0 over the relay supports 64 KiB frames.
		return (this.manifestReady ? this.peerSupportsDirectFrames : this.controlOnRelay) &&
			totalBytes >= (this.controlOnRelay ? ADAPTIVE_STRIPE_MIN_BYTES : DIRECT_FRAME_MIN_BYTES) &&
			(this.usedRelayWs || ((route.connectionType === 'Local network' || route.connectionType === 'Direct P2P') &&
				Number.isFinite(route.rttMs) && route.rttMs !== null && route.rttMs > 15)) &&
			this.canUseDirectFrames();
	}

	private canUseDirectFrames(): boolean {
		for (const lane of this.lanes.values()) {
			if (lane.closed || lane.relayWs) continue;
			if (!supportsDirectFrames(lane.pc)) return false;
		}
		return true;
	}

	// Like BBR: twice the lane's peak delivery rate times its lowest ACK
	// delay. A lane that can go faster then doubles its rate every ACK cycle,
	// at capacity it queues about one such product, and a slow lane holds
	// only twice what it delivers per cycle. On a phone behind a tunnel the
	// lowest ACK delay was 1.1-1.5 s, so no fixed time target fits.
	private usedRelayWs = false;
	/** The control lane runs over the WebSocket relay too. It takes frames of any size. */
	private controlOnRelay = false;
	useRelayRoute(): void {
		this.usedRelayWs = this.controlOnRelay = true;
	}

	/** The relay ends a pair that carried nothing for a minute, for example during a pause. */
	keepControlAlive(): Promise<boolean> {
		return this.sendControlJson({ type: 'keepalive' });
	}

	private relayWsWindow(lane: ActiveLane): number {
		const scale = this.negotiatedPayloadBytes === DIRECT_PAYLOAD_BYTES ? DIRECT_FRAME_SCALE : 1;
		if (lane.lastAuthBytes <= lane.initialAuthBytes || lane.recentAuthRateBps <= 0) return RELAY_WS_START_FRAMES / scale;
		const now = performance.now();
		const dt = Math.max(0, (now - (lane.relayFilterAt ?? now)) / 1000);
		lane.relayFilterAt = now;
		// Peak decays 10% per second; the ACK floor may rise 2% per second.
		lane.relayPeakBps = Math.max(lane.recentAuthRateBps, (lane.relayPeakBps ?? 0) * Math.pow(0.9, dt));
		const ack = lane.ackP25Ms ?? lane.ackP50Ms;
		if (ack !== null && ack > 0) {
			lane.relayMinAckMs = Math.min(ack, (lane.relayMinAckMs ?? ack) * (1 + 0.02 * dt));
		}
		const minAckSec = Math.max(0.25, (lane.relayMinAckMs ?? 1000) / 1000);
		let frames = Math.ceil(RELAY_WS_WINDOW_GAIN * lane.relayPeakBps * minAckSec / this.negotiatedPayloadBytes);
		// Through proxies and tunnels a lane's throughput kept rising with
		// in-flight data well past that product: on the phone two lanes
		// moved 5.8 MB/s with 16 MiB in flight and 4.4 MB/s with the BBR
		// window. The risk of a deep window is one lane falling behind its
		// siblings, so a lane that keeps up may use an even share of credit.
		// The first rate samples are far too low. Do not shrink the first window because of them
		// while nothing queues up in the lane, or it takes the whole transfer to grow again.
		if (lane.ackP50Ms === null || this.relayLaneIsPrompt(lane)) frames = Math.max(frames, RELAY_WS_START_FRAMES / scale);
		if (this.relayLaneKeepsUp(lane)) {
			frames = Math.max(frames, Math.floor(this.negotiatedMaxCreditBytes / this.relayWsLaneCount() / this.negotiatedPayloadBytes));
		}
		return Math.max(RELAY_WS_MIN_FRAMES / scale, Math.min(RELAY_WS_WINDOW_FRAMES / scale, frames));
	}

	private relayWsLaneCount(): number {
		let n = 0;
		for (const l of this.lanes.values()) if (l.relayWs && !l.closed && l.health === 'healthy') n++;
		return Math.max(1, n);
	}

	// Within 60% of the fastest relay lane's rate and with ACKs at most
	// 1.5 times (plus 300 ms) those of the quickest one.
	private relayLaneKeepsUp(lane: ActiveLane): boolean {
		let bestRate = 0;
		for (const l of this.lanes.values()) {
			if (l.relayWs && !l.closed && l.health === 'healthy') bestRate = Math.max(bestRate, l.recentAuthRateBps);
		}
		return lane.recentAuthRateBps >= 0.6 * bestRate && this.relayLaneIsPrompt(lane);
	}

	/** Whether it confirms about as early as its fastest sibling, so nothing queues up in it. */
	private relayLaneIsPrompt(lane: ActiveLane): boolean {
		if (lane.health !== 'healthy' || lane.ackP50Ms === null) return false;
		let bestAck = Infinity;
		for (const l of this.lanes.values()) {
			if (l.relayWs && !l.closed && l.health === 'healthy' && l.ackP50Ms !== null) bestAck = Math.min(bestAck, l.ackP50Ms);
		}
		return lane.ackP50Ms <= 1.5 * bestAck + 300;
	}

	private bestRelayWsAckMs(): number {
		let best = Infinity;
		for (const lane of this.lanes.values()) {
			if (lane.relayWs && !lane.closed && lane.health === 'healthy' && lane.ackP50Ms !== null) {
				best = Math.min(best, lane.ackP50Ms);
			}
		}
		return best;
	}

	private hasRelayLane(): boolean {
		for (const lane of this.lanes.values()) if (lane.relayWs && !lane.closed) return true;
		return false;
	}

	private applyRelayLimits(): void {
		const pending = this.pendingRelayLimits;
		if (!pending || !this.hasRelayLane()) return;
		this.pendingRelayLimits = null;
		this.relayLimitsApplied = true;
		const credit = typeof pending.credit === 'number' && pending.credit > this.negotiatedMaxCreditBytes
			? pending.credit : undefined;
		const reorder = typeof pending.reorder === 'number' && pending.reorder > this.negotiatedMaxReorderBytes
			? pending.reorder : undefined;
		this.applyNegotiatedReceiverLimits(credit, reorder, true);
		this.wakeAll();
	}

	private applyNegotiatedReceiverLimits(initialCreditBytes: unknown, maxReorderBytes: unknown, relay = this.hasRelayLane()): void {
		// manifest_ready can arrive after relay_limits. Never lower them again.
		if (this.relayLimitsApplied) {
			if (typeof maxReorderBytes === 'number' && maxReorderBytes <= this.negotiatedMaxReorderBytes) maxReorderBytes = undefined;
			if (typeof initialCreditBytes === 'number' && initialCreditBytes <= this.negotiatedMaxCreditBytes) initialCreditBytes = undefined;
			relay = true;
		}
		if (typeof maxReorderBytes === 'number' && maxReorderBytes >= 512 * 1024) {
			const clampedReorderBytes = Math.min(relay ? RELAY_MAX_REORDER_BYTES : DESKTOP_MAX_REORDER_BYTES,
				Math.floor(maxReorderBytes));
			this.negotiatedMaxReorderBytes = clampedReorderBytes;
			this.setPayloadBytes(this.negotiatedPayloadBytes);
		}
		if (typeof initialCreditBytes === 'number' && initialCreditBytes >= 1024 * 1024) {
			const negotiatedCredit = Math.min(
				relay ? RELAY_FLOW_CREDIT_BYTES : DESKTOP_FLOW_CREDIT_BYTES,
				Math.floor(initialCreditBytes)
			);
			const delta = negotiatedCredit - this.negotiatedMaxCreditBytes;
			this.negotiatedMaxCreditBytes = negotiatedCredit;
			// The ordered channel may already have spent part of this window.
			this.flowCreditBytes = Math.max(0, this.flowCreditBytes + delta);
		}
	}

	/** Snapshot live transport & flow metrics for the contamination-free AdaptiveLaneController (bulk lanes only!). */
	getScalingSnapshot(): LaneScalingSnapshot {
		const now = performance.now();
		const activeLaneIds: number[] = [];
		const drainingLaneIds: number[] = [];
		const quarantinedLaneIds: number[] = [];
		const laneHealthMetrics: LaneHealthMetric[] = [];
		let bufferRatioSum = 0;
		let suspectCount = 0;

		const oldestMissingByLane = new Map<number, number>();
		for (const rec of this.outstandingChunks.values()) {
			const prev = oldestMissingByLane.get(rec.lastLaneId);
			if (prev === undefined || rec.lastSentAt < prev) {
				oldestMissingByLane.set(rec.lastLaneId, rec.lastSentAt);
			}
		}

		// Flush elapsed time up to `now` into the current state before draining the window!
		this.recordBlockedSample(now, this.currentBlockedBy, this.blockedBufferFraction);
		const totalW = Math.max(1, this.blockedWindowTotalMs);
		const transportWaitMs = this.paceBlockedMs + this.bufferBlockedMs + this.outstandingBlockedMs;
		const demandRatio =
			this.blockedWindowTotalMs >= 100 ? Math.min(1, transportWaitMs / totalW) : 0;
		this.lastWaitSummary = `${Math.round((this.paceBlockedMs / totalW) * 100)}/${Math.round((this.bufferBlockedMs / totalW) * 100)}/${Math.round((this.outstandingBlockedMs / totalW) * 100)}/${Math.round((this.creditBlockedMs / totalW) * 100)}/${Math.round((this.reorderBlockedMs / totalW) * 100)}`;
		// Share of eligible lanes without room for one frame, time weighted
		// over transport waits. A pace wait can coexist with five full lanes.
		this.lastBufferShare = Math.round(100 * this.bufferLaneMs / Math.max(1, transportWaitMs));
		this.bufferLaneMs = 0;
		this.paceBlockedMs = 0;
		this.bufferBlockedMs = 0;
		this.outstandingBlockedMs = 0;
		this.creditBlockedMs = 0;
		this.reorderBlockedMs = 0;
		this.blockedWindowTotalMs = 0;

		let rawBufSum = 0;
		for (const lane of this.lanes.values()) {
			if (lane.laneId === 0 || lane.closed || lane.dc.readyState !== 'open') continue;
			const oldestTs = oldestMissingByLane.get(lane.laneId);
			const stallAgeMs = oldestTs !== undefined ? Math.max(0, now - oldestTs) : 0;
			laneHealthMetrics.push({
				laneId: lane.laneId,
				goodputBps: lane.recentAuthRateBps,
				tcpRelay: Boolean(lane.path && this.laneUsesTcp(lane)),
				stallAgeMs,
				health: lane.health
			});
			if (lane.draining) {
				drainingLaneIds.push(lane.laneId);
			} else if (lane.health === 'quarantined') {
				quarantinedLaneIds.push(lane.laneId);
			} else {
				if (lane.health === 'suspect') suspectCount += 1;
				activeLaneIds.push(lane.laneId);
				const hw = Math.max(1, lane.highWater);
				const rawRatio = Math.min(2, this.effectiveLaneBuffered(lane) / hw);
				rawBufSum += rawRatio;
				bufferRatioSum += Math.max(rawRatio, demandRatio);
			}
		}
		const confirmedProgress = Math.max(this.receiverAuthenticatedBytes, this.receiverConfirmedBytes);
		const reorderLeadNow =
			this.currentSendingFileId === this.receiverContiguousFileId
				? Math.max(0, this.currentSendingChunkIndex - this.receiverContiguousChunkIndex)
				: 0;
		const leadRatio =
			this.negotiatedMaxReorderChunks > 0
				? Math.min(1, reorderLeadNow / this.negotiatedMaxReorderChunks)
				: 0;
		const rawBufferRatio = activeLaneIds.length > 0 ? rawBufSum / activeLaneIds.length : 0;
		return {
			activeLaneIds,
			drainingLaneIds,
			quarantinedLaneIds,
			activeLanes: activeLaneIds.length,
			confirmedGoodputBps: this.currentGoodputBps,
			avgLaneBufferRatio: activeLaneIds.length > 0 ? bufferRatioSum / activeLaneIds.length : 0,
			demandRatio: Math.max(demandRatio, rawBufferRatio),
			rawBufferRatio,
			leadRatio,
			totalDiscards: this.cumulativeDiscards,
			flowCreditBytes: this.flowCreditBytes,
			negotiatedMaxCreditBytes: this.negotiatedMaxCreditBytes,
			receiverReorderBytes: this.receiverReorderBytes,
			receiverBacklogBytes: this.receiverBacklogBytes,
			negotiatedMaxReorderBytes: this.negotiatedMaxReorderBytes,
			remainingBytes: Math.max(0, this.currentTotalBytes - confirmedProgress),
			etaSeconds: this.currentEtaSeconds,
			rttMs: this.currentCachedConn.rttMs,
			connectionType: this.currentCachedConn.connectionType,
			transportDetail: this.currentTransportLabel,
			manifestReady: this.manifestReady,
			paused: this.paused,
			retryQueueLength: this.retryChunks.length,
			recoveryActive: this.recoveryActive || quarantinedLaneIds.length > 0 || suspectCount > 0,
			reorderBlocked: this.currentBlockedBy === 'reorder',
			fileTransitionActive: this.fileTransitionActive,
			laneHealthMetrics
		};
	}

	getActiveLaneCount(): number {
		if (this.isControlPlaneDedicated()) {
			return this.getActiveBulkLaneCount();
		}
		let count = 0;
		for (const lane of this.lanes.values()) {
			if (
				!lane.closed &&
				!lane.draining &&
				lane.health !== 'quarantined' &&
				lane.dc.readyState === 'open'
			) {
				count += 1;
			}
		}
		return count;
	}

	pause(): void {
		this.paused = true;
		if (this.lastTelemetry && this.progressCb && this.lastTelemetry.state === 'transferring') {
			this.lastTelemetry = { ...this.lastTelemetry, state: 'paused', currentSpeedBps: 0 };
			this.progressCb(this.lastTelemetry);
		}
	}

	resume(): void {
		if (!this.paused) return;
		this.paused = false;
		this.progressBaselineAt = performance.now();
		if (this.lastTelemetry && this.progressCb && this.lastTelemetry.state === 'paused') {
			this.lastTelemetry = { ...this.lastTelemetry, state: 'transferring' };
			this.progressCb(this.lastTelemetry);
		}
		const list = this.resumeResolvers.splice(0);
		for (const fn of list) fn();
		this.wakeAll();
	}

	cancel(reason: 'cleanup' | 'control_error' | 'transport_lost' = 'cleanup'): void {
		// Once the receiver has cryptographically acknowledged 100% of files & bytes (or already completed),
		// closing the receiver tab / signaling socket must NEVER overwrite a completed transfer to 'cancelled'!
		if (this.cancelled || this.receivedAck || this.lastTelemetry?.state === 'completed') return;
		this.cancelled = true;
		this.interruptRead?.();
		if (this.lastTelemetry && this.progressCb) {
			const last = this.lastTelemetry;
			this.lastTelemetry = {
				...last,
				state: 'cancelled',
				currentSpeedBps: 0,
				etaSeconds: 0,
				diagDetail: [last.diagDetail, `stop=${reason} · lastRate=${Math.round(last.currentSpeedBps / 1024)}K/s`]
					.filter(Boolean).join('\n')
			};
			this.progressCb(this.lastTelemetry);
		}
		for (const lane of this.lanes.values()) {
			lane.closed = true;
			lane.reservedWireBytes = 0;
			lane.detachListeners?.();
		}
		this.lanes.clear();
		this.outstandingChunks.clear();
		this.retryChunks = [];
		this.retryKeys.clear();
		const list = this.resumeResolvers.splice(0);
		for (const fn of list) fn();
		this.wakeAll();
		for (const waiters of this.fileAckWaiters.values()) {
			for (const fn of waiters) fn();
		}
		this.fileAckWaiters.clear();
		if (this.ackRejecter && !this.receivedAck) {
			this.ackRejecter(new Error(this.transportLost ? 'Transport connection lost.' : 'Transfer cancelled.'));
			this.ackRejecter = null;
		}
		if (this.resumeReqResolver) {
			this.resumeReqResolver(null);
			this.resumeReqResolver = null;
		}
	}

	/** Handle authenticated receiver control frames on lane 0 (manifest_ready, credits, SACK bitmap, progress, resume, ACKs). */
	async handleReceiverControlFrame(
		session: AsyncTransferSession,
		wire: Uint8Array
	): Promise<void> {
		const opened = await session.openFrame(wire);
		if (this.cancelled || opened.header.frame_type !== FRAME_CONTROL) return;
		const msg = JSON.parse(new TextDecoder().decode(opened.plaintext)) as {
			type?: string;
			max_chunk_payload_bytes?: number;
			chunk_payload_bytes?: number;
			bytes?: number;
			files?: number;
			file_id?: number;
			received_total?: number;
			authenticated_total?: number;
			backlog_bytes?: number;
			reorder_bytes?: number;
			disk_pending_bytes?: number;
			current_file_id?: number;
			contiguous_chunk_index?: number;
			sack_base?: number;
			sack_bitmap?: string;
			lane_auth_bytes?: Record<string, number>;
			lane_rx_bytes?: Record<string, number>;
			relay_protocol?: string | null;
			max_reorder_bytes?: number;
			initial_credit_bytes?: number;
			completed_file_ids?: unknown;
			byte_offset?: unknown;
			expected_chunk_index?: unknown;
			prefix_sha256_hex?: unknown;
			finalize_ms?: unknown;
			finalize_steps?: unknown;
			relay_ws?: unknown;
			sink?: unknown;
			disk_flush_max_ms?: unknown;
		};

		const now = performance.now();
		this.lastControlAt = now;
		if (msg.type === 'ping') {
			void this.keepControlAlive().catch(() => {});
			return;
		}

		if (msg.type === 'manifest_ready') {
			if (this.manifestReady) return;
			this.peerSupportsDirectFrames = msg.max_chunk_payload_bytes === DIRECT_PAYLOAD_BYTES;
			this.manifestReady = true;
			this.lastUniqueAuthAt = now;
			this.lastContiguousAt = now;
			this.applyNegotiatedReceiverLimits(msg.initial_credit_bytes, msg.max_reorder_bytes);
			this.peerSupportsRelayWs = msg.relay_ws === 1;
			this.onPeerReady?.({ relayWs: this.peerSupportsRelayWs });
			this.wakeAll();
		} else if (msg.type === 'rx_receipt' && msg.lane_rx_bytes) {
			// Batched control receipts are too coarse for the direct rate controller.
			const totals = new Map<number, number>();
			for (const [id, lane] of this.lanes) {
				const bytes = msg.lane_rx_bytes[id];
				if (id > 0 && lane.relayWs && Number.isSafeInteger(bytes) && bytes >= 0) totals.set(id, bytes);
			}
			this.onRxReceipt(totals);
		} else if (msg.type === 'relay_limits') {
			// The receiver raised its limits for relay lanes. Apply them once one
			// is attached here; it can pair on the receiver first.
			this.pendingRelayLimits = { credit: msg.initial_credit_bytes, reorder: msg.max_reorder_bytes };
			this.applyRelayLimits();
		} else if (msg.type === 'credit' || msg.type === 'progress') {
			this.ctrlFramesReceived += 1;
			if (msg.type === 'credit' && typeof msg.bytes === 'number' && msg.bytes > 0) {
				this.flowCreditBytes = Math.min(
					this.negotiatedMaxCreditBytes * 2,
					this.flowCreditBytes + Math.floor(msg.bytes)
				);
			}
			if (typeof msg.received_total === 'number' && msg.received_total > this.receiverConfirmedBytes) {
				this.receiverConfirmedBytes = msg.received_total;
				this.lastContiguousAt = now;
			}
			const authTotal =
				typeof msg.authenticated_total === 'number' ? msg.authenticated_total : msg.received_total;
			if (typeof authTotal === 'number' && authTotal > this.receiverAuthenticatedBytes) {
				this.receiverAuthenticatedBytes = authTotal;
				this.lastUniqueAuthAt = now;
				this.lastAuthAdvanceAt = now;
			}
			if (typeof msg.reorder_bytes === 'number' && msg.reorder_bytes >= 0) {
				this.receiverReorderBytes = msg.reorder_bytes;
			} else if (typeof msg.backlog_bytes === 'number' && msg.backlog_bytes >= 0) {
				this.receiverReorderBytes = msg.backlog_bytes;
			}
			if (typeof msg.disk_pending_bytes === 'number' && msg.disk_pending_bytes >= 0) {
				this.receiverDiskPendingBytes = msg.disk_pending_bytes;
			}
			if (typeof msg.backlog_bytes === 'number' && msg.backlog_bytes >= 0) {
				this.receiverBacklogBytes = msg.backlog_bytes;
			} else {
				this.receiverBacklogBytes = this.receiverReorderBytes + this.receiverDiskPendingBytes;
			}

			// Update per-lane receiver-authenticated byte counters & per-lane goodput rates
			if (msg.lane_auth_bytes && typeof msg.lane_auth_bytes === 'object') {
				for (const [lidStr, rawBytes] of Object.entries(msg.lane_auth_bytes)) {
					const lid = Number(lidStr);
					if (!Number.isInteger(lid) || lid < 0 || lid > MAX_SECONDARY_LANE_ID ||
						!Number.isSafeInteger(rawBytes) || rawBytes < 0) continue;
					const prevObserved = this.lastObservedLaneAuthBytes.get(lid) ?? 0;
					if (rawBytes > prevObserved) {
						this.lastObservedLaneAuthBytes.set(lid, rawBytes);
					}
					const lane = this.lanes.get(lid);
					if (!lane || lane.closed) continue;
					if (rawBytes > lane.lastAuthBytes) {
						// Sibling feedback can age a slow lane out of the 1.8 s rate window between frames.
						const frames = (rawBytes - lane.lastAuthBytes) / this.negotiatedPayloadBytes;
						if (frames >= 1) {
							const since = Math.max(lane.lastAuthProgressAt, lane.pathStartedAt, this.progressBaselineAt);
							// A burst after a loss can put two acknowledgments almost together.
							lane.frameIntervalMs = Math.max((now - since) / frames, 0.75 * this.laneFrameMs(lane));
						}
						lane.lastAuthBytes = rawBytes;
						lane.lastAuthProgressAt = now;
						lane.frontierProbe = undefined;
						if (lane.health === 'suspect') {
							lane.health = 'healthy';
						}
					}
					lane.recentAuthSamples.push({ t: now, bytes: lane.lastAuthBytes });
					// Responsive 1.8s per-lane delivery window (converges 2x faster during startup & rate shifts)
					while (
						lane.recentAuthSamples.length > 2 &&
						now - lane.recentAuthSamples[0].t > 1_800
					) {
						lane.recentAuthSamples.shift();
					}
					const oldest = lane.recentAuthSamples[0];
					const dtSec = Math.max((now - oldest.t) / 1000, 0.25);
					lane.recentAuthRateBps = Math.max(0, (lane.lastAuthBytes - oldest.bytes) / dtSec);
					// ICE can report a selected pair before its first RTT sample.
					if (lane.laneId > 0 && !lane.rttMs && !lane.polling &&
						now - lane.openedAt < LANE_DISCARD_POLL_INTERVAL_MS && now - lane.lastProbeAt > 100) {
						lane.lastProbeAt = now;
						void this.refreshLanePath(lane);
					}
					this.probeDirectRate(lane, now);
				}
			}

			// Prune contiguous AND Selective-ACK-bitmap-confirmed chunks immediately from outstandingChunks!
			const msgFileId = typeof msg.current_file_id === 'number' ? msg.current_file_id : 0;
			const msgContig =
				typeof msg.contiguous_chunk_index === 'number' ? msg.contiguous_chunk_index : 0;
			if (msgFileId > 0 && !this.completedFileAckSet.has(msgFileId)) {
				if (
					msgFileId !== this.receiverContiguousFileId ||
					msgContig > this.receiverContiguousChunkIndex
				) {
					this.receiverContiguousFileId = msgFileId;
					this.receiverContiguousChunkIndex = msgContig;
				}
				const sackBase = typeof msg.sack_base === 'number' ? msg.sack_base : msgContig;
				const sackBytes =
					typeof msg.sack_bitmap === 'string' && msg.sack_bitmap.length > 0
						? decodeReceivedBitmap(msg.sack_bitmap)
						: null;

				const sampled = new Set<ActiveLane>();
				let directAcked = false;
				for (const [k, rec] of this.outstandingChunks.entries()) {
					if (rec.fileId !== msgFileId) continue;
					const confirmedContig = rec.chunkIndex < msgContig;
					const confirmedSack =
						sackBytes !== null && isBitmapBitSet(sackBytes, rec.chunkIndex - sackBase);
					if (confirmedContig || confirmedSack) {
						if (rec.stamp && this.removePendingDelivery(rec)) {
							this.directCc.onDelivered(rec.stamp, rec.bytes.byteLength, now, rec.attempts === 1);
							directAcked = true;
						}
						if (rec.attempts === 1 && !this.fileTransitionActive && !this.recoveryActive) {
							const ackLane = this.lanes.get(rec.lastLaneId);
							if (ackLane && !ackLane.closed && rec.lastSentAt >= ackLane.pathStartedAt && now >= rec.lastSentAt) {
								this.recordLaneAckLatency(ackLane, now - rec.lastSentAt);
								sampled.add(ackLane);
							}
						}
						this.outstandingChunks.delete(k);
						this.retryKeys.delete(k);
					}
				}
				if (!this.outstandingChunks.size) this.retryChunks.length = 0;
				for (const lane of sampled) this.refreshAckPercentiles(lane);
				if (directAcked) {
					this.directCc.onAckBatchEnd(now, this.directNetInflightBytes());
					this.syncDirectLanes();
				}
			}

			if (typeof msg.relay_protocol === 'string' || msg.relay_protocol === null) {
				this.remoteRelayProtocol = msg.relay_protocol;
			}
			this.wakeAll();
		} else if (msg.type === 'file_complete_ack' && typeof msg.file_id === 'number') {
			if (!this.fileIds.has(msg.file_id) || this.completedFileAckSet.has(msg.file_id)) return;
			this.completedFileAckSet.add(msg.file_id);
			this.lastUniqueAuthAt = now;
			this.lastContiguousAt = now;
			for (const [k, rec] of this.outstandingChunks.entries()) {
				if (rec.fileId === msg.file_id) {
					this.removePendingDelivery(rec);
					this.outstandingChunks.delete(k);
					this.retryKeys.delete(k);
				}
			}
			const waiters = this.fileAckWaiters.get(msg.file_id);
			if (waiters) {
				this.fileAckWaiters.delete(msg.file_id);
				for (const fn of waiters) fn();
			}
			this.wakeAll();
		} else if (
			msg.type === 'resume_request' &&
			Array.isArray(msg.completed_file_ids) &&
			typeof msg.current_file_id === 'number' &&
			typeof msg.byte_offset === 'number' &&
			typeof msg.expected_chunk_index === 'number' &&
			typeof msg.prefix_sha256_hex === 'string'
		) {
			// Apply receiver's mobile/desktop flow limits on resume and reset stale pre-reconnect lane counters
			this.applyNegotiatedReceiverLimits(msg.initial_credit_bytes, msg.max_reorder_bytes);
			this.lastObservedLaneAuthBytes.clear();
			const req: ResumeRequestPayload = {
				max_chunk_payload_bytes: msg.max_chunk_payload_bytes,
				chunk_payload_bytes: msg.chunk_payload_bytes,
				completed_file_ids: msg.completed_file_ids.filter(
					(id): id is number => typeof id === 'number' && Number.isInteger(id)
				),
				current_file_id: msg.current_file_id,
				byte_offset: msg.byte_offset,
				expected_chunk_index: msg.expected_chunk_index,
				prefix_sha256_hex: msg.prefix_sha256_hex
			};
			if (this.resumeReqResolver) {
				const fn = this.resumeReqResolver;
				this.resumeReqResolver = null;
				fn(req);
			} else {
				this.pendingResumeRequest = req;
			}
		} else if (
			msg.type === 'transfer_complete_ack' &&
			typeof msg.files === 'number' &&
			typeof msg.bytes === 'number'
		) {
			const ack = { files: msg.files, bytes: msg.bytes };
			this.receivedAck = ack;
			const finalizeMs = typeof msg.finalize_ms === 'number' && Number.isFinite(msg.finalize_ms)
				? Math.max(0, Math.round(msg.finalize_ms)) : null;
			const flushMs = typeof msg.disk_flush_max_ms === 'number' && Number.isFinite(msg.disk_flush_max_ms)
				? Math.max(0, Math.round(msg.disk_flush_max_ms)) : null;
			const steps = typeof msg.finalize_steps === 'string' && /^[\d/]{1,40}$/.test(msg.finalize_steps)
				? msg.finalize_steps : '?';
			const sink = msg.sink === 'fsa' || msg.sink === 'opfs' || msg.sink === 'mem' ? msg.sink : '?';
			this.receiverDoneDiag = `done: rxSink=${sink} · rxFinalize=${finalizeMs ?? '?'}ms (flush/verify/close/export=${steps}) · rxFlushMax=${flushMs ?? '?'}ms · ` +
				`lastAuthToAck=${this.lastAuthAdvanceAt > 0 ? Math.round(now - this.lastAuthAdvanceAt) : '?'}ms`;
			this.receiverConfirmedBytes = Math.max(this.receiverConfirmedBytes, msg.bytes);
			this.receiverAuthenticatedBytes = Math.max(this.receiverAuthenticatedBytes, msg.bytes);
			this.lastUniqueAuthAt = now;
			this.lastContiguousAt = now;
			this.ackResolver?.(ack);
			this.ackResolver = null;
			this.ackRejecter = null;
			this.wakeAll();
		}
	}

	private laneFrameMs(lane: ActiveLane): number {
		// A retry on the last lane can cost two intervals before four more to quarantine.
		// Leave time for the 4 s switch to L0 and delivery before the 45 s watchdog.
		const rate = lane.recentAuthRateBps || lane.cleanPeakRateBps;
		const interval = lane.frameIntervalMs ?? (rate > 0 && lane.lastAuthBytes - lane.initialAuthBytes >= this.negotiatedPayloadBytes
			? 1000 * this.negotiatedPayloadBytes / rate : 0);
		return Math.min(4_000, interval);
	}

	// An SCTP association in retransmission timeout backs off for seconds while
	// its siblings deliver. A fresh association starts in slow start within a
	// few RTTs, so replace a silent direct lane instead of waiting for it.
	private replaceStalledDirectLanes(now: number, oldestByLane: Map<number, number>): void {
		if (!directRateSettings.enabled || this.paused || this.cancelled || this.bulkDeliveryComplete()) return;
		const base = this.directCc.baseRttMs();
		if (!(base > 0)) return;
		this.recycleCrippledDirectLanes(now, base);
		const stallMs = Math.max(1_000, 6 * base);
		for (const lane of this.lanes.values()) {
			if (!this.isDirectCcLane(lane) || lane.closed || lane.draining || lane.health === 'quarantined' ||
				lane.replacementRequested || lane.dc.readyState !== 'open') continue;
			const oldest = oldestByLane.get(lane.laneId);
			if (oldest === undefined) continue;
			const since = Math.max(oldest, lane.lastAuthProgressAt, lane.pathStartedAt, this.progressBaselineAt);
			if (lane.lastAuthBytes <= lane.initialAuthBytes || now - since < Math.max(stallMs, 4 * this.laneFrameMs(lane)) ||
				!this.hasDeliveringSibling(lane, now - stallMs)) continue;
			lane.health = 'quarantined';
			lane.quarantinedAt = now;
			const evac: OutstandingChunkRecord[] = [];
			for (const rec of this.outstandingChunks.values()) {
				if (rec.lastLaneId === lane.laneId) evac.push(rec);
			}
			evac.sort((a, b) => a.fileId - b.fileId || a.chunkIndex - b.chunkIndex);
			for (const rec of evac) this.queueRetryChunk(rec);
			if (evac.length) this.holRescueCount++;
			const accepted = this.onRequestLaneReplacement?.(lane.laneId, 'direct_stall');
			if (accepted !== false) lane.replacementRequested = true;
		}
	}

	// After a loss, SCTP keeps ssthresh at half the window and grows by one
	// MTU per RTT above it, so the lane's rate stays near ssthresh/RTT for the
	// rest of the transfer. A fresh association starts in slow start. Replace a
	// lane that is window-limited at less than half the best sibling's rate.
	private lastRecycleAt = 0;
	private recycleCrippledDirectLanes(now: number, base: number): void {
		const wire = this.negotiatedPayloadBytes + FRAME_WIRE_OVERHEAD_BYTES;
		let best = 0;
		for (const lane of this.lanes.values()) {
			if (!this.isDirectCcLane(lane) || lane.closed || lane.draining || lane.health !== 'healthy') continue;
			const full = this.effectiveLaneBuffered(lane) >= wire ? 1 : 0;
			lane.backlogEwma = (lane.backlogEwma ?? 0) * 0.92 + full * 0.08;
			if (now - lane.pathStartedAt > 2 * base) best = Math.max(best, lane.recentAuthRateBps);
		}
		const holdMs = Math.max(2_000, 8 * base);
		const remaining = this.currentTotalBytes - this.receiverConfirmedBytes;
		const rate = Math.max(this.currentGoodputBps, 1);
		for (const lane of this.lanes.values()) {
			if (!this.isDirectCcLane(lane) || lane.closed || lane.draining || lane.health !== 'healthy' ||
				lane.replacementRequested || lane.dc.readyState !== 'open') continue;
			const crippled = 2 * this.laneFrameMs(lane) < holdMs &&
				(lane.backlogEwma ?? 0) >= 0.8 && best > 0 && lane.recentAuthRateBps < 0.5 * best &&
				now - lane.pathStartedAt > holdMs;
			if (!crippled) {
				lane.crippledSince = undefined;
				continue;
			}
			lane.crippledSince ??= now;
			// Worth it only if the transfer outlasts the new handshake and ramp.
			if (now - lane.crippledSince < holdMs || now - this.lastRecycleAt < Math.max(1_000, 4 * base) ||
				remaining / rate < (8 * base + 3_000) / 1000) continue;
			if (!this.onRequestLaneReplacement?.(lane.laneId, 'direct_recycle')) continue;
			lane.health = 'quarantined';
			lane.quarantinedAt = now;
			const evac: OutstandingChunkRecord[] = [];
			for (const rec of this.outstandingChunks.values()) {
				if (rec.lastLaneId === lane.laneId) evac.push(rec);
			}
			evac.sort((a, b) => a.fileId - b.fileId || a.chunkIndex - b.chunkIndex);
			for (const rec of evac) this.queueRetryChunk(rec);
			lane.replacementRequested = true;
			this.lastRecycleAt = now;
			this.directRecycles++;
			return;
		}
	}

	private bestRelayLaneRate(): number {
		let best = 0;
		for (const lane of this.lanes.values()) {
			if (lane.laneId === 0 || lane.closed || lane.draining || lane.health !== 'healthy' ||
				!this.laneUsesTcp(lane)) continue;
			best = Math.max(best, lane.recentAuthRateBps);
		}
		return best;
	}

	// TCP relays rarely lose data, but a late TCP retransmission or a radio
	// stall can delay a lane past its SCTP retransmission timeout. SCTP then
	// restarts from one packet, sets ssthresh to half its window and creeps
	// one MTU per round trip above it. On a 400 ms relay that lane stays at
	// half its siblings' rate for tens of seconds, while a new association
	// is back in slow start within a few round trips.
	private lastRelayRecycleAt = 0;
	private relayRecycles = 0;
	private recycleCrippledRelayLanes(now: number): void {
		if (this.paused || this.cancelled || this.fileTransitionActive || this.bulkDeliveryComplete()) return;
		const wire = this.negotiatedPayloadBytes + FRAME_WIRE_OVERHEAD_BYTES;
		let best = 0;
		let base = 0;
		for (const lane of this.lanes.values()) {
			if (lane.laneId === 0 || lane.closed || lane.draining || lane.health !== 'healthy' ||
				!this.laneUsesTcp(lane)) continue;
			// Count the browser queue as full when it cannot take one more frame.
			const full = lane.dc.bufferedAmount + wire > lane.highWater ? 1 : 0;
			lane.backlogEwma = (lane.backlogEwma ?? 0) * 0.92 + full * 0.08;
			if (lane.relayStartDone) best = Math.max(best, lane.recentAuthRateBps);
			base = Math.max(base, lane.minRttMs ?? 0);
		}
		if (!(base > 0) || best <= 0) return;
		const holdMs = Math.max(4_000, 10 * base);
		const remaining = this.currentTotalBytes - this.receiverConfirmedBytes;
		const rate = Math.max(this.currentGoodputBps, 1);
		// New TURN allocation, ICE, DTLS, SCTP and slow start on this path.
		const costMs = 12 * base + 4_000;
		for (const lane of this.lanes.values()) {
			if (lane.laneId === 0 || lane.closed || lane.draining || lane.health !== 'healthy' ||
				lane.replacementRequested || lane.dc.readyState !== 'open' || !this.laneUsesTcp(lane)) continue;
			const crippled = 2 * this.laneFrameMs(lane) < holdMs &&
				lane.relayStartDone === true && lane.packetsDiscardedOnSend === 0 &&
				(lane.backlogEwma ?? 0) >= 0.8 && lane.recentAuthRateBps < 0.5 * best &&
				now - lane.pathStartedAt > holdMs;
			if (!crippled) {
				lane.crippledSince = undefined;
				continue;
			}
			lane.crippledSince ??= now;
			if (now - lane.crippledSince < holdMs || now - this.lastRelayRecycleAt < Math.max(3_000, 8 * base) ||
				remaining / rate < (2 * costMs) / 1000) continue;
			if (!this.onRequestLaneReplacement?.(lane.laneId, 'relay_recycle')) continue;
			lane.health = 'quarantined';
			lane.quarantinedAt = now;
			const evac: OutstandingChunkRecord[] = [];
			for (const rec of this.outstandingChunks.values()) {
				if (rec.lastLaneId === lane.laneId) evac.push(rec);
			}
			evac.sort((a, b) => a.fileId - b.fileId || a.chunkIndex - b.chunkIndex);
			for (const rec of evac) this.queueRetryChunk(rec);
			lane.replacementRequested = true;
			this.lastRelayRecycleAt = now;
			this.relayRecycles++;
			return;
		}
	}

	// A direct lane holds the oldest missing frame while later frames arrived
	// on its siblings: SCTP is retransmitting or timed out. Send one copy on
	// another lane long before the reorder window fills.
	private rescueDirectFrontier(now: number, fileId: number): void {
		if (!directRateSettings.enabled || this.paused || this.cancelled || this.fileTransitionActive ||
			fileId !== this.receiverContiguousFileId || this.receiverReorderBytes <= 0) return;
		const head = this.outstandingChunks.get(`${fileId}:${this.receiverContiguousChunkIndex}`);
		if (!head || head.attempts > 2 || this.retryKeys.has(head.key)) return;
		const owner = this.lanes.get(head.lastLaneId);
		if (!owner || owner.closed || owner.health !== 'healthy' || !this.isDirectCcLane(owner)) return;
		const base = this.directCc.baseRttMs();
		if (!(base > 0)) return;
		// Fast retransmit repairs a loss within about one RTT. Only a frame that
		// is still missing after three RTTs, while the owner confirmed nothing
		// since it was sent and siblings did, waits for an SCTP timeout.
		const sent = head.lastSentAt;
		const silent = now - Math.max(sent, owner.lastAuthProgressAt);
		if (now - sent < Math.max(3 * base + 100, 400) || silent < Math.max(2 * base + 50, 250, 2 * this.laneFrameMs(owner))) return;
		if (owner.frontierProbe && now - owner.frontierProbe.started < 1_000) return;
		if (!this.hasDeliveringSibling(owner, now - silent)) return;
		owner.frontierProbe = { fileId, epoch: owner.pathEpoch, started: now };
		// The ordered stream holds every later frame of this lane behind the gap.
		// Move them together instead of one rescue per stall interval.
		const stuck: OutstandingChunkRecord[] = [];
		for (const rec of this.outstandingChunks.values()) {
			if (rec.fileId === fileId && rec.lastLaneId === owner.laneId && rec.attempts <= 2 &&
				!this.retryKeys.has(rec.key)) stuck.push(rec);
		}
		stuck.sort((a, b) => a.chunkIndex - b.chunkIndex);
		for (const rec of stuck.slice(0, 16)) this.queueRetryChunk(rec);
		this.sortRetryChunksAscending();
		this.frontierRetries += Math.min(16, stuck.length);
		this.holRescueCount++;
	}

	private hasDeliveringSibling(owner: ActiveLane, since: number): boolean {
		for (const other of this.lanes.values()) {
			if (other !== owner && !other.frontierProbe && (other.laneId > 0 || other.relayWs) && !other.closed && !other.draining &&
				other.health === 'healthy' && other.dc.readyState === 'open' &&
				other.lastAuthBytes > other.initialAuthBytes &&
				other.lastAuthProgressAt > Math.max(since, other.pathStartedAt)) return true;
		}
		return false;
	}

	private deferFrontierOwner(lane: ActiveLane, now: number): boolean {
		const probe = lane.frontierProbe;
		return !!probe && probe.fileId === this.receiverContiguousFileId &&
			probe.epoch === lane.pathEpoch && lane.lastAuthProgressAt < probe.started &&
			this.progressBaselineAt <= probe.started && now - probe.started < 8000 &&
			this.hasDeliveringSibling(lane, now - 2500);
	}

	private silentRelayOwner(rec: OutstandingChunkRecord, now: number, controlRtt: number): ActiveLane | undefined {
		if (rec.attempts !== 1 || rec.lastLaneId <= 0) return;
		const lane = this.lanes.get(rec.lastLaneId);
		if (!lane || lane.closed || lane.draining || lane.health !== 'healthy' ||
			lane.dc.readyState !== 'open' || !lane.path || !this.laneUsesTcp(lane) ||
			rec.lastSentAt < Math.max(this.progressBaselineAt, lane.pathStartedAt) ||
			lane.lastAuthProgressAt <= lane.pathStartedAt || lane.lastAuthBytes <= lane.initialAuthBytes) return;

		const rtt = Math.max(controlRtt, lane.minRttMs ?? 0);
		const wait = Math.max(900, 2.5 * rtt, 1.75 * (lane.ackP50Ms ?? rtt), 2 * this.laneFrameMs(lane));
		if (now - Math.max(rec.lastSentAt, lane.lastAuthProgressAt) < wait) return;
		if (!lane.frontierProbe && now - this.lastContiguousAt < wait) return;
		if (!this.hasDeliveringSibling(lane, Math.max(now - wait, lane.lastAuthProgressAt,
			lane.frontierProbe ? 0 : this.lastContiguousAt))) return;
		return lane;
	}

	private probeStalledFrontier(now: number, fileId: number, controlRtt: number): void {
		if (this.paused || this.cancelled || this.fileTransitionActive || this.retryChunks.length ||
			fileId !== this.receiverContiguousFileId || this.receiverReorderBytes < 16 * this.negotiatedPayloadBytes) return;
		const head = this.outstandingChunks.get(`${fileId}:${this.receiverContiguousChunkIndex}`);
		if (!head) return;
		const owner = this.silentRelayOwner(head, now, controlRtt);
		if (!owner) return;

		// Start with two frames. Once the frontier has advanced, refill on
		// individual ACKs, with a strict global cap even for simultaneous gaps.
		this.frontierPending = this.frontierPending.filter(key => this.outstandingChunks.has(key));
		const slots = (owner.frontierProbe ? 6 : 2) - this.frontierPending.length;
		if (slots <= 0) return;
		owner.frontierProbe ??= { fileId, epoch: owner.pathEpoch, started: now };
		const candidates = [head];
		for (const rec of this.outstandingChunks.values()) {
			if (rec.fileId !== fileId || rec.chunkIndex <= head.chunkIndex) continue;
			// A second stalled lane near the same gap is a poor retry target.
			// Require independent evidence for it and share the same slots.
			if (rec.lastLaneId !== owner.laneId && rec.chunkIndex - head.chunkIndex >= 8) continue;
			const silent = this.silentRelayOwner(rec, now, controlRtt);
			if (!silent) continue;
			silent.frontierProbe ??= { fileId, epoch: silent.pathEpoch, started: now };
			candidates.push(rec);
		}
		candidates.sort((a, b) => a.chunkIndex - b.chunkIndex);
		candidates.length = Math.min(candidates.length, slots);
		for (const rec of candidates) {
			this.frontierPending.push(rec.key);
			this.queueRetryChunk(rec);
		}
		this.frontierRetries += candidates.length;
		this.holRescueCount++;
	}

	/**
	 * Evaluate per-lane health, quarantine stalled bulk lanes, request clean replacement with fresh incarnation,
	 * and proactively queue ONLY genuinely missing (non-SACKed) chunks for full-speed recovery on healthy lanes.
	 */
	private evaluateLaneHealthAndRecovery(
		nowMs: number,
		currentFileId: number,
		reorderLead: number,
		atEof: boolean
	): void {
		const controlRtt =
			typeof this.currentCachedConn.rttMs === 'number' && this.currentCachedConn.rttMs > 0
				? this.currentCachedConn.rttMs
				: 200;
		const soloDeadThresholdMs = 8_000; // Only quarantine the LAST remaining bulk lane after 8s of total silence
		const replaceAfterQuarantineMs = 3_000;

		let deliveringLanes = 0;
		for (const lane of this.lanes.values()) {
			if (
				(lane.laneId > 0 || lane.relayWs) &&
				!lane.closed &&
				!lane.draining &&
				lane.health !== 'quarantined' &&
				lane.dc.readyState === 'open' &&
				lane.lastAuthBytes > lane.initialAuthBytes &&
				nowMs - lane.lastAuthProgressAt <= 2_500
			) {
				deliveringLanes += 1;
			}
		}

		const oldestByLane = new Map<number, number>();
		for (const rec of this.outstandingChunks.values()) {
			if (rec.fileId !== currentFileId || rec.lastLaneId <= 0) continue;
			const owner = this.lanes.get(rec.lastLaneId);
			if (!owner || owner.closed || rec.lastSentAt < owner.openedAt || this.hasArrived(rec)) continue;
			const prev = oldestByLane.get(rec.lastLaneId);
			if (prev === undefined || rec.lastSentAt < prev) {
				oldestByLane.set(rec.lastLaneId, rec.lastSentAt);
			}
		}

		let anyImpaired = false;
		for (const lane of this.lanes.values()) {
			if (lane.laneId === 0 || lane.closed || lane.draining || lane.dc.readyState !== 'open') {
				continue;
			}
			if (lane.frontierProbe && (lane.frontierProbe.fileId !== currentFileId ||
				!this.deferFrontierOwner(lane, nowMs))) lane.frontierProbe = undefined;
			// The data and feedback legs may use different routes. Give the slower
			// baseline time to deliver even when the other PC is on a LAN.
			const rtt = Math.max(controlRtt, lane.minRttMs ?? 0);
			const frameMs = this.laneFrameMs(lane);
			const suspectThresholdMs = Math.max(2_000, Math.min(5_000, rtt * 7));
			const quarantineThresholdMs = Math.max(4_000, Math.min(8_000, rtt * 15));
			const laneAgeMs = nowMs - lane.pathStartedAt;
			const oldestTs = oldestByLane.get(lane.laneId);
			const missingAgeMs = oldestTs !== undefined ? nowMs - oldestTs : 0;
			const authIdleMs = nowMs - Math.max(this.progressBaselineAt, lane.lastAuthProgressAt,
				oldestTs ?? lane.lastSentAt);
			const delivering = lane.lastAuthBytes > lane.initialAuthBytes && nowMs - lane.lastAuthProgressAt <= 2_500;
			const hasOtherDelivering = deliveringLanes > (delivering ? 1 : 0);
			const otherHealthyBulkCount =
				this.getActiveBulkLaneCount() + Number(this.controlOnRelay) - (lane.health !== 'quarantined' ? 1 : 0);
			const effectiveQuarantineMs = Math.max(4 * frameMs,
				otherHealthyBulkCount > 0 ? quarantineThresholdMs : soloDeadThresholdMs);

			// Never judge or quarantine a freshly opened bulk lane during its startup grace window!
			const pastStartupGrace = laneAgeMs >= quarantineThresholdMs;
			const singleFrameWire = this.negotiatedPayloadBytes + FRAME_WIRE_OVERHEAD_BYTES;
			// Exact admission-consistent pressure check (closes blind spot when bufferedAmount sits just below highWater!)
			const pressureBlocked =
				lane.dc.bufferedAmount + lane.reservedWireBytes + singleFrameWire > lane.highWater;
			const stuckBuffered =
				pastStartupGrace &&
				pressureBlocked &&
				lane.lastSentAt >= lane.openedAt &&
				authIdleMs >= effectiveQuarantineMs;

			// A delayed TCP burst can arrive during the replacement grace period.
			// Resume only on new, unique receiver progress and a drained queue.
			// Never race an accepted replacement or cancel any pending retries.
			if (
				lane.health === 'quarantined' && !lane.replacementRequested &&
				lane.quarantinedAt > 0 && nowMs - lane.quarantinedAt < replaceAfterQuarantineMs &&
				lane.lastAuthProgressAt > lane.quarantinedAt && lane.lastAuthBytes > lane.initialAuthBytes &&
				lane.path && this.laneUsesTcp(lane) && lane.dc.bufferedAmount === 0 &&
				!lane.reservedWireBytes && this.outstandingChunks.count(lane.laneId) === 0
			) {
				lane.health = 'healthy';
				lane.quarantinedAt = 0;
				lane.frozenQueue = undefined;
			}

			if (lane.health !== 'quarantined') {
				if (
					lane.health === 'suspect' &&
					oldestTs === undefined &&
					lane.dc.bufferedAmount <= Math.floor(lane.highWater / 2)
				) {
					// Suspect lane finished draining its buffer cleanly -> restore to healthy!
					lane.health = 'healthy';
				} else if (
					stuckBuffered ||
					(pastStartupGrace &&
						oldestTs !== undefined &&
						missingAgeMs >= suspectThresholdMs &&
						authIdleMs >= Math.max(1_500, rtt * 5, 2 * frameMs) &&
						(hasOtherDelivering || authIdleMs >= effectiveQuarantineMs))
				) {
					if (lane.health === 'healthy') {
						lane.health = 'suspect';
						const minHw =
							this.laneRoute(lane).connectionType === 'Local network' ||
							this.laneRoute(lane).connectionType === 'Direct P2P'
								? DIRECT_MIN_HIGH_WATER
								: RELAY_MIN_HIGH_WATER;
						if (!lane.relayWs) lane.highWater = Math.min(lane.highWater, Math.max(minHw, Math.floor(lane.highWater * 0.75)));
					}
					// A slow lane can have a full buffer and an old gap while still delivering.
					// Rescue the gap early, but only quarantine after sustained delivery silence.
					if (authIdleMs >= effectiveQuarantineMs) {
						lane.health = 'quarantined';
						lane.quarantinedAt = nowMs;
						// Immediately evacuate ALL genuinely missing chunks owned by this stalled lane!
						const evac: OutstandingChunkRecord[] = [];
						for (const rec of this.outstandingChunks.values()) {
							if (rec.lastLaneId === lane.laneId) evac.push(rec);
						}
						evac.sort((a, b) =>
							a.fileId !== b.fileId ? a.fileId - b.fileId : a.chunkIndex - b.chunkIndex
						);
						for (const rec of evac) {
							this.queueRetryChunk({
								fileId: rec.fileId,
								chunkIndex: rec.chunkIndex,
								bytes: rec.bytes,
								isFinal: rec.isFinal
							});
						}
						if (evac.length > 0) this.holRescueCount += 1;
					}
				}
			}

			if (lane.health === 'suspect' || lane.health === 'quarantined') {
				anyImpaired = true;
			}

			// Ask orchestrator to cleanly replace persistently quarantined bulk lane with fresh monotonic incarnation.
			// Only mark replacementRequested=true when the orchestrator actually accepted the replacement!
			// A recovered gap may leave a TCP lane with a frozen local queue.
			// Keep the normal quarantine threshold. Skip the extra replacement
			// delay only after the retries have moved off this lane and another
			// lane is still delivering. A new send, ACK or drain resets evidence.
			const queued = lane.dc.bufferedAmount;
			if (lane.health === 'healthy' || !pressureBlocked || !queued || lane.reservedWireBytes ||
				!hasOtherDelivering || !lane.path || !this.laneUsesTcp(lane) ||
				lane.lastAuthBytes <= lane.initialAuthBytes) {
				lane.frozenQueue = undefined;
			} else if (lane.frozenQueue?.bytes !== queued ||
				lane.frozenQueue.since < Math.max(lane.lastSentAt, lane.lastAuthProgressAt, this.progressBaselineAt)) {
				lane.frozenQueue = { since: nowMs, bytes: queued };
			}
			const frozen = lane.frozenQueue && nowMs - lane.frozenQueue.since >= Math.max(1000, 2 * rtt) &&
				this.outstandingChunks.count(lane.laneId) === 0;
			const replaceDelayMs = this.getActiveBulkLaneCount() === 0 || frozen ? 0 : replaceAfterQuarantineMs;
			if (
				lane.health === 'quarantined' &&
				!lane.replacementRequested &&
				lane.quarantinedAt > 0 &&
				nowMs - lane.quarantinedAt >= replaceDelayMs
			) {
				if (this.bulkDeliveryComplete()) continue;
				const accepted = this.onRequestLaneReplacement?.(lane.laneId, 'quarantined_stall');
				if (accepted !== false) {
					lane.replacementRequested = true;
				}
			}
		}

		// Guard against total bulk-lane loss: if all bulk lanes disappeared while L0 stays open,
		// periodically request a replacement bulk lane (and allow controlled L0 fallback after 4s).
		if (
			this.dedicatedControlLane &&
			this.hasEverOpenedBulkLane &&
			this.getActiveBulkLaneCount() === 0 &&
			!this.cancelled && !this.bulkDeliveryComplete()
		) {
			if (this.zeroBulkLanesSince === 0) {
				this.zeroBulkLanesSince = nowMs;
			}
			if (nowMs - this.lastZeroBulkReplaceReqAt >= 3_000) {
				this.lastZeroBulkReplaceReqAt = nowMs;
				this.onRequestLaneReplacement?.(1, 'all_bulk_lanes_lost');
			}
		} else if (this.getActiveBulkLaneCount() > 0) {
			this.zeroBulkLanesSince = 0;
		}

		if (!anyImpaired && !atEof) this.probeStalledFrontier(nowMs, currentFileId, controlRtt);
		if (!atEof) this.rescueDirectFrontier(nowMs, currentFileId);
		this.replaceStalledDirectLanes(nowMs, oldestByLane);
		this.recycleCrippledRelayLanes(nowMs);

		// Proactive missing-chunk rescue:
		// - Immediate evacuation (up to 32 chunks) for genuinely impaired/closed lanes & EOF.
		// - On HEALTHY lanes, ONLY rescue the oldest contiguous head-of-line gap (<=4 chunks) when
		//   genuinely blocked near reorder ceiling (>=90%) AND waited longer than real in-flight drain time
		//   (including unconfirmed OS/TCP outstanding bytes, not just dc.bufferedAmount!).
		//   Eliminates the 10-19 MiB speculative duplicate storm that starved pacing!
		const nearReorderPressure =
			this.receiverReorderBytes > 0 &&
			this.negotiatedMaxReorderChunks > 0 &&
			reorderLead >= Math.floor(this.negotiatedMaxReorderChunks * 0.9);
		if (this.outstandingChunks.size > 0 && (anyImpaired || nearReorderPressure || atEof)) {
			const impairedCandidates: OutstandingChunkRecord[] = [];
			const healthyGapCandidates: OutstandingChunkRecord[] = [];
			const relayAckBestMs = this.bestRelayWsAckMs();
			for (const rec of this.outstandingChunks.values()) {
				if (rec.fileId !== currentFileId) continue;
				if (this.retryKeys.has(rec.key) || this.hasArrived(rec)) continue;
				// L0 must drain before FileComplete can arrive. A lost L0 ends the attempt.
				if (this.controlOnRelay && rec.lastLaneId === 0) continue;
				const owner = this.lanes.get(rec.lastLaneId);
				if (owner?.health === 'suspect' && rec.chunkIndex >= this.receiverContiguousChunkIndex + 4) continue;
				if (owner && !owner.closed && owner.health === 'healthy' &&
					nowMs - Math.max(owner.lastAuthProgressAt, rec.lastSentAt) < 2 * this.laneFrameMs(owner)) continue;
				const ownerImpaired =
					!owner ||
					owner.closed ||
					owner.health === 'quarantined' ||
					owner.health === 'suspect';
				const ownerOutBytes =
					owner && !owner.closed ? this.outstandingChunks.count(owner.laneId) * this.negotiatedPayloadBytes : 0;
				const ownerInFlightBytes =
					owner && !owner.closed ? Math.max(owner.dc.bufferedAmount, ownerOutBytes) : 0;
				const ownerRate =
					owner && !owner.closed
						? Math.max(owner.recentAuthRateBps, owner.cleanPeakRateBps * 0.7, 64 * 1024)
						: 64 * 1024;
				const ownerDrainMs =
					owner && !owner.closed ? Math.min(4_500, (ownerInFlightBytes / ownerRate) * 1000) : 600;
				const rtt = Math.max(controlRtt, owner?.minRttMs ?? 0);
				const rescueCooldownMs = Math.max(900, Math.min(2_500, rtt * 4));
				const ageMs = nowMs - rec.lastSentAt;
				// A healthy relay lane is one ordered TCP stream: its frames are
				// queued, not lost. A copy would only add to the same queue,
				// unless that queue is far behind the fastest relay lane.
				const orderedHealthy = !ownerImpaired && owner?.relayWs === true &&
					ageMs < Math.max(2_000, 3 * relayAckBestMs);
				// Repeating speculative copies fills a slow receiver's queue and keeps
				// resetting the send time used to detect a stalled lane.
				if (ownerImpaired || (atEof && !orderedHealthy && rec.attempts === 1)) {
					const cooldown = ownerImpaired
						? rescueCooldownMs
						: Math.max(1_000, Math.min(3_500, rtt * 4 + ownerDrainMs * 0.8));
					if (ageMs >= cooldown) {
						impairedCandidates.push(rec);
					}
				} else if (!orderedHealthy && nearReorderPressure && rec.chunkIndex < this.receiverContiguousChunkIndex + 4) {
					const healthyCooldown = Math.max(1_800, Math.min(6_000, rtt * 5 + ownerDrainMs * 1.15));
					if (ageMs >= healthyCooldown) {
						healthyGapCandidates.push(rec);
					}
				}
			}
			const picked: OutstandingChunkRecord[] = [];
			if (impairedCandidates.length > 0) {
				impairedCandidates.sort((a, b) => a.chunkIndex - b.chunkIndex);
				picked.push(...impairedCandidates.slice(0, 32));
			}
			if (picked.length === 0 && healthyGapCandidates.length > 0) {
				healthyGapCandidates.sort((a, b) => a.chunkIndex - b.chunkIndex);
				picked.push(...healthyGapCandidates.slice(0, 4));
			}
			if (picked.length > 0) {
				let queued = 0;
				for (const rec of picked) {
					this.queueRetryChunk({
						fileId: rec.fileId,
						chunkIndex: rec.chunkIndex,
						bytes: rec.bytes,
						isFinal: rec.isFinal
					});
					queued += 1;
				}
				if (queued > 0) {
					this.holRescueCount += 1;
					this.sortRetryChunksAscending();
				}
			}
		}

		this.recoveryActive = anyImpaired || this.retryChunks.length > 0;
	}

	private async waitForWake(primaryDc: RTCDataChannel, timeoutMs = 150): Promise<void> {
		if (this.cancelled) return;
		if (primaryDc.readyState !== 'open') {
			throw new Error('Primary DataChannel closed during transfer.');
		}
		await new Promise<void>((resolve, reject) => {
			let settled = false;
			const done = (err?: Error) => {
				if (settled) return;
				settled = true;
				unthrottledClearTimeout(tmr);
				primaryDc.removeEventListener('close', onClose);
				const idx = this.wakeResolvers.indexOf(onWake);
				if (idx >= 0) this.wakeResolvers.splice(idx, 1);
				if (err) reject(err);
				else resolve();
			};
			const onWake = () => done();
			const onClose = () => done(this.fileTransitionActive ? undefined : new Error('Primary DataChannel closed during transfer.'));
			const tmr = unthrottledSetTimeout(() => done(), timeoutMs);
			this.wakeResolvers.push(onWake);
			primaryDc.addEventListener('close', onClose);
		});
	}

	private async drainRetriesOnLane(
		targetLane: ActiveLane,
		highWater: number,
		lowWater: number
	): Promise<boolean> {
		if (this.retryChunks.length === 0) return false;
		if (
			targetLane.closed ||
			targetLane.health === 'quarantined' ||
			targetLane.dc.readyState !== 'open'
		) {
			return false;
		}
		this.sortRetryChunksAscending();
		// Respect the target lane's own per-lane highWater so retries never flood a cold 128K bulk lane!
		const retryHighWater = targetLane.laneId > 0 ? targetLane.highWater : Math.max(highWater, targetLane.highWater);
		let sentAny = false;
		while (this.retryChunks.length > 0 && !this.cancelled && !this.paused) {
			if (
				targetLane.closed ||
				(targetLane.health as ActiveLane['health']) === 'quarantined' ||
				targetLane.dc.readyState !== 'open'
			) {
				break;
			}
			if (targetLane.relayWs && this.outstandingChunks.count(targetLane.laneId) >= this.getLaneOutstandingLimit(targetLane)) break;
			const nextItem = this.retryChunks[0];
			const nextWireBytes = nextItem.bytes.byteLength + FRAME_WIRE_OVERHEAD_BYTES;
			if (!this.laneCanAdmitWire(targetLane, retryHighWater, nextWireBytes)) {
				targetLane.dc.bufferedAmountLowThreshold = Math.max(0, retryHighWater - nextWireBytes);
				break;
			}
			// Respect unified per-lane pacing gate on ALL bulk lanes so retries never burst-overflow!
			const nowGate = performance.now();
			if (this.receiverProgressTimedOut(nowGate)) {
				throw new Error('Transfer stalled (no progress for 45s).');
			}
			if (targetLane.laneId > 0 && nowGate < targetLane.nextSendAllowedAt) {
				break;
			}
			const item = this.retryChunks.shift()!;
			const key = `${item.fileId}:${item.chunkIndex}`;
			this.retryKeys.delete(key);
			const pending = this.outstandingChunks.get(key);
			if (!pending || this.hasArrived(pending) || this.isChunkAlreadyConfirmed(item.fileId, item.chunkIndex)) {
				continue;
			}

			targetLane.reservedWireBytes += nextWireBytes;
			let wire: Uint8Array;
			try {
				await this.maybeRekeyLane(targetLane, retryHighWater, lowWater);
				if (this.cancelled || targetLane.closed || targetLane.dc.readyState !== 'open') {
					this.queueRetryChunk(item);
					break;
				}
				wire = await targetLane.session.sealFrame(
					FRAME_FILE_CHUNK,
					item.fileId,
					BigInt(item.chunkIndex),
					item.isFinal ? FLAG_FINAL_CHUNK : 0,
					item.bytes
				);
			} finally {
				targetLane.reservedWireBytes = Math.max(0, targetLane.reservedWireBytes - nextWireBytes);
			}

			if (targetLane.closed || targetLane.dc.readyState !== 'open') {
				this.queueRetryChunk(item);
				break;
			}
			const now = performance.now();
			const existing = this.outstandingChunks.get(key);
			if (existing) {
				existing.lastSentAt = now;
				this.removePendingDelivery(existing);
				this.outstandingChunks.move(existing, targetLane.laneId);
				existing.attempts += 1;
				existing.stamp = this.isDirectCcLane(targetLane)
					? this.directCc.onSend(now, this.directInflightBytes()) : undefined;
			}
			targetLane.lastSentAt = now;
			this.advanceLanePacing(targetLane, nextWireBytes, now);
			// Logical credit was already charged when this chunk was first sent — do NOT deduct again!
			this.laneSend(targetLane, wire, existing);
			sentAny = true;
		}
		return sentAny;
	}

	private async waitForFileCompleteAck(
		primaryDc: RTCDataChannel,
		fileId: number,
		highWater: number,
		lowWater: number,
		fileSize = 0
	): Promise<void> {
		let nextHealthCheckAt = 0;
		while (!this.completedFileAckSet.has(fileId) && !this.cancelled) {
			if (primaryDc.readyState !== 'open') {
				await this.controlQueue?.drain();
				if (this.completedFileAckSet.has(fileId) || this.cancelled) return;
				throw new Error('Primary DataChannel closed while confirming file completion.');
			}
			const now = performance.now();
			const delivered = this.receiverContiguousFileId === fileId &&
				this.receiverContiguousChunkIndex >= Math.ceil(fileSize / this.negotiatedPayloadBytes);
			if (this.receiverProgressTimedOut(now, 0, delivered ? fileSize : 0)) {
				throw new Error('Timed out waiting for receiver file confirmation (no progress).');
			}
			if (!this.paused && now >= nextHealthCheckAt) {
				nextHealthCheckAt = now + 200;
				this.evaluateLaneHealthAndRecovery(now, fileId, 0, true);
			}
			if (!this.paused && this.retryChunks.length > 0) {
				const retryHw = Math.max(highWater, 256 * 1024);
				const retryLane = this.selectReadyLane(
					retryHw,
					Math.floor(retryHw / 2),
					true,
					this.negotiatedPayloadBytes + FRAME_WIRE_OVERHEAD_BYTES,
					true,
					// Repeating a full WebSocket window before evacuation can overflow a stalled receiver.
					!this.hasRelayLane()
				);
				if (retryLane && await this.drainRetriesOnLane(retryLane, retryHw, Math.floor(retryHw / 2))) continue;
				if (this.retryChunks.length && !this.completedFileAckSet.has(fileId)) {
					let waitMs = 50;
					for (const lane of this.lanes.values()) {
						if (lane.nextSendAllowedAt > now) {
							waitMs = Math.min(waitMs, Math.ceil(lane.nextSendAllowedAt - now));
						}
					}
					await this.waitForWake(primaryDc, waitMs);
					continue;
				}
			}
			if (this.completedFileAckSet.has(fileId) || this.cancelled) break;
			await new Promise<void>((resolve, reject) => {
				let settled = false;
				const finish = (err?: Error) => {
					if (settled) return;
					settled = true;
					unthrottledClearTimeout(tmr);
					primaryDc.removeEventListener('close', onClose);
					const list = this.fileAckWaiters.get(fileId);
					if (list) {
						const idx = list.indexOf(onAck);
						if (idx >= 0) list.splice(idx, 1);
						if (list.length === 0) this.fileAckWaiters.delete(fileId);
					}
					if (err) reject(err);
					else resolve();
				};
				const onAck = () => finish();
				const onClose = () => finish();
				const tmr = unthrottledSetTimeout(() => finish(), 200);
				const list = this.fileAckWaiters.get(fileId) ?? [];
				list.push(onAck);
				this.fileAckWaiters.set(fileId, list);
				primaryDc.addEventListener('close', onClose);
			});
		}
	}

	private async waitForTransferAck(
		primaryDc: RTCDataChannel,
		expectedFiles: number,
		expectedBytes: number,
		lastFileSize = expectedBytes
	): Promise<void> {
		if (this.cancelled) return;
		// ALWAYS validate early ACK too (prevents skipping file/byte count verification!)
		if (this.receivedAck) {
			if (
				this.receivedAck.files !== expectedFiles ||
				this.receivedAck.bytes !== expectedBytes
			) {
				throw new Error(
					`Receiver acknowledgment mismatch (expected ${expectedFiles} files / ${expectedBytes} bytes, got ${this.receivedAck.files} / ${this.receivedAck.bytes}).`
				);
			}
			return;
		}

		const ack = await new Promise<{ files: number; bytes: number }>((resolve, reject) => {
			let settled = false;
			const finish = (val?: { files: number; bytes: number }, err?: Error) => {
				if (settled) return;
				settled = true;
				unthrottledClearInterval(watchdog);
				primaryDc.removeEventListener('close', onClose);
				this.ackResolver = null;
				this.ackRejecter = null;
				if (err) reject(err);
				else if (val) resolve(val);
			};

			const watchdog = unthrottledSetInterval(() => {
				if (this.cancelled) {
					finish(undefined, new Error('Transfer cancelled.'));
					return;
				}
				const delivered = this.receiverConfirmedBytes === expectedBytes ||
					this.completedFileAckSet.size === expectedFiles;
				if (primaryDc.readyState !== 'open') {
					onClose();
				} else if (this.receiverProgressTimedOut(performance.now(), 0, delivered ? lastFileSize : 0)) {
					finish(
						undefined,
						new Error('Timed out waiting for receiver completion acknowledgment (no progress).')
					);
				}
			}, 1000);

			const onClose = async () => {
				await this.controlQueue?.drain();
				if (!this.receivedAck) {
					finish(undefined, new Error('DataChannel closed before receiver confirmed file receipt.'));
				}
			};
			this.ackResolver = (val) => finish(val);
			this.ackRejecter = (err) => finish(undefined, err);
			primaryDc.addEventListener('close', onClose);
		});

		if (ack.files !== expectedFiles || ack.bytes !== expectedBytes) {
			throw new Error(
				`Receiver acknowledgment mismatch (expected ${expectedFiles} files / ${expectedBytes} bytes, got ${ack.files} / ${ack.bytes}).`
			);
		}
	}

	private totalBufferedBytes(): number {
		let sum = 0;
		for (const lane of this.lanes.values()) {
			if (!lane.closed && lane.dc.readyState === 'open') {
				sum += lane.dc.bufferedAmount;
			}
		}
		return sum;
	}

	private async waitForResumeRequest(dc: RTCDataChannel): Promise<ResumeRequestPayload | null> {
		if (this.pendingResumeRequest) {
			const req = this.pendingResumeRequest;
			this.pendingResumeRequest = null;
			return req;
		}
		if (this.cancelled || dc.readyState !== 'open') return null;
		return new Promise<ResumeRequestPayload | null>((resolve) => {
			let settled = false;
			const finish = (val: ResumeRequestPayload | null) => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				dc.removeEventListener('close', onClose);
				this.resumeReqResolver = null;
				resolve(val);
			};
			const onClose = () => finish(null);
			const timer = setTimeout(() => finish(null), NO_PROGRESS_WATCHDOG_MS);
			this.resumeReqResolver = finish;
			dc.addEventListener('close', onClose);
		});
	}

	private async validateResumeRequest(
		req: ResumeRequestPayload,
		files: SelectedFileItem[],
		chunkPayloadBytes: number,
		createSha256?: () => Promise<AsyncSha256Handle>
	): Promise<{
		completedSet: Set<number>;
		resumeFileId: number;
		resumeByteOffset: number;
		resumeChunkIndex: number;
		alreadyTransferredBytes: number;
	} | null> {
		const byId = new Map<number, SelectedFileItem>();
		for (const f of files) byId.set(f.fileId, f);

		const completedSet = new Set<number>();
		let alreadyTransferredBytes = 0;
		for (const id of req.completed_file_ids) {
			const item = byId.get(id);
			if (!item || completedSet.has(id)) return null;
			completedSet.add(id);
			alreadyTransferredBytes += item.size;
		}

		if (req.current_file_id === 0) {
			if (req.byte_offset !== 0 || req.expected_chunk_index !== 0) return null;
			return {
				completedSet,
				resumeFileId: 0,
				resumeByteOffset: 0,
				resumeChunkIndex: 0,
				alreadyTransferredBytes
			};
		}

		const activeFile = byId.get(req.current_file_id);
		if (!activeFile || completedSet.has(req.current_file_id)) return null;
		if (
			!Number.isSafeInteger(req.byte_offset) ||
			req.byte_offset < 0 ||
			req.byte_offset > activeFile.size
		) {
			return null;
		}
		// Enforce chunk-boundary alignment & exact offset <-> chunk index consistency
		if (req.byte_offset < activeFile.size && req.byte_offset % chunkPayloadBytes !== 0) {
			return null;
		}
		// An empty file still has one chunk, which the receiver may already have.
		const gotEmptyChunk = activeFile.size === 0 && req.expected_chunk_index === 1;
		if (!gotEmptyChunk && req.expected_chunk_index !== Math.ceil(req.byte_offset / chunkPayloadBytes)) {
			return null;
		}

		if (req.byte_offset > 0) {
			if (!createSha256 || !/^[0-9a-f]{64}$/i.test(req.prefix_sha256_hex)) {
				return null;
			}
			const expectedHex = await computeFilePrefixSha256(
				activeFile.file,
				req.byte_offset,
				createSha256,
				() => this.cancelled
			);
			if (expectedHex?.toLowerCase() !== req.prefix_sha256_hex.toLowerCase()) {
				return null;
			}
		}

		alreadyTransferredBytes += req.byte_offset;
		return {
			completedSet,
			resumeFileId: req.current_file_id,
			resumeByteOffset: req.byte_offset,
			resumeChunkIndex: req.expected_chunk_index,
			alreadyTransferredBytes
		};
	}

	private async readSourceBlock<T>(reader: { read(): Promise<T>; cancel(): Promise<void> }): Promise<T | null> {
		try {
			return await new Promise<T | null>((resolve, reject) => {
				this.interruptRead = (error) => {
					if (error) reject(error);
					else resolve(null);
					// A slow source must not also block cancellation.
					void reader.cancel().catch(() => {});
				};
				reader.read().then(resolve, reject);
			});
		} finally {
			this.interruptRead = undefined;
		}
	}

	private async waitIfPaused(): Promise<void> {
		while (this.paused && !this.cancelled) {
			await new Promise<void>((resolve) => this.resumeResolvers.push(resolve));
		}
	}

	private async waitForLaneBackpressure(
		lane: ActiveLane,
		highWater: number,
		lowWater: number
	): Promise<void> {
		if (this.cancelled || lane.closed || lane.dc.bufferedAmount <= highWater) return;
		lane.dc.bufferedAmountLowThreshold = lowWater;
		if (lane.dc.bufferedAmount <= lowWater) return;
		const primary = this.lanes.get(0)!;
		// The receiver cannot report file progress until the manifest is complete.
		const manifestWaitStart = this.currentSendingFileId === 0 ? performance.now() : 0;
		while (!this.cancelled && !lane.closed && lane.dc.bufferedAmount > lowWater) {
			if (this.receiverProgressTimedOut(performance.now(), manifestWaitStart)) {
				throw new Error('Transfer stalled (no progress for 45s).');
			}
			await this.waitForWake(primary.dc, 100);
		}
	}

	// Outstanding frames include locally queued frames. Avoid adding local
	// backlog or a full RTT to the observed end-to-end feedback time twice.
	private deliveryEstimate(lane: ActiveLane, outCount: number, wireBytes: number) {
		const route = this.laneRoute(lane);
		const base = Math.max(0.015, (lane.minRttMs ?? lane.rttMs ?? route.rttMs ?? 120) / 1000);
		const rate = Math.max(lane.recentAuthRateBps, lane.cleanPeakRateBps * 0.45,
			route.connectionType === 'Secure Relay' ? 256 * 1024 : 512 * 1024);
		if (this.isDirectCcLane(lane)) {
			// Earliest expected confirmation: each association drains at its own
			// SCTP window. Before a lane has a rate, assume an even share.
			const share = this.directCc.pacingRateBps() / Math.max(1, this.directLaneCount());
			const laneRate = Math.max(64 * 1024, lane.recentAuthRateBps > 0 ? lane.recentAuthRateBps : share);
			const queued = this.effectiveLaneBuffered(lane) + outCount * this.negotiatedPayloadBytes;
			return { score: queued / laneRate + base / 2, baseRttSec: base };
		}
		const ack = lane.ackP50Ms;
		const low = lane.ackP25Ms;
		const jitter = ack !== null && low !== null ? Math.max(0, (ack - low) / 1000)
			: Math.max(0, (lane.rttMs ?? base * 1000) / 1000 - base);
		const buffered = this.effectiveLaneBuffered(lane);
		if (this.laneUsesTcp(lane) && ack !== null && low !== null && lane.recentAuthRateBps > 0) {
			const service = Math.max(lane.recentAuthRateBps, lane.cleanPeakRateBps * 0.45);
			const queue = (buffered + wireBytes) / service;
			const outstanding = (outCount + 1) * wireBytes / service;
			const arrival = Math.max(base / 2 + queue, Math.max(low / 1000, outstanding) - base / 2);
			return { score: arrival + jitter, baseRttSec: base };
		}
		return {
			score: Math.max(buffered, outCount * this.negotiatedPayloadBytes) / rate + base / 2 + jitter,
			baseRttSec: base
		};
	}

	/**
	 * Pick the healthy open, non-draining, non-quarantined lane with lowest Expected Completion Time (ECT)
	 * that strictly admits `wireBytes` AND stays within its per-lane unconfirmed outstanding budget.
	 * When `isControlPlaneDedicated()` is true, L0 is strictly reserved for control frames.
	 */
	private selectReadyLane(
		highWater: number,
		_lowWater: number,
		allowSecondary = true,
		wireBytes = this.negotiatedPayloadBytes + FRAME_WIRE_OVERHEAD_BYTES,
		_enforcePacing = true,
		ignoreOutCap = false,
		relayPeers?: ActiveLane[]
	): ActiveLane | null {
		const dedicatedCtrl = allowSecondary && this.isControlPlaneDedicated();
		const now = performance.now();
		const reorderLeadNow =
			this.currentSendingFileId === this.receiverContiguousFileId
				? Math.max(0, this.currentSendingChunkIndex - this.receiverContiguousChunkIndex)
				: 0;
		const leadRatio =
			this.negotiatedMaxReorderChunks > 0
				? reorderLeadNow / this.negotiatedMaxReorderChunks
				: 0;

		const healthyCandidates: Array<{ lane: ActiveLane; score: number; baseRttSec: number; early: boolean }> = [];
		let bestSuspect: ActiveLane | null = null;
		let bestSuspectScore = Infinity;

		for (const lane of this.lanes.values()) {
			if (lane.closed || lane.draining || lane.health === 'quarantined' || lane.dc.readyState !== 'open') {
				continue;
			}
			if (lane.laneId === 0 && dedicatedCtrl) continue;
			if (this.deferFrontierOwner(lane, now)) continue;
			if (lane.laneId > 0 && (!allowSecondary || !this.manifestReady)) continue;

			// Allow only a warmed TCP sibling to prepare a frame slightly early.
			// It cannot head a batch, overtake rekey, or send before its deadline.
			const early = lane.laneId > 0 && now < lane.nextSendAllowedAt;
			if (early && (!relayPeers || !dedicatedCtrl || leadRatio >= 0.7 ||
				lane.nextSendAllowedAt - now > Math.min(4, 250 * wireBytes / lane.pacingRateBps) ||
				lane.health !== 'healthy' || lane.lastAuthBytes <= lane.initialAuthBytes ||
				!this.laneUsesTcp(lane) || lane.session.getTxDataSeq() >= REKEY_TRIGGER_SEQ ||
				lane.session.getTxControlSeq() >= REKEY_TRIGGER_SEQ)) continue;

			const outCnt = this.outstandingChunks.count(lane.laneId);
			if ((lane.relayWs || (!ignoreOutCap && lane.laneId > 0)) && outCnt >= this.getLaneOutstandingLimit(lane)) {
				continue;
			}

			const laneHw = lane.laneId > 0 ? lane.highWater : highWater;
			lane.dc.bufferedAmountLowThreshold = Math.max(0, laneHw - wireBytes);
			if (this.laneCanAdmitWire(lane, laneHw, wireBytes)) {
				const { score, baseRttSec } = this.deliveryEstimate(lane, outCnt, wireBytes);
				if (lane.health === 'healthy') {
					healthyCandidates.push({ lane, score, baseRttSec, early });
				} else if (score < bestSuspectScore) {
					bestSuspect = lane;
					bestSuspectScore = score;
				}
			}
		}

		if (healthyCandidates.length > 0) {
			healthyCandidates.sort((a, b) => Number(a.early) - Number(b.early) || a.score - b.score);
			const best = healthyCandidates[0];
			if (best.early) return bestSuspect;
			// Under elevated reorder pressure (>=70% lead), avoid assigning NEW work to a heavily skewed lane
			// if its delivery estimate exceeds the fastest sibling by > 1 base RTT (let it drain cleanly!).
			if (leadRatio >= 0.7 && healthyCandidates.length === 1 && !ignoreOutCap && (allowSecondary || !this.controlOnRelay)) {
				// Check if a faster healthy sibling exists (even if temporarily paced/busy) so we don't freeze lead!
				let bestActiveSiblingScore = Infinity;
				let medianBaseRttSec = best.baseRttSec;
				const rtts: number[] = [];
				for (const other of this.lanes.values()) {
					if (
						(other.laneId === 0 && !other.relayWs) ||
						other.laneId === best.lane.laneId ||
						other.closed ||
						other.draining ||
						other.health !== 'healthy' ||
						other.dc.readyState !== 'open'
					) {
						continue;
					}
					const { score: oScore, baseRttSec } = this.deliveryEstimate(
						other, this.outstandingChunks.count(other.laneId), wireBytes
					);
					rtts.push(baseRttSec);
					if (oScore < bestActiveSiblingScore) bestActiveSiblingScore = oScore;
				}
				if (rtts.length > 0) {
					rtts.sort((a, b) => a - b);
					medianBaseRttSec = rtts[Math.floor(rtts.length / 2)];
				}
				if (
					Number.isFinite(bestActiveSiblingScore) &&
					best.score > bestActiveSiblingScore + Math.max(0.18, medianBaseRttSec)
				) {
					return null;
				}
			}
			if (this.negotiatedPayloadBytes <= CHUNK_PAYLOAD_BYTES && relayPeers &&
				healthyCandidates.length > 1 && dedicatedCtrl && leadRatio < 0.7 &&
				!this.recoveryActive && !this.retryChunks.length &&
				this.receiverReorderBytes < this.negotiatedMaxReorderBytes / 4 &&
				best.lane.lastAuthBytes > best.lane.initialAuthBytes && this.laneUsesTcp(best.lane)) {
				// All lanes have buffer and outstanding room. Send the earliest
				// byte range on the best ready lane and skip high-skew siblings.
				for (let i = 1; i < healthyCandidates.length && relayPeers.length < 7; i++) {
					const { lane, score } = healthyCandidates[i];
					if (score > best.score + Math.max(0.18, best.baseRttSec)) continue;
					if (this.laneUsesTcp(lane) && lane.lastAuthBytes > lane.initialAuthBytes) relayPeers.push(lane);
				}
			}
			return best.lane;
		}
		return bestSuspect;
	}

	private computeSafeChunkPayloadBytes(pc: RTCPeerConnection): number {
		const maxMsg = pc.sctp?.maxMessageSize;
		if (maxMsg === 0) return CHUNK_PAYLOAD_BYTES;
		if (typeof maxMsg === 'number' && Number.isFinite(maxMsg) && maxMsg > 0) {
			const usable = Math.floor(maxMsg - FRAME_CRYPTO_OVERHEAD_BYTES);
			if (usable < 256) {
				throw new Error(`Negotiated SCTP maxMessageSize (${maxMsg} B) is too small for encrypted framing.`);
			}
			return Math.min(CHUNK_PAYLOAD_BYTES, usable);
		}
		return CHUNK_PAYLOAD_BYTES;
	}

	private async maybeRekeyLane(
		lane: ActiveLane,
		highWater: number,
		lowWater: number
	): Promise<void> {
		if (
			lane.session.getTxDataSeq() >= REKEY_TRIGGER_SEQ ||
			lane.session.getTxControlSeq() >= REKEY_TRIGGER_SEQ
		) {
			await this.waitForLaneBackpressure(lane, highWater, lowWater);
			if (this.cancelled || lane.closed || lane.dc.readyState !== 'open') return;
			const rekeyWire = await lane.session.sealRekeyAndRatchet();
			if (this.cancelled || lane.closed || lane.dc.readyState !== 'open') return;
			if (lane.laneId > 0) this.laneSend(lane, rekeyWire);
			else lane.dc.send(rekeyWire as unknown as ArrayBufferView<ArrayBuffer>);
		}
	}

	private async waitForManifestReady(primaryDc: RTCDataChannel): Promise<void> {
		const since = performance.now();
		while (!this.manifestReady && !this.cancelled) {
			if (primaryDc.readyState !== 'open') {
				throw new Error('Primary DataChannel closed while waiting for receiver readiness.');
			}
			if (this.receiverProgressTimedOut(performance.now(), since)) {
				throw new Error('The receiver is not ready to save files (no answer for 45s).');
			}
			await this.waitForWake(primaryDc, 100);
		}
	}

	/** Wait briefly for the first prewarmed bulk lane (L1..LN) to open so L0 stays pure control from chunk 0. */
	private async waitForFirstBulkLane(primaryDc: RTCDataChannel, timeoutMs = 3_000): Promise<void> {
		if (!this.dedicatedControlLane || !this.manifestReady || this.getActiveBulkLaneCount() > 0) {
			return;
		}
		const deadline = performance.now() + timeoutMs;
		while (
			!this.cancelled &&
			this.getActiveBulkLaneCount() === 0 &&
			performance.now() < deadline
		) {
			if (primaryDc.readyState !== 'open') {
				throw new Error('Primary DataChannel closed while preparing bulk data lanes.');
			}
			const rem = Math.max(20, Math.min(100, deadline - performance.now()));
			await this.waitForWake(primaryDc, rem);
		}
	}

	async sendFiles(
		pc: RTCPeerConnection,
		dc: RTCDataChannel,
		session: AsyncTransferSession,
		files: SelectedFileItem[],
		onProgress: (t: TransferTelemetry) => void,
		options?: HostSendOptions
	): Promise<void> {
		if (this.cancelled) return;
		this.progressCb = onProgress;
		const totalBytes = files.reduce((acc, f) => acc + f.size, 0);
		this.currentTotalBytes = totalBytes;
		this.fileIds = new Set(files.map((f) => f.fileId));
		// Cancellation can race getStats, manifest delivery or resume negotiation.
		this.lastTelemetry = {
			state: 'idle', transferredBytes: 0, totalBytes, progressPercent: 0,
			currentSpeedBps: 0, averageSpeedBps: 0, etaSeconds: 0,
			currentFileName: '', filesCompleted: 0, totalFiles: files.length,
			connectionType: 'Connecting', postQuantumActive: true
		};
		this.dedicatedControlLane = Boolean(options?.dedicatedControlLane);
		this.onRequestLaneReplacement = options?.onRequestLaneReplacement;
		this.onPeerReady = options?.onPeerReady;
		this.controlDc = dc;
		this.controlSession = session;
		this.directCc = new DirectRateController();
		this.directNextSendAt = 0;
		this.directCcEnabled = false;
		this.directCcDecided = false;

		let controlPath = await readConnectionPath(pc);
		let cachedConn = controlPath.details;
		if (this.cancelled) return;
		this.currentCachedConn = cachedConn;
		if (cachedConn.connectionType === 'Local network' || cachedConn.connectionType === 'Direct P2P') {
			this.directCc.setPathRtt(cachedConn.rttMs);
			if (cachedConn.rttMs !== null) {
				this.directCcEnabled = cachedConn.rttMs <= DIRECT_RATE_MAX_RTT_MS;
				this.directCcDecided = true;
			}
		}
		let watermarks = this.controlOnRelay
			? { high: RELAY_WS_HIGH_WATER, low: RELAY_WS_HIGH_WATER / 2 }
			: getBackpressureWatermarks(cachedConn.connectionType);
		this.currentHighWater = watermarks.high;

		const initNow = performance.now();
		const onPrimaryLow = () => this.wakeAll();
		const primaryLane: ActiveLane = {
			laneId: 0,
			relayWs: this.controlOnRelay,
			pc,
			dc,
			session,
			closed: false,
			draining: false,
			health: 'healthy',
			openedAt: initNow,
			pathEpoch: 0, pathStartedAt: initNow, lastDiscardCounter: null, lastProbeAt: initNow,
			lastSentAt: 0,
			initialAuthBytes: 0,
			lastAuthBytes: 0,
			lastAuthProgressAt: initNow,
			probeAuthBytes: 0, probeAuthAt: initNow,
			recentAuthSamples: [{ t: initNow, bytes: 0 }],
			recentAuthRateBps: 0,
			cleanPeakRateBps: 0,
			rttMs: null,
			minRttMs: null,
			ackLatenciesMs: [],
			ackP25Ms: null,
			ackP50Ms: null,
			fullBufStrikes: 0,
			packetsDiscardedOnSend: 0,
			discardCeilingHw: this.controlOnRelay ? RELAY_WS_HIGH_WATER : RELAY_MAX_HIGH_WATER,
			pacingRateBps: this.controlOnRelay ? 0 : RELAY_TCP_INIT_PACING_BPS,
			nextSendAllowedAt: initNow,
			lastPacingAdjustAt: initNow,
			reservedWireBytes: 0,
			highWater: watermarks.high,
			lastHwUpAt: initNow,
			lastHwDownAt: initNow,
			quarantinedAt: 0,
			replacementRequested: false,
			detachListeners: () => {
				dc.removeEventListener('bufferedamountlow', onPrimaryLow);
			}
		};
		this.lanes.set(0, primaryLane);
		dc.addEventListener('bufferedamountlow', onPrimaryLow);

		let chunkPayloadBytes = this.computeSafeChunkPayloadBytes(pc);
		this.negotiatedPayloadBytes = chunkPayloadBytes;

		// Deliver a fresh resume ticket inside the PQ-encrypted channel
		if (options?.resumeTicket) {
			await this.sendResumeTicket(options.resumeTicket, options.roomId);
			if (this.cancelled) return;
		}

		// Optional verified resume negotiation (Spec §11.5: only after fresh PQ rekeying + SHA-256 prefix check)
		let resumePlan: {
			completedSet: Set<number>;
			resumeFileId: number;
			resumeByteOffset: number;
			resumeChunkIndex: number;
			alreadyTransferredBytes: number;
		} | null = null;

		if (options?.expectResumeRequest || options?.rejectResume) {
			const req = options.rejectResume ? null : await this.waitForResumeRequest(dc);
			if (this.cancelled) return;
			// Rejecting a checkpoint deletes the receiver's partial file. Silence only ends this attempt.
			if (!req && !options.rejectResume) throw new Error('No resume request received before disconnect or timeout.');
			if (req && (req.chunk_payload_bytes === undefined ||
				(req.chunk_payload_bytes === DIRECT_PAYLOAD_BYTES && this.canUseDirectFrames()))) {
				if (req.chunk_payload_bytes) chunkPayloadBytes = req.chunk_payload_bytes;
				resumePlan = await this.validateResumeRequest(
					req,
					files,
					chunkPayloadBytes,
					options.createSha256
				);
			}
			if (this.cancelled) return;
			// A smaller association may have arrived while the prefix was hashed.
			if (chunkPayloadBytes === DIRECT_PAYLOAD_BYTES && !this.canUseDirectFrames()) resumePlan = null;
			if (resumePlan && dc.readyState === 'open') {
				this.peerSupportsDirectFrames = req?.max_chunk_payload_bytes === DIRECT_PAYLOAD_BYTES;
				this.setPayloadBytes(chunkPayloadBytes);
				this.manifestReady = true;
				for (const cid of resumePlan.completedSet) this.completedFileAckSet.add(cid);
				const okPayload = new TextEncoder().encode(
					JSON.stringify({
						type: 'resume_accepted',
						current_file_id: resumePlan.resumeFileId,
						byte_offset: resumePlan.resumeByteOffset,
						expected_chunk_index: resumePlan.resumeChunkIndex
					})
				);
				const okWire = await session.sealFrame(FRAME_CONTROL, 0, 0n, 0, okPayload);
				if (this.cancelled) return;
				dc.send(okWire as unknown as ArrayBufferView<ArrayBuffer>);
			} else if (dc.readyState === 'open') {
				const rejPayload = new TextEncoder().encode(JSON.stringify({ type: 'resume_rejected' }));
				const rejWire = await session.sealFrame(FRAME_CONTROL, 0, 0n, 0, rejPayload);
				if (this.cancelled) return;
				dc.send(rejWire as unknown as ArrayBufferView<ArrayBuffer>);
			}
		}

		let earlyRelay = false;
		if (!resumePlan) {
			chunkPayloadBytes = this.computeSafeChunkPayloadBytes(pc);
			const manifestBytes = encodeManifest(files);
			let mOffset = 0;
			let mIdx = 0n;
			do {
				const end = Math.min(manifestBytes.byteLength, mOffset + chunkPayloadBytes);
				const slice = manifestBytes.subarray(mOffset, end);
				const isFinal = end >= manifestBytes.byteLength;
				await this.waitForLaneBackpressure(primaryLane, watermarks.high, watermarks.low);
				const sealedManifest = await session.sealFrame(
					FRAME_MANIFEST,
					0,
					mIdx,
					isFinal ? FLAG_FINAL_CHUNK : 0,
					slice
				);
				if (this.cancelled) return;
				dc.send(sealedManifest as unknown as ArrayBufferView<ArrayBuffer>);
				mOffset = end;
				mIdx += 1n;
			} while (mOffset < manifestBytes.byteLength);
			// The ticket, resume rejection and manifest may still be queued when the first files arrive.
			const firstBatch = Math.max(MAX_UNACKED_FRAMES, 1 + Math.ceil(SMALL_FILE_BYTES / chunkPayloadBytes));
			const fitsQueue = Number(mIdx) + 2 + firstBatch <= MAX_QUEUED_RECEIVER_FRAMES;
			const needsLimits = this.dedicatedControlLane || totalBytes >= DIRECT_FRAME_MIN_BYTES ||
				(totalBytes >= ADAPTIVE_STRIPE_MIN_BYTES && (this.controlOnRelay || !fitsQueue || files.some(f => f.size > SMALL_FILE_BYTES)));
			earlyRelay = this.controlOnRelay && fitsQueue && needsLimits &&
				!options?.expectResumeRequest && !options?.rejectResume;
			if (!earlyRelay && needsLimits) {
				await this.waitForManifestReady(dc);
			}
			if (this.cancelled) return;
		}

		if (this.dedicatedControlLane) {
			if (!this.controlOnRelay) await this.waitForFirstBulkLane(dc, 8_000);
			if (this.cancelled) return;
			this.startRttPings(options?.rttChannel);
		}

		if (!resumePlan?.resumeByteOffset && !resumePlan?.resumeChunkIndex &&
			this.shouldUseDirectFrames(cachedConn, totalBytes)) {
			chunkPayloadBytes = DIRECT_PAYLOAD_BYTES;
		}
		this.setPayloadBytes(chunkPayloadBytes);

		const startedAt = performance.now();
		this.progressBaselineAt = startedAt;
		const initialBytes = resumePlan ? resumePlan.alreadyTransferredBytes : 0;
		this.receiverConfirmedBytes = initialBytes;
		this.receiverAuthenticatedBytes = initialBytes;
		let queuedBytes = initialBytes;
		let filesCompleted = resumePlan ? resumePlan.completedSet.size : 0;
		const firstPendingFile = files.find((f) => !resumePlan?.completedSet.has(f.fileId)) ?? files[0];
		let activeFileName = firstPendingFile?.relativePath ?? '';
		const speedSamples: Array<{ t: number; bytes: number }> = [{ t: startedAt, bytes: initialBytes }];

		const emit = (t: TransferTelemetry) => {
			this.lastTelemetry = t;
			onProgress(t);
		};

		let lastStatsPoll = performance.now();
		let lastDiscardPoll = performance.now();
		let statsPollInFlight = false;
		let lastHwUpTs = startedAt;
		let lastHwDownTs = startedAt;
		const maybeRefreshConnType = (now: number) => {
			if (!statsPollInFlight && now - lastStatsPoll >= STATS_POLL_INTERVAL_MS) {
				statsPollInFlight = true;
				lastStatsPoll = now;
				void readConnectionPath(pc)
					.then((path) => {
						if (this.lanes.get(0) !== primaryLane) return;
						if (path.pairId !== controlPath.pairId) {
							this.controlRttSamples.length = 0;
							this.remoteRelayProtocol = null;
						}
						controlPath = path;
						const cd = path.details;
						cachedConn = cd;
						this.currentCachedConn = cd;
						this.sampleControlRtt(cd);
					})
					.finally(() => {
						statsPollInFlight = false;
					});
			}
			// One in-flight poll per PC so a slow report never blocks its siblings.
			if (now - lastDiscardPoll >= LANE_DISCARD_POLL_INTERVAL_MS) {
				lastDiscardPoll = now;
				for (const lane of this.lanes.values()) {
					if (lane.laneId > 0) void this.refreshLanePath(lane);
				}
			}
		};

		let groupedFrames = 0;
		let relayGroups = 0;
		const recentRates: number[] = [];
		let lastRateAt = startedAt;
		let maxConfirmedRate = 0;
		const emitLiveTelemetry = () => {
			if (this.cancelled) return;
			const now = performance.now();
			maybeRefreshConnType(now);
			const buffered = this.totalBufferedBytes();
			// Prefer true receiver AEAD-authenticated bytes across all lanes (eliminates multi-lane reorder sawtooth!)
			const confirmedAuthBytes = Math.max(this.receiverAuthenticatedBytes, this.receiverConfirmedBytes);
			const hasReceiverFeedback = confirmedAuthBytes > initialBytes;
			// Bytes that only left this browser would show progress that then goes back.
			const displayBytes = hasReceiverFeedback ? Math.min(totalBytes, confirmedAuthBytes) : initialBytes;
			const windowMs =
				typeof cachedConn.rttMs === 'number' && cachedConn.rttMs >= 250
					? HIGH_RTT_SPEED_WINDOW_MS
					: SPEED_WINDOW_MS;
			speedSamples.push({ t: now, bytes: displayBytes });
			while (speedSamples.length > 2 && now - speedSamples[0].t > windowMs) {
				speedSamples.shift();
			}
			const oldest = speedSamples[0];
			const dtWindow = Math.max((now - oldest.t) / 1000, 0.25);
			const cur = this.paused ? 0 : Math.max(0, (displayBytes - oldest.bytes) / dtWindow);
			const avg = (displayBytes - initialBytes) / Math.max((now - startedAt) / 1000, 0.001);
			const eta = cur > 0 ? Math.max(0, (totalBytes - displayBytes) / cur) : 0;
			const transportLabel = this.resolveTransportLabel(cachedConn);
			this.currentTransportLabel = transportLabel;
			this.currentGoodputBps = hasReceiverFeedback ? cur : 0;
			this.currentEtaSeconds = eta;
			if (hasReceiverFeedback && now - startedAt >= windowMs) {
				maxConfirmedRate = Math.max(maxConfirmedRate, cur);
				if (now - lastRateAt >= 5_000) {
					recentRates.push(Math.round(cur / 1024));
					if (recentRates.length > 12) recentRates.shift();
					lastRateAt = now;
				}
			}

			// Per-lane + global BDP-adaptive watermark ramp (capped at 192 KiB on TURN TCP/TLS to prevent dcSCTP 1-MTU trap!)
			if (!this.paused) {
				const confirmedRate = hasReceiverFeedback ? cur : 0;
				const activeDataCount = Math.max(1, this.getActiveLaneCount());
				const tcpTurn = this.isTcpTurnRoute(cachedConn);
				const targetMarks = this.controlOnRelay ? watermarks : getBackpressureWatermarks(
					cachedConn.connectionType,
					confirmedRate,
					cachedConn.rttMs,
					activeDataCount,
					tcpTurn
				);
				const reorderHealthy =
					this.negotiatedMaxReorderBytes <= 0 ||
					this.receiverReorderBytes < this.negotiatedMaxReorderBytes * 0.4;
				const leadHealthy =
					this.currentSendingFileId !== this.receiverContiguousFileId ||
					this.currentSendingChunkIndex - this.receiverContiguousChunkIndex <
						this.negotiatedMaxReorderChunks * 0.5;
				if (targetMarks.high > watermarks.high) {
					if (reorderHealthy && leadHealthy && now - lastHwUpTs >= 1_500) {
						const nextHigh = Math.min(targetMarks.high, watermarks.high + 64 * 1024);
						watermarks = { high: nextHigh, low: Math.floor(nextHigh / 2) };
						lastHwUpTs = now;
					}
				} else if (targetMarks.high < watermarks.high && now - lastHwDownTs >= 1_000) {
					const nextHigh = Math.max(targetMarks.high, watermarks.high - 64 * 1024);
					watermarks = { high: nextHigh, low: Math.floor(nextHigh / 2) };
					lastHwDownTs = now;
				}
				this.currentHighWater = watermarks.high;
				primaryLane.highWater = watermarks.high;

				const appLimitedNow =
					this.recoveryActive ||
					this.fileTransitionActive ||
					this.paused ||
					this.currentBlockedBy === 'reorder' ||
					this.currentBlockedBy === 'credit';
				const pressure = relayPressure({
					creditRatio: this.flowCreditBytes / this.negotiatedMaxCreditBytes,
					reorderRatio: this.receiverReorderBytes / this.negotiatedMaxReorderBytes,
					leadRatio: this.currentSendingFileId === this.receiverContiguousFileId
						? Math.max(0, this.currentSendingChunkIndex - this.receiverContiguousChunkIndex) / this.negotiatedMaxReorderChunks : 0,
					creditBlocked: this.currentBlockedBy === 'credit',
					reorderBlocked: this.currentBlockedBy === 'reorder',
					recoveryActive: this.recoveryActive,
					retryQueueLength: this.retryChunks.length,
					appLimited: appLimitedNow
				});
				const shouldDecayCleanPeak = !appLimitedNow && now - this.lastCleanPeakDecayAt >= 1_000;
				if (shouldDecayCleanPeak) {
					this.lastCleanPeakDecayAt = now;
				}
				// Compute median clean delivery rate across proven healthy siblings (informs fresh TCP lane ramp!)
				const siblingRates: number[] = [];
				for (const sLane of this.lanes.values()) {
					if (
						sLane.laneId > 0 &&
						!sLane.closed &&
						!sLane.draining &&
						sLane.health === 'healthy' && this.laneUsesTcp(sLane) &&
						sLane.lastAuthBytes > sLane.initialAuthBytes &&
						sLane.recentAuthRateBps >= 128 * 1024
					) {
						siblingRates.push(sLane.recentAuthRateBps);
					}
				}
				siblingRates.sort((a, b) => a - b);
				const siblingMedianRate =
					siblingRates.length > 0 ? siblingRates[Math.floor(siblingRates.length / 2)] : 0;

				this.syncDirectLanes();
				for (const lane of this.lanes.values()) {
					if (lane.laneId === 0 || lane.closed || lane.draining || lane.health !== 'healthy') continue;
					if (this.isDirectCcLane(lane) || lane.relayWs) continue;
					const route = this.laneRoute(lane);
					const tcpTurn = this.laneUsesTcp(lane);
					const isDirectConn = route.connectionType === 'Local network' || route.connectionType === 'Direct P2P';
					// Immediately honor route cap & closed-loop discard ceiling on ALL routes
					const routeCap = tcpTurn
						? RELAY_TCP_MAX_HIGH_WATER
						: isDirectConn
							? DIRECT_MAX_HIGH_WATER
							: typeof route.rttMs === 'number' && route.rttMs >= 120
								? 256 * 1024
								: RELAY_MAX_HIGH_WATER;
					const maxAllowedHw = Math.min(routeCap, lane.discardCeilingHw);
					if (lane.highWater > maxAllowedHw) {
						lane.highWater = maxAllowedHw;
					}
					// Only ramp a bulk lane above cold-start once THIS incarnation has confirmed real delivery!
					const hasDelivered = lane.lastAuthBytes > lane.initialAuthBytes;
					if (!hasDelivered) continue;

					// Update & universally age cleanPeakRateBps (~5.5s half-life across ALL routes, including Direct P2P!)
					if (!appLimitedNow && lane.recentAuthRateBps > 0) {
						if (lane.recentAuthRateBps > lane.cleanPeakRateBps) {
							lane.cleanPeakRateBps = lane.recentAuthRateBps;
						} else if (shouldDecayCleanPeak && lane.cleanPeakRateBps > lane.recentAuthRateBps) {
							lane.cleanPeakRateBps = Math.max(
								lane.recentAuthRateBps,
								Math.round(lane.cleanPeakRateBps * 0.88)
							);
						}
					}

					const laneRttMs = lane.rttMs ?? route.rttMs ?? (isDirectConn ? 90 : 215);
					const laneRttSec = Math.max(0.02, Math.min(1.5, laneRttMs / 1000));
					const effectiveLaneRate = Math.max(lane.recentAuthRateBps, lane.cleanPeakRateBps * 0.75);
					const rawTarget =
						effectiveLaneRate > 0
							? getBackpressureWatermarks(
									route.connectionType,
									effectiveLaneRate,
									laneRttMs,
									1,
									tcpTurn
								).high
							: getBackpressureWatermarks(route.connectionType, 0, null, 1, tcpTurn).high;
					// Dynamic queue-residence ceiling on Direct P2P & TURN UDP (keeps buffer <= ~2.2 RTTs
					// so a degraded 100K/s UDP lane or 750K/s Direct lane NEVER holds 1-3.8 seconds of stale queue!)
					let queueBoundHw = maxAllowedHw;
					if (tcpTurn && lane.highWater <= SLOW_RELAY_QUEUE_BYTES &&
						(lane.ackLatenciesMs.length < RELAY_QUEUE_ACK_SAMPLES || lane.recentAuthRateBps <= 0)) {
						// The first ACK alone must not expand a seeded two-frame queue.
						queueBoundHw = lane.highWater;
					} else if (tcpTurn && lane.recentAuthRateBps > 0 &&
						lane.ackLatenciesMs.length >= RELAY_QUEUE_ACK_SAMPLES) {
						queueBoundHw = tcpQueueCeiling(
							lane.recentAuthRateBps, lane.minRttMs ?? laneRttMs, lane.cleanPeakRateBps, lane.highWater
						);
					} else if (!tcpTurn && lane.recentAuthRateBps > 0) {
						const minQueueHw = isDirectConn ? DIRECT_COLD_HIGH_WATER : RELAY_MIN_HIGH_WATER;
						const targetQueueSec = Math.max(0.2, laneRttSec * 2.2);
						const rawQHw =
							Math.ceil((Math.max(lane.recentAuthRateBps, 128 * 1024) * targetQueueSec) / (32 * 1024)) *
							(32 * 1024);
						queueBoundHw = Math.max(minQueueHw, Math.min(maxAllowedHw, rawQHw));
					}
					// Two queued large messages per busy association leave room for
					// other lanes to make progress on the same path.
					if (activeDataCount >= 3 && isDirectConn && this.negotiatedPayloadBytes === DIRECT_PAYLOAD_BYTES &&
						(lane.minRttMs ?? 0) > SHORT_DIRECT_RTT_MS) {
						queueBoundHw = Math.min(queueBoundHw, DIRECT_COLD_HIGH_WATER);
					}
					const laneTarget = Math.min(rawTarget, maxAllowedHw, queueBoundHw);
					const stepUp = tcpTurn ? 16 * 1024 : isDirectConn ? 128 * 1024 : 64 * 1024;
					const stepDown = isDirectConn ? 96 * 1024 : 32 * 1024;
					const upIntervalMs = isDirectConn ? 1_000 : tcpTurn ? 750 : 1_200;
					if (laneTarget > lane.highWater && reorderHealthy && now - lane.lastHwUpAt >= upIntervalMs) {
						lane.highWater = Math.min(laneTarget, lane.highWater + stepUp);
						lane.lastHwUpAt = now;
					} else if (laneTarget < lane.highWater && !appLimitedNow && now - lane.lastHwDownAt >= 1_000) {
						lane.highWater = Math.max(laneTarget, lane.highWater - stepDown);
						lane.lastHwDownAt = now;
					}

					// Feedback-controlled pacing across ALL bulk lanes:
					// - TURN TCP/TLS: proven zero-discard RTT-scaled BBR + sibling-informed ramp
					// - Direct P2P & TURN UDP: pressure-controlled BBR (`pressure = max(Q/R0, max(0, R/R0 - 1))`)
					//   that ramps smoothly up to 64 MiB/s on fast Direct paths WITHOUT burst-dropping UDP sockets,
					//   and matches constrained TURN UDP rates without holding a stale 800K floor!
					if (tcpTurn) {
						lane.relayWindow = updateRelayWindow(lane.relayWindow, {
							now, pressure, payloadBytes: chunkPayloadBytes,
							baseFrames: this.getLaneOutstandingLimit(lane, true),
							baseRttMs: this.baseRttMs(lane), rttMs: laneRttMs,
							ackP25Ms: lane.ackP25Ms, ackP50Ms: lane.ackP50Ms,
							ackCount: lane.ackLatenciesMs.length,
							lastAuthProgressAt: lane.lastAuthProgressAt,
							rateBps: lane.recentAuthRateBps,
							outstanding: this.outstandingChunks.count(lane.laneId),
							bufferRatio: this.effectiveLaneBuffered(lane) / lane.highWater,
							dropped: Boolean(lane.discardPending)
						});
						lane.discardPending = false;
						this.adjustTcpPacing(lane, now, laneRttMs, siblingMedianRate, appLimitedNow, reorderHealthy && pressure === 'clear');
					} else {
						const baseRttMs = lane.minRttMs ?? laneRttMs;
						const r0Sec = Math.max(0.02, Math.min(1.0, baseRttMs / 1000));
						const paceIntervalMs = isDirectConn
							? Math.max(300, Math.min(700, Math.round(baseRttMs * 4)))
							: Math.max(600, Math.min(1_200, Math.round(baseRttMs * 4)));
						if (now - lane.lastPacingAdjustAt >= paceIntervalMs) {
							const minPace = isDirectConn ? DIRECT_MIN_PACING_BPS : RELAY_UDP_MIN_PACING_BPS;
							const maxPace = isDirectConn ? DIRECT_MAX_PACING_BPS : RELAY_UDP_MAX_PACING_BPS;
							const g = lane.recentAuthRateBps;
							const effBufNow = this.effectiveLaneBuffered(lane);
							const qSec = g > 0 ? effBufNow / g : 0;
							const rttInflation = Math.max(0, laneRttSec / r0Sec - 1);
							const pressure = Math.max(qSec / r0Sec, rttInflation);
							const gain =
								pressure < 0.5
									? isDirectConn
										? 1.32
										: 1.22
									: pressure < 1.0
										? 1.08
										: 1.0;

							if (!appLimitedNow && g > 0) {
								if (pressure >= 1.0 && effBufNow >= lane.highWater * 0.7) {
									lane.fullBufStrikes += 1;
									if (lane.fullBufStrikes >= 2) {
										lane.fullBufStrikes = 0;
										const targetDown = Math.max(
											minPace,
											Math.round(Math.max(g * 0.95, lane.pacingRateBps * 0.85))
										);
										lane.pacingRateBps = Math.min(maxPace, targetDown);
										lane.lastPacingAdjustAt = now;
									}
								} else if (
									!isDirectConn &&
									pressure >= 0.65 &&
									effBufNow >= lane.highWater * 0.45 &&
									g < lane.pacingRateBps * 0.65
								) {
									lane.fullBufStrikes = 0;
									const targetGentle = Math.max(
										minPace,
										Math.round(Math.max(g * 1.25, lane.pacingRateBps * 0.88))
									);
									lane.pacingRateBps = Math.min(maxPace, targetGentle);
									lane.lastPacingAdjustAt = now;
								} else {
									lane.fullBufStrikes = 0;
									if (reorderHealthy && effBufNow < lane.highWater * 0.75) {
										const refRate = Math.max(g, lane.cleanPeakRateBps * 0.85);
										const ceiling = Math.max(minPace, Math.round(refRate * gain));
										const stepRate = Math.round(lane.pacingRateBps * (isDirectConn ? 1.32 : 1.2));
										const nextPace = Math.max(minPace, Math.min(maxPace, Math.min(stepRate, ceiling)));
										if (nextPace > lane.pacingRateBps) {
											lane.pacingRateBps = nextPace;
										}
										lane.lastPacingAdjustAt = now;
									}
								}
							}
						}
					}
				}
			}

			const reorderLead =
				this.currentSendingFileId === this.receiverContiguousFileId
					? Math.max(0, this.currentSendingChunkIndex - this.receiverContiguousChunkIndex)
					: 0;
			const dedicatedCtrl = this.isControlPlaneDedicated();
			const laneBufs = Array.from(this.lanes.values())
				.filter((l) => !l.closed)
				.map((l) => {
					if (l.laneId === 0 && dedicatedCtrl) {
						return `L0:${Math.round(l.dc.bufferedAmount / 1024)}K(ctrl,${l.pc.iceConnectionState})`;
					}
					const tag = l.draining
						? 'drain'
						: l.health === 'quarantined'
							? 'QUAR'
							: l.health === 'suspect'
								? 'susp'
								: 'ok';
					const outCnt = this.outstandingChunks.count(l.laneId);
					const outCap = this.getLaneOutstandingLimit(l);
					const rateK = Math.round(l.recentAuthRateBps / 1024);
					const paceTag = l.pacingRateBps > 0 ? `,p=${Math.round(l.pacingRateBps / 1024)}K` : '';
					const rttTag =
						typeof l.rttMs === 'number' && l.rttMs > 0
							? l.minRttMs !== null && l.rttMs > l.minRttMs * 1.3
								? `,${l.minRttMs}/${l.rttMs}ms`
								: `,${l.rttMs}ms`
							: '';
					const ackTag =
						l.ackP25Ms !== null && l.ackP50Ms !== null ? `,ack=${l.ackP25Ms}/${l.ackP50Ms}ms` : '';
					const qMs =
						l.recentAuthRateBps > 0 && l.dc.bufferedAmount > 0
							? `,q=${Math.round((l.dc.bufferedAmount / l.recentAuthRateBps) * 1000)}ms`
							: '';
					const stunTag = l.stunAvgMs !== undefined ? `,stun=${Math.round(l.stunAvgMs)}ms#${l.stunSamples ?? 0}` : '';
					const pathTag = l.relayWs ? ',path=ws-relay' : stunTag + (l.path ? `,path=${this.laneUsesTcp(l) ? 'tcp-turn' :
						l.path.details.connectionType === 'Secure Relay' ? 'turn' : 'direct'}#${l.pathEpoch}` : '');
					const startWin = this.relayStartWindow(l);
					const windowTag = startWin !== null && outCap === startWin ? ',win=start'
						: l.relayWindow && outCap < l.relayWindow.limit && l.ackLatenciesMs.length >= 4
						? ',win=delay' : l.highWater <= SLOW_RELAY_QUEUE_BYTES && l.ackLatenciesMs.length < RELAY_QUEUE_ACK_SAMPLES
						? ',win=seed' : l.relayWindow ? `,win=${l.relayWindow.reason}` : '';
					const discTag = l.packetsDiscardedOnSend > 0 ? `,disc=${l.packetsDiscardedOnSend}` : '';
					return `L${l.laneId}:${Math.round(l.dc.bufferedAmount / 1024)}K/${Math.round(l.highWater / 1024)}K(out=${outCnt}/${outCap},${tag},${rateK}K/s${paceTag}${rttTag}${ackTag}${qMs}${discTag}${windowTag}${pathTag})`;
				})
				.join(', ');
			let oldestMissingTag = '';
			if (this.outstandingChunks.size > 0) {
				let oldestRec: OutstandingChunkRecord | null = null;
				for (const rec of this.outstandingChunks.values()) {
					if (!oldestRec || rec.lastSentAt < oldestRec.lastSentAt) {
						oldestRec = rec;
					}
				}
				if (oldestRec) {
					oldestMissingTag = ` · miss=L${oldestRec.lastLaneId}:${Math.round(Math.max(0, now - oldestRec.lastSentAt))}ms`;
				}
			}
			const sctpMax = pc.sctp?.maxMessageSize ? `${Math.round(pc.sctp.maxMessageSize / 1024)}K` : 'def';
			const timerMode = isTimerWorkerActive() ? 'worker' : 'main';
			const vis = typeof document !== 'undefined' ? document.visibilityState : 'na';
			const hostDiag =
				`blk=${this.currentBlockedBy}(${this.lastWaitSummary}%) · bufWait=${this.lastBufferShare}% · credit=${Math.round(this.flowCreditBytes / 1024)}K/${Math.round(this.negotiatedMaxCreditBytes / 1024)}K · hw=${Math.round(watermarks.high / 1024)}K · lead=${reorderLead}/${this.negotiatedMaxReorderChunks} · reorder=${Math.round(this.receiverReorderBytes / 1024)}K/${Math.round(this.negotiatedMaxReorderBytes / 1024)}K · disk=${Math.round(this.receiverDiskPendingBytes / 1024)}K · out=${this.outstandingChunks.size}${oldestMissingTag} · retry=${this.retryChunks.length} · rescue=${this.holRescueCount} · frontier=${this.frontierRetries} · totDisc=${this.cumulativeDiscards} · ctrlRx=${this.ctrlFramesReceived} · grouped=${groupedFrames}/${relayGroups} · relayRecycled=${this.relayRecycles}\n` +
				`bytes: queued=${(queuedBytes / 1048576).toFixed(2)}M · auth=${(this.receiverAuthenticatedBytes / 1048576).toFixed(2)}M · contig=${(this.receiverConfirmedBytes / 1048576).toFixed(2)}M · sctpMax=${sctpMax} · chunk=${chunkPayloadBytes} · timer=${timerMode} · vis=${vis}\n` +
				`${this.directCcSummary()}\n` +
				`rateKiB/s: max=${Math.round(maxConfirmedRate / 1024)} · ctrlFloor=${Math.round(this.controlRttFloorMs)}ms · samples(~5s)=[${recentRates.join(',')}]\n` +
				`lanes: [${laneBufs}]`;
			emit({
				state: this.paused ? 'paused' : 'transferring',
				transferredBytes: displayBytes,
				totalBytes,
				progressPercent: totalBytes > 0 ? Math.min(100, (displayBytes / totalBytes) * 100) : 100,
				currentSpeedBps: cur,
				averageSpeedBps: avg,
				etaSeconds: eta,
				currentFileName: activeFileName,
				filesCompleted,
				totalFiles: files.length,
				...shownRoute(cachedConn.connectionType, transportLabel, this.usedRelayWs),
				rttMs: cachedConn.rttMs,
				activeLanes: this.getActiveLaneCount(),
				senderBufferedBytes: buffered,
				receiverBacklogBytes: this.receiverReorderBytes,
				flowCreditBytes: this.flowCreditBytes,
				diagDetail: hostDiag,
				postQuantumActive: true
			});
		};

		emit({
			state: this.paused ? 'paused' : 'transferring',
			transferredBytes: initialBytes,
			totalBytes,
			progressPercent: totalBytes > 0 ? Math.min(100, (initialBytes / totalBytes) * 100) : 0,
			currentSpeedBps: 0,
			averageSpeedBps: 0,
			etaSeconds: 0,
			currentFileName: activeFileName,
			filesCompleted,
			totalFiles: files.length,
			...shownRoute(cachedConn.connectionType, this.resolveTransportLabel(cachedConn), this.usedRelayWs),
			rttMs: cachedConn.rttMs,
			activeLanes: this.getActiveLaneCount(),
			senderBufferedBytes: 0,
			receiverBacklogBytes: 0,
			flowCreditBytes: this.flowCreditBytes,
			postQuantumActive: true
		});

		// A pending read cannot reach the scheduler's delivery watchdog. Use
		// the existing tick, with one interrupt per read and no per-frame timers.
		const telemetryTimer = unthrottledSetInterval(() => {
			if (this.interruptRead && this.receiverProgressTimedOut(performance.now())) {
				this.interruptRead(new Error('File read stalled (no progress for 45s).'));
			}
			emitLiveTelemetry();
		}, TELEMETRY_INTERVAL_MS);
		let transferCompleted = false;
		try {
			const relayPeers: ActiveLane[] = [];
			// Even at 64 KiB, the cold relay window fits mobile credit alongside a queued manifest.
			const availableCredit = () => earlyRelay && !this.manifestReady
				? 64 * chunkPayloadBytes - queuedBytes : this.flowCreditBytes;
			const waitForSchedulerCapacity = async (
				fileId: number,
				chunkIdx: number,
				payloadLen: number,
				preferredLane: ActiveLane | null,
				allowBulk: boolean,
				enforceMultiLaneOrder: boolean
			): Promise<ActiveLane> => {
				const singleWireBytes = payloadLen + FRAME_WIRE_OVERHEAD_BYTES;
				relayPeers.length = 0;
				while (!this.cancelled) {
					if (this.paused) {
						await this.waitIfPaused();
						if (this.cancelled) throw new Error('Transfer cancelled.');
					}
					if (dc.readyState !== 'open') {
						throw new Error('Primary DataChannel closed during transfer.');
					}

					const nowMs = performance.now();
					if (this.receiverProgressTimedOut(nowMs)) {
						throw new Error('Transfer stalled (no progress for 45s).');
					}
					const activeCount = this.manifestReady ? this.getActiveLaneCount() : 1;
					const trackOrder =
						activeCount > 1 ||
						enforceMultiLaneOrder ||
						this.outstandingChunks.size > 0 ||
						this.isControlPlaneDedicated();
					const reorderLead =
						trackOrder && this.receiverContiguousFileId === fileId
							? Math.max(0, chunkIdx - this.receiverContiguousChunkIndex)
							: 0;

					// Health thresholds span seconds. Keep full scans out of the per-frame path.
					if (nowMs >= this.nextHealthCheckAt) {
						this.nextHealthCheckAt = nowMs + 50;
						this.evaluateLaneHealthAndRecovery(nowMs, fileId, reorderLead, false);
					}

					const tcpTurnNow = this.isTcpTurnRoute(cachedConn);
					if (this.retryChunks.length > 0) {
						const retryHw = Math.max(watermarks.high, tcpTurnNow ? RELAY_TCP_INIT_HIGH_WATER : 256 * 1024);
						const retryLane = this.selectReadyLane(
							retryHw,
							Math.floor(retryHw / 2),
							true,
							singleWireBytes,
							true,
							true
						);
						if (retryLane) {
							const sentRetry = await this.drainRetriesOnLane(
								retryLane,
								retryHw,
								Math.floor(retryHw / 2)
							);
							if (sentRetry) continue;
						}
					}

					const hasCredit = availableCredit() >= payloadLen;
					const withinReorder = !trackOrder || reorderLead < this.negotiatedMaxReorderChunks;
					const allowSecondary = allowBulk && this.manifestReady;
					const dedicatedCtrl = allowSecondary && this.isControlPlaneDedicated();
					const leadRatioNow =
						this.negotiatedMaxReorderChunks > 0
							? reorderLead / this.negotiatedMaxReorderChunks
							: 0;

					let lane: ActiveLane | null = null;
					// Under high reorder lead (>=70%), always let skew-aware selectReadyLane() pick the lowest-ECT lane
					if (
						preferredLane &&
						leadRatioNow < 0.7 &&
						!preferredLane.closed &&
						!preferredLane.draining &&
						preferredLane.health === 'healthy' &&
						!this.deferFrontierOwner(preferredLane, nowMs) &&
						preferredLane.dc.readyState === 'open' &&
						!(preferredLane.laneId === 0 && dedicatedCtrl) &&
						(preferredLane.laneId === 0 || allowSecondary) &&
						(preferredLane.laneId === 0 || nowMs >= preferredLane.nextSendAllowedAt) &&
						((preferredLane.laneId === 0 && !preferredLane.relayWs) ||
							this.outstandingChunks.count(preferredLane.laneId) <
								this.getLaneOutstandingLimit(preferredLane)) &&
						this.laneCanAdmitWire(
							preferredLane,
							preferredLane.laneId > 0 ? preferredLane.highWater : watermarks.high,
							singleWireBytes
						)
					) {
						lane = preferredLane;
					} else {
						lane = this.selectReadyLane(
							watermarks.high,
							watermarks.low,
							allowSecondary,
							singleWireBytes,
							true,
							false,
							hasCredit && withinReorder ? relayPeers : undefined
						);
					}

					if (hasCredit && withinReorder && lane) {
						this.recordBlockedSample(nowMs, 'none');
						return lane;
					}
					// Granular block classification: distinguish intentional pacing ('pace'),
					// outstanding-window cap ('outstanding'), and actual DataChannel buffer saturation ('buffer')!
					let waitMs = hasCredit && withinReorder && !lane ? 20 : 100;
					let bufferFraction = 0;
					let transportReason: 'pace' | 'buffer' | 'outstanding' = 'buffer';
					if (hasCredit && withinReorder && !lane) {
						let earliestPace = Infinity;
						let eligible = 0;
						let full = 0;
						let anyOutBlocked = false;
						for (const cand of this.lanes.values()) {
							if (
								(cand.laneId > 0 || cand.relayWs) &&
								!cand.closed &&
								!cand.draining &&
								cand.health === 'healthy' &&
								cand.dc.readyState === 'open'
							) {
								const canBuf = this.laneCanAdmitWire(cand, cand.highWater, singleWireBytes);
								eligible++;
								if (!canBuf) full++;
								const outOk =
									this.outstandingChunks.count(cand.laneId) < this.getLaneOutstandingLimit(cand);
								if (canBuf && outOk && cand.nextSendAllowedAt > nowMs) {
									earliestPace = Math.min(earliestPace, cand.nextSendAllowedAt - nowMs);
								} else if (canBuf && !outOk) {
									anyOutBlocked = true;
								}
							}
						}
						bufferFraction = eligible ? full / eligible : 0;
						if (Number.isFinite(earliestPace)) {
							transportReason = 'pace';
							waitMs = Math.max(1, Math.min(25, Math.ceil(earliestPace)));
						} else if (anyOutBlocked) {
							transportReason = 'outstanding';
						}
					}
					const nextBlocked = this.paused
						? 'paused'
						: !withinReorder
							? 'reorder'
							: !hasCredit
								? 'credit'
								: transportReason;
					this.recordBlockedSample(nowMs, nextBlocked, this.paused ? 0 : bufferFraction);
					// The receiver, not the path, limits this interval.
					if (nextBlocked === 'credit' || nextBlocked === 'reorder' || nextBlocked === 'paused') {
						this.directCc.markAppLimited(this.directInflightBytes());
					}
					await this.waitForWake(dc, waitMs);
				}
				throw new Error('Transfer cancelled.');
			};

			let orderedRun = false;
			const sendBatchOnLane = async (
				lane: ActiveLane,
				batch: Array<{
					fileId: number;
					chunkIndex: number;
					bytes: Uint8Array;
					isFinal: boolean;
				}>
			): Promise<boolean> => {
				if (batch.length === 0) return true;
				const batchBytes = batch.reduce((s, b) => s + b.bytes.byteLength, 0);
				const batchWireBytes = batch.reduce(
					(s, b) => s + b.bytes.byteLength + FRAME_WIRE_OVERHEAD_BYTES,
					0
				);
				this.flowCreditBytes = Math.max(0, this.flowCreditBytes - batchBytes);
				lane.reservedWireBytes += batchWireBytes;
				let wires: Uint8Array[];
				try {
					await this.maybeRekeyLane(lane, lane.highWater, Math.floor(lane.highWater / 2));
					wires = this.cancelled || lane.closed || lane.dc.readyState !== 'open' ? []
						: batch.length === 1
							? [
									await lane.session.sealFrame(
										FRAME_FILE_CHUNK,
										batch[0].fileId,
										BigInt(batch[0].chunkIndex),
										batch[0].isFinal ? FLAG_FINAL_CHUNK : 0,
										batch[0].bytes
									)
								]
							: await lane.session.sealFrameBatch(
									batch.map((b) => ({
										frameType: FRAME_FILE_CHUNK,
										fileId: b.fileId,
										chunkIndex: BigInt(b.chunkIndex),
										flags: b.isFinal ? FLAG_FINAL_CHUNK : 0,
										plaintext: b.bytes
									}))
								);
					// Hold both credit and the local wire reservation until actual
					// dispatch. Other lanes in the same job send independently.
					while (!this.cancelled && !lane.closed && lane.laneId > 0) {
						if (this.paused) {
							await this.waitIfPaused();
							continue;
						}
						const left = lane.nextSendAllowedAt - performance.now();
						if (left <= 0) break;
						await this.waitForWake(dc, Math.ceil(left));
					}
				} catch (err) {
					// Refund logical credit & wire reservation if sealing throws
					this.flowCreditBytes += batchBytes;
					lane.reservedWireBytes = Math.max(0, lane.reservedWireBytes - batchWireBytes);
					throw err;
				}
				lane.reservedWireBytes = Math.max(0, lane.reservedWireBytes - batchWireBytes);

				if (this.cancelled) return false;
				if (lane.closed || lane.dc.readyState !== 'open') {
					if (lane.laneId === 0 && lane.relayWs) throw new Error('Primary DataChannel closed during transfer.');
					// Lane closed mid-encrypt -> record in outstandingChunks & requeue cleanly (credit already reserved!)
					const now = performance.now();
					for (const b of batch) {
						const copy = new Uint8Array(b.bytes.byteLength);
						copy.set(b.bytes);
						const key = `${b.fileId}:${b.chunkIndex}`;
						this.outstandingChunks.set(key, {
							key,
							fileId: b.fileId,
							chunkIndex: b.chunkIndex,
							bytes: copy,
							isFinal: b.isFinal,
							firstSentAt: now,
							lastSentAt: now,
							lastLaneId: -1,
							attempts: 1
						});
						this.queueRetryChunk({
							fileId: b.fileId,
							chunkIndex: b.chunkIndex,
							bytes: copy,
							isFinal: b.isFinal
						});
					}
					return false;
				}

				const trackOutstanding = !orderedRun &&
					(lane.laneId > 0 || this.getActiveLaneCount() > 1 || this.dedicatedControlLane);
				const sendNow = performance.now();
				lane.lastSentAt = sendNow;
				const directLane = this.isDirectCcLane(lane);
				let directInflight = directLane ? this.directInflightBytes() : 0;
				// Unified feedback-controlled wire pacing across ALL bulk lanes (Direct P2P, TURN UDP, TURN TCP/TLS)!
				this.advanceLanePacing(lane, batchWireBytes, sendNow);
				for (let i = 0; i < batch.length; i++) {
					const b = batch[i];
					let stamp: DirectSendStamp | undefined;
					if (trackOutstanding && this.outstandingChunks.size < 2048) {
						stamp = directLane ? this.directCc.onSend(sendNow, directInflight) : undefined;
						directInflight += b.bytes.byteLength;
						const copy = new Uint8Array(b.bytes.byteLength);
						copy.set(b.bytes);
						const key = `${b.fileId}:${b.chunkIndex}`;
						this.outstandingChunks.set(key, {
							key,
							fileId: b.fileId,
							chunkIndex: b.chunkIndex,
							bytes: copy,
							isFinal: b.isFinal,
							firstSentAt: sendNow,
							lastSentAt: sendNow,
							lastLaneId: lane.laneId,
							attempts: 1,
							stamp
						});
					}
					this.laneSend(lane, wires[i], trackOutstanding ? this.outstandingChunks.get(`${b.fileId}:${b.chunkIndex}`) : undefined);
				}
				return true;
			};

			const unackedFiles: { fileId: number; frames: number; size: number }[] = [];
			let lastFileSize = 0;
			let unackedFrames = 0;
			for (const [index, item] of files.entries()) {
				if (this.cancelled) break;
				if (resumePlan?.completedSet.has(item.fileId)) {
					continue;
				}
				this.fileTransitionActive = false;
				activeFileName = item.relativePath;
				lastFileSize = item.size;
				const isResumedFile = resumePlan !== null && resumePlan.resumeFileId === item.fileId;
				const startOffset = isResumedFile && resumePlan ? resumePlan.resumeByteOffset : 0;
				let chunkIndex = isResumedFile && resumePlan ? resumePlan.resumeChunkIndex : 0;
				let bytesRemaining = Math.max(0, item.size - startOffset);
				// A resumed file with a tiny tail can still take minutes to close.
				const frames = 1 + Math.max(1, Math.ceil(item.size / chunkPayloadBytes));
				// A late relay_limits can share the control queue with file ACKs.
				const budget = MAX_UNACKED_FRAMES - Number(this.dedicatedControlLane && !this.relayLimitsApplied);
				// Fit two files in the ACK window without tying the folder to one slow SCTP association.
				const orderedLimit = Math.min((Math.floor(budget / 2) - 1) * chunkPayloadBytes,
					this.controlOnRelay ? Infinity :
					this.hasRelayLane() || (cachedConn.rttMs ?? 0) > SHORT_DIRECT_RTT_MS ? SMALL_FILE_BYTES : 1024 * 1024);
				orderedRun = this.dedicatedControlLane && item.size <= orderedLimit &&
					(orderedRun || files[index + 1]?.size <= orderedLimit);
				// A bulk lane could overtake the last FileComplete on L0.
				while (unackedFiles.length && (unackedFrames + frames > budget ||
					(this.dedicatedControlLane && !orderedRun))) {
					const oldest = unackedFiles.shift()!;
					await this.waitForFileCompleteAck(dc, oldest.fileId, watermarks.high, watermarks.low, oldest.size);
					unackedFrames -= oldest.frames;
				}
				if (this.cancelled) break;
				this.receiverContiguousFileId = item.fileId;
				this.receiverContiguousChunkIndex = chunkIndex;
				this.currentSendingFileId = item.fileId;
				this.currentSendingChunkIndex = chunkIndex;
				let usedMultiLaneOnFile = false;
				let currentBlockLane: ActiveLane | null = null;
				let blockRemaining = 0;

				if (startOffset < item.size || (item.size === 0 && !isResumedFile)) {
					const sourceBlob = startOffset > 0 ? item.file.slice(startOffset) : item.file;
					const reader = (this.usedRelayWs || this.isTcpTurnRoute(cachedConn) || (cachedConn.rttMs ?? 0) > LOSSY_DIRECT_RTT_MS) &&
						sourceBlob.size >= 4 * 1024 * 1024 &&
						typeof sourceBlob.arrayBuffer === 'function' && typeof sourceBlob.slice === 'function'
						? relayFileReader(sourceBlob, chunkPayloadBytes)
						: sourceBlob.stream().getReader();
					let pendingBuf = new Uint8Array(0);
					let pendingOffset = 0;

					while (!this.cancelled) {
						await this.waitIfPaused();
						if (this.cancelled) break;

						const block = await this.readSourceBlock(reader);
						if (!block || this.cancelled) break;
						const { done, value } = block;
						if (value && value.byteLength > 0) {
							const rem = pendingBuf.byteLength - pendingOffset;
							if (rem === 0) {
								pendingBuf = value;
								pendingOffset = 0;
							} else {
								const merged = new Uint8Array(rem + value.byteLength);
								merged.set(pendingBuf.subarray(pendingOffset), 0);
								merged.set(value, rem);
								pendingBuf = merged;
								pendingOffset = 0;
							}
						}

						while (pendingBuf.byteLength - pendingOffset >= chunkPayloadBytes) {
							if (this.cancelled) break;
							if (blockRemaining <= 0) currentBlockLane = null;
							const chosen = await waitForSchedulerCapacity(
								item.fileId,
								chunkIndex,
								chunkPayloadBytes,
								currentBlockLane,
								!orderedRun,
								usedMultiLaneOnFile
							);

							const route = this.laneRoute(chosen);
							const wsBatch = chosen.relayWs
								? RELAY_WS_BATCH_FRAMES / (chunkPayloadBytes === DIRECT_PAYLOAD_BYTES ? DIRECT_FRAME_SCALE : 1) : 0;
							const relay = !wsBatch && route.connectionType === 'Secure Relay';
							const highRttDirect = route.connectionType === 'Direct P2P' && (route.rttMs ?? 0) >= 40;
							if (blockRemaining <= 0 || chosen !== currentBlockLane || relay) {
								const stripe = highRttDirect ? 4 : STRIPE_BLOCK_CHUNKS;
								blockRemaining = wsBatch || (relay ? 1 : chunkPayloadBytes === DIRECT_PAYLOAD_BYTES ? stripe / DIRECT_FRAME_SCALE : stripe);
							}
							// Strict wire-size admission: NEVER overshoot the chosen lane's own highWater!
							const laneHw = chosen.laneId > 0 ? chosen.highWater : watermarks.high;
							const wirePerChunk = chunkPayloadBytes + FRAME_WIRE_OVERHEAD_BYTES;
							const effBuf = this.effectiveLaneBuffered(chosen);
							const bufRoomChunks =
								effBuf === 0
									? Math.max(1, Math.floor(laneHw / wirePerChunk))
									: Math.floor(Math.max(0, laneHw - effBuf) / wirePerChunk);
							if (bufRoomChunks <= 0) {
								currentBlockLane = null;
								continue;
							}

							const trackOrder =
								this.getActiveLaneCount() > 1 ||
								usedMultiLaneOnFile ||
								this.outstandingChunks.size > 0 ||
								this.isControlPlaneDedicated();
							const reorderRoom = !trackOrder
								? wsBatch || CRYPTO_BATCH_CHUNKS
								: Math.max(
										1,
										this.negotiatedMaxReorderChunks -
											(chunkIndex - this.receiverContiguousChunkIndex)
									);
							const creditChunks = Math.max(1, Math.floor(availableCredit() / chunkPayloadBytes));
							const availChunks = Math.floor((pendingBuf.byteLength - pendingOffset) / chunkPayloadBytes);
							// On Secure Relay (TURN TCP/TLS & TURN UDP) OR any cold bulk lane (before first confirmed delivery),
							// emit 1 frame per send step; on warmed WAN Direct P2P (>=40ms RTT) cap at 2 frames.
							const isChosenCold = chosen.laneId > 0 && chosen.lastAuthBytes <= chosen.initialAuthBytes;
							const outRoomChunks =
								chosen.laneId > 0 || chosen.relayWs
									? Math.max(
											1,
											this.getLaneOutstandingLimit(chosen) -
												this.outstandingChunks.count(chosen.laneId)
										)
									: CRYPTO_BATCH_CHUNKS;
							const batchCap = wsBatch ? wsBatch
								: relay || isChosenCold
									? 1
									: highRttDirect
										? chosen.pacingRateBps >= 4 * 1024 * 1024
											? 2
											: 1
										: this.ctrlFramesReceived > 0
											? this.directBatchLimit(chosen)
											: 2;
							const groupSize = Math.min(1 + relayPeers.length, reorderRoom, creditChunks, availChunks);
							const maxBatch = groupSize > 1 ? groupSize : Math.min(
								batchCap,
								bufRoomChunks,
								outRoomChunks,
								blockRemaining,
								reorderRoom,
								creditChunks,
								availChunks
							);

							const batch: Array<{
								fileId: number;
								chunkIndex: number;
								bytes: Uint8Array;
								isFinal: boolean;
							}> = [];
							for (let i = 0; i < maxBatch; i++) {
								const slice = pendingBuf.subarray(pendingOffset, pendingOffset + chunkPayloadBytes);
								pendingOffset += chunkPayloadBytes;
								bytesRemaining = Math.max(0, bytesRemaining - slice.byteLength);
								const isFinal = bytesRemaining === 0;
								batch.push({
									fileId: item.fileId,
									chunkIndex,
									bytes: slice,
									isFinal
								});
								chunkIndex += 1;
								this.currentSendingChunkIndex = chunkIndex;
								queuedBytes += slice.byteLength;
							}

							if (groupSize > 1) {
								// Reserve one frame per independent session before the first await.
								// The worker can seal them in one message. Wait for every reservation
								// to settle, even if a sibling fails, before reusing sessions or EOF.
								const sends = batch.map((frame, i) =>
									sendBatchOnLane(i === 0 ? chosen : relayPeers[i - 1], [frame]));
								const results = await Promise.allSettled(sends);
								for (const result of results) {
									if (result.status === 'rejected') throw result.reason;
								}
								groupedFrames += groupSize;
								relayGroups++;
								usedMultiLaneOnFile = true;
								currentBlockLane = null;
								blockRemaining = 0;
								continue;
							}
							const ok = await sendBatchOnLane(chosen, batch);
							if (ok && chosen.laneId > 0) usedMultiLaneOnFile = true;
							currentBlockLane = ok ? chosen : null;
							blockRemaining = ok ? Math.max(0, blockRemaining - batch.length) : 0;
						}

						if (done) {
							const tail = pendingBuf.subarray(pendingOffset);
							const isEmptyFile = tail.byteLength === 0 && chunkIndex === 0 && startOffset === 0;
							if (tail.byteLength > 0 || isEmptyFile) {
								const chosen = isEmptyFile
									? primaryLane
									: await waitForSchedulerCapacity(
											item.fileId,
											chunkIndex,
											Math.max(1, tail.byteLength),
											currentBlockLane,
											!orderedRun,
											usedMultiLaneOnFile
										);
								const ok = await sendBatchOnLane(chosen, [
									{
										fileId: item.fileId,
										chunkIndex,
										bytes: tail,
										isFinal: true
									}
								]);
								if (ok && chosen.laneId > 0) usedMultiLaneOnFile = true;
								queuedBytes += tail.byteLength;
							}
							break;
						}
					}
				}

				if (!this.cancelled) {
					this.fileTransitionActive = true;
					this.directCc.markAppLimited(this.directInflightBytes());
					while (this.retryChunks.length > 0 && !this.cancelled) {
						if (this.paused) {
							await this.waitIfPaused();
							continue;
						}
						const now = performance.now();
						if (this.receiverProgressTimedOut(now)) {
							throw new Error('Transfer stalled (no progress for 45s).');
						}
						if (now >= this.nextHealthCheckAt) {
							this.nextHealthCheckAt = now + 50;
							this.evaluateLaneHealthAndRecovery(now, item.fileId, 0, true);
						}
						const retryHw = Math.max(watermarks.high, 256 * 1024);
						const retryLane = this.selectReadyLane(
							retryHw,
							Math.floor(retryHw / 2),
							true,
							this.negotiatedPayloadBytes + FRAME_WIRE_OVERHEAD_BYTES,
							cachedConn.connectionType === 'Secure Relay',
							true
						);
						if (retryLane) {
							await this.drainRetriesOnLane(retryLane, retryHw, Math.floor(retryHw / 2));
						} else {
							await this.waitForWake(dc, 50);
						}
					}
					if (this.cancelled) break;
					// Send lightweight FileComplete control marker on dedicated control lane L0
					await this.maybeRekeyLane(primaryLane, watermarks.high, watermarks.low);
					await this.waitForLaneBackpressure(primaryLane, watermarks.high, watermarks.low);
					const doneWire = await session.sealFrame(
						FRAME_FILE_COMPLETE,
						item.fileId,
						0n,
						0,
						new Uint8Array(0)
					);
					dc.send(doneWire as unknown as ArrayBufferView<ArrayBuffer>);
					if (usedMultiLaneOnFile || this.outstandingChunks.size > 0 ||
						(!orderedRun && (this.getActiveLaneCount() > 1 || this.isControlPlaneDedicated()))) {
						await this.waitForFileCompleteAck(dc, item.fileId, watermarks.high, watermarks.low, item.size);
					} else {
						unackedFiles.push({ fileId: item.fileId, frames, size: item.size });
						unackedFrames += frames;
					}
					this.fileTransitionActive = false;
					filesCompleted += 1;
				}
			}

			if (!this.cancelled) {
				this.fileTransitionActive = true;
				await this.waitForTransferAck(dc, files.length, totalBytes, lastFileSize);
				transferCompleted = true;
			}
		} finally {
			this.fileTransitionActive = false;
			this.stopRttPings();
			unthrottledClearInterval(telemetryTimer);
			for (const lane of this.lanes.values()) {
				lane.detachListeners?.();
			}
			this.lanes.clear();
			this.outstandingChunks.clear();
		}

		// cancel() has already published the last live counters and the stop
		// reason. Never replace them with bytes merely drained by the sender.
		if (!transferCompleted && this.cancelled) return;
		const connDetails = await detectConnectionDetails(pc);
		const elapsed = Math.max((performance.now() - startedAt) / 1000, 0.001);
		emit({
			state: 'completed',
			transferredBytes: totalBytes,
			totalBytes,
			progressPercent: 100,
			currentSpeedBps: 0,
			averageSpeedBps: Math.max(0, totalBytes - initialBytes) / elapsed,
			etaSeconds: 0,
			currentFileName: '',
			filesCompleted,
			totalFiles: files.length,
			...shownRoute(connDetails.connectionType, this.resolveTransportLabel(connDetails), this.usedRelayWs),
			rttMs: connDetails.rttMs,
			activeLanes: this.getActiveLaneCount(),
			postQuantumActive: true,
			diagDetail: this.receiverDoneDiag ?? undefined
		});
	}
}

let warmedOpfs: Promise<FileSystemDirectoryHandle | null> | undefined;

export function warmOpfsSupport(): void {
	warmedOpfs = probeOpfsSupport();
	void warmedOpfs.catch(() => {});
}

async function probeOpfsSupport(): Promise<FileSystemDirectoryHandle | null> {
	if (typeof navigator === 'undefined' || !navigator.storage?.getDirectory) {
		return null;
	}
	try {
		const root = await navigator.storage.getDirectory();
		const probeName = `iced_probe_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
		const release = await holdTempFile(probeName);
		try {
			const fh = await root.getFileHandle(probeName, { create: true });
			if (typeof fh.createWritable !== 'function') return null;
			const w = await fh.createWritable();
			try {
				await w.close();
			} catch (err) {
				await w.abort().catch(() => {});
				throw err;
			}
		} finally {
			await root.removeEntry(probeName).catch(() => {});
			release();
		}
		return root;
	} catch (err) {
		if (isQuotaExceeded(err)) throw opfsQuotaError(err);
		// OPFS unavailable
	}
	return null;
}

/**
 * Streaming PQ-encrypted Receiver supporting:
 * - Parallel per-lane off-thread AEAD decryption (strict per-lane seq verification)
 * - Bounded in-order reassembly buffer (~2 MiB max) feeding contiguous bytes to WasmSha256 & OPFS/FSA
 * - Receiver-confirmed progress & credit heartbeats back to Host
 * - Clean suspend/resume checkpointing across mobile sleep
 */
export class ReceiverFileSaver {
	private manifest: FileManifest | null = null;
	private entryById = new Map<number, FileManifestEntry>();
	private manifestFragments: Uint8Array[] = [];
	private manifestAccumBytes = 0;
	private streamList: Uint8Array | null = null;
	private streamLengthBytes = 0;
	private expectedManifestChunkIndex = 0;
	private dirHandle: FileSystemDirectoryHandle | null = null;
	private opfsRoot: FileSystemDirectoryHandle | null = null;
	private opfsProbe?: Promise<boolean>;
	private currentOpfsName: string | null = null;
	private releaseOpfsFile: (() => void) | null = null;
	private exportedOpfsFiles = new Set<() => Promise<void>>();
	// The empty file that reserves a name in the chosen folder until close() fills it.
	/** The name in the chosen folder of every folder of this transfer. */
	private readonly folderNames = new Map<string, string>();
	private placeholder: { dir: FileSystemDirectoryHandle; file: FileSystemFileHandle; name: string } | null = null;
	private currentWriter: FileSystemWritableFileStream | null = null;
	private diskBatch: Uint8Array[] = [];
	private diskBatchBytes = 0;
	private memoryChunks: BlobPart[] = [];
	// Without OPFS the received file is a Blob. Building it from thousands of
	// 16 KiB parts at the end took 2.2 s on a phone, so seal the chunks into
	// 8 MiB Blobs while data arrives and join only those references at EOF.
	private memoryParts: Blob[] = [];
	private memoryChunkBytes = 0;
	private currentFileId = 0;
	private currentFileBytes = 0;
	private expectedChunkIndex = 0;
	private transferredBytes = 0;
	private authenticatedBytes = 0;
	private perLaneAuthenticatedBytes = new Map<number, number>();
	private completedFileIds = new Set<number>();

	// Multi-lane bounded reorder buffer (strictly byte-bounded to protect mobile RAM)
	private reorderMap = new Map<number, Uint8Array>();
	private reorderBytes = 0;
	private maxReorderBytes = MOBILE_MAX_REORDER_BYTES;
	private initialCreditBytes = MOBILE_FLOW_CREDIT_BYTES;
	private pendingFileCompleteId = 0;

	private creditAccumBytes = 0;
	private lastFeedbackAuthBytes = 0;
	private lastFeedbackAt = -Infinity;
	private feedbackDueAt = Infinity;
	private controlFeedbackTimer: UnthrottledTimerHandle | null = null;
	private controlSendQueue: Promise<void> = Promise.resolve();
	private activePrimaryDc: RTCDataChannel | null = null;
	private activePrimarySession: AsyncTransferSession | null = null;
	private startedAt = 0;
	private lastProgressAt = 0;
	private speedSamples: Array<{ t: number; bytes: number }> = [];
	private cachedConn: ConnectionDetails = {
		connectionType: 'Connecting',
		transportDetail: null,
		localRelayProtocol: null,
		rttMs: null
	};
	private lastStatsPoll = 0;
	private statsPollInFlight = false;
	private activeLaneCount = 1;
	private lastDiskFlushMs = 0;
	private maxDiskFlushMs = 0;
	/** Diagnostics: flush/verify/close/export milliseconds of the last closed file. */
	private finalizeSteps = '';
	private duplicateChunkCount = 0;
	private maxReceivedChunkIdx = 0;
	private creditFramesSent = 0;
	private pendingDecryptCount = 0;
	private queuedWireBytes = 0;
	private queuedFrameCount = 0;
	private bulkReceiptPending = false;

	// Per-lane decrypt queues run in parallel in Crypto Worker; sinkQueue serializes file/reorder state
	private laneDecryptQueues = new Map<number, Promise<void>>();
	private sinkQueue: Promise<void> = Promise.resolve();
	private queuedChunks = new Set<string>();
	private aborted = false;
	private suspending = false;
	private suspended = false;
	private fileHasher: AsyncSha256Handle | null = null;
	private createSha256?: () => Promise<AsyncSha256Handle>;
	private onResumeTicket?: (ticket: string, roomId: string | null) => void;
	private onResumeState?: (accepted: boolean, checkpoint: ResumeCheckpoint | null) => void;
	private onRelayOffer?: (offer: RelayOffer) => void;
	private onRenamed?: (original: string, saved: string) => void;
	private relayLimits = false;
	private relayRoute = false;
	useRelayRoute(): void {
		this.relayRoute = this.relayLimits = true;
		this.setWindow();
	}


	constructor(
		dirHandle: FileSystemDirectoryHandle | null,
		opts?: {
			createSha256?: () => Promise<AsyncSha256Handle>;
			onResumeTicket?: (ticket: string, roomId: string | null) => void;
			onResumeState?: (accepted: boolean, checkpoint: ResumeCheckpoint | null) => void;
			/** Join a bulk lane over the server's WebSocket relay (relayLane.ts). */
			onRelayOffer?: (offer: RelayOffer) => void;
			/** A file got another path in the chosen folder than the sender gave it. */
			onRenamed?: (original: string, saved: string) => void;
		}
	) {
		this.dirHandle = dirHandle;
		// The manifest awaits the same promise and reports any quota error.
		if (!dirHandle) void this.ensureOpfsSupport().catch(() => {});
		this.createSha256 = opts?.createSha256;
		this.onResumeTicket = opts?.onResumeTicket;
		this.onResumeState = opts?.onResumeState;
		this.onRelayOffer = opts?.onRelayOffer;
		this.onRenamed = opts?.onRenamed;
		this.setWindow();
	}

	private setWindow(): void {
		const isMobile = isMobileDevice();
		this.maxReorderBytes = this.relayRoute ? RELAY_MAX_REORDER_BYTES
			: isMobile ? MOBILE_MAX_REORDER_BYTES : DESKTOP_MAX_REORDER_BYTES;
		this.initialCreditBytes = this.relayRoute ? RELAY_FLOW_CREDIT_BYTES
			: isMobile ? MOBILE_FLOW_CREDIT_BYTES : DESKTOP_FLOW_CREDIT_BYTES;
	}

	private clearControlFeedbackTimer(): void {
		if (this.controlFeedbackTimer) {
			unthrottledClearTimeout(this.controlFeedbackTimer);
			this.controlFeedbackTimer = null;
		}
	}

	private tcpFeedback(): boolean {
		const route = this.cachedConn;
		return route.connectionType === 'Secure Relay' && (route.localRelayProtocol === 'tcp' ||
			route.localRelayProtocol === 'tls' || route.transportDetail === 'TURN TCP/TLS');
	}

	private scheduleControlFeedback(delayMs = this.tcpFeedback()
		? tcpFeedbackDelay(this.cachedConn.rttMs) : CONTROL_FEEDBACK_DELAY_MS): void {
		if (this.aborted || this.suspending || this.suspended) return;
		const due = performance.now() + delayMs;
		if (this.controlFeedbackTimer && this.feedbackDueAt <= due) return;
		this.clearControlFeedbackTimer();
		this.feedbackDueAt = due;
		this.controlFeedbackTimer = unthrottledSetTimeout(() => {
			this.controlFeedbackTimer = null;
			const dc = this.activePrimaryDc;
			const sess = this.activePrimarySession;
			if (!dc || !sess || dc.readyState !== 'open' || this.aborted || this.suspending || this.suspended) {
				return;
			}
			const grant = this.creditAccumBytes;
			this.creditAccumBytes = 0;
			void this.sendControlFeedback(dc, sess, grant > 0 ? 'credit' : 'progress', grant).catch(
				() => {
					// Restore unsent credit if control feedback could not be sent yet
					if (!this.aborted && !this.suspending && !this.suspended &&
						this.activePrimarySession === sess && this.activePrimaryDc === dc) {
						this.creditAccumBytes += grant;
					}
				}
			);
		}, delayMs);
	}

	setActiveLaneCount(count: number): void {
		this.activeLaneCount = Math.max(1, count);
	}

	/** Wait for any queued off-thread decryption on `laneId` to drain before freeing its WASM session. */
	async waitForLaneDecryptIdle(laneId: number): Promise<void> {
		const q = this.laneDecryptQueues.get(laneId);
		if (q) {
			await q.catch(() => {});
			if (this.laneDecryptQueues.get(laneId) === q) {
				this.laneDecryptQueues.delete(laneId);
			}
		}
	}

	fileCloseAllowanceMs(): number {
		return this.currentFileBytes === this.entryById.get(this.currentFileId)?.size
			? this.currentFileBytes / FILE_CLOSE_BYTES_PER_MS : 0;
	}

	isSuspended(): boolean {
		return this.suspended && !this.aborted;
	}

	async getResumeCheckpoint(): Promise<ResumeCheckpoint | null> {
		if (!this.manifest || this.aborted) return null;
		const completedAll =
			this.completedFileIds.size === this.manifest.entries.length &&
			this.transferredBytes === this.manifest.total_bytes;
		if (completedAll) return null;
		return {
			completedFileIds: Array.from(this.completedFileIds),
			currentFileId: this.currentFileId,
			byteOffset: this.currentFileBytes,
			expectedChunkIndex: this.expectedChunkIndex,
			prefixSha256Hex: this.fileHasher ? await this.fileHasher.snapshotHex() : '',
			transferredBytes: this.transferredBytes,
			totalBytes: this.manifest.total_bytes
		};
	}

	/**
	 * Safely suspend an interrupted transfer for reconnect & PQ-rekeyed resume:
	 * drains contiguous queued frames, discards any non-contiguous tail chunks, flushes diskBatch,
	 * and preserves the exact contiguous SHA-256 checkpoint.
	 */
	async suspendForReconnect(): Promise<ResumeCheckpoint | null> {
		if (this.aborted || !this.manifest) return null;
		if (this.suspending) return null;
		this.suspending = true;
		this.clearControlFeedbackTimer();
		this.activePrimaryDc = null;
		this.activePrimarySession = null;
		try {
			await Promise.all(Array.from(this.laneDecryptQueues.values())).catch(() => {});
			await this.sinkQueue.catch(() => {});
			await this.controlSendQueue.catch(() => {});
			if (this.aborted) return null;
			this.reorderMap.clear();
			this.reorderBytes = 0;
			this.creditAccumBytes = 0;
			this.authenticatedBytes = this.transferredBytes;
			this.lastFeedbackAuthBytes = this.authenticatedBytes;
			this.lastFeedbackAt = -Infinity;
			this.perLaneAuthenticatedBytes.clear();
			this.pendingFileCompleteId = 0;
			this.laneDecryptQueues.clear();
			this.queuedWireBytes = 0;
			this.queuedFrameCount = 0;
			await this.flushDiskBatch();
			const cp = await this.getResumeCheckpoint();
			if (!cp) return null;
			this.relayLimits = this.relayRoute = false;
			this.setWindow();
			this.suspended = true;
			return cp;
		} catch (err) {
			// A failed flush invalidates the prefix. Never resume from unwritten bytes.
			await this.abort();
			throw this.opfsRoot && isQuotaExceeded(err) ? opfsQuotaError(err) : err;
		} finally {
			this.suspending = false;
		}
	}

	/** Send an authenticated resume checkpoint request over a brand-new PQ-rekeyed DataChannel. */
	async sendResumeRequest(
		dc: RTCDataChannel,
		session: AsyncTransferSession
	): Promise<boolean> {
		const cp = await this.getResumeCheckpoint();
		if (!cp || dc.readyState !== 'open') return false;
		const payload = new TextEncoder().encode(
			JSON.stringify({
				type: 'resume_request',
				// A WebRTC checkpoint can already fill the negotiated SCTP message.
				max_chunk_payload_bytes: this.relayRoute && cp.byteOffset === 0 && cp.expectedChunkIndex === 0
					? DIRECT_PAYLOAD_BYTES : undefined,
				// A partial prefix contains only full frames. A final short frame
				// needs large geometry only if its index differs from legacy v1.
				chunk_payload_bytes: cp.byteOffset > cp.expectedChunkIndex * CHUNK_PAYLOAD_BYTES
					? DIRECT_PAYLOAD_BYTES : undefined,
				completed_file_ids: cp.completedFileIds,
				current_file_id: cp.currentFileId,
				byte_offset: cp.byteOffset,
				expected_chunk_index: cp.expectedChunkIndex,
				prefix_sha256_hex: cp.prefixSha256Hex,
				initial_credit_bytes: this.initialCreditBytes,
				max_reorder_bytes: this.maxReorderBytes
			})
		);
		const wire = await session.sealFrame(FRAME_CONTROL, 0, 0n, 0, payload);
		dc.send(wire as unknown as ArrayBufferView<ArrayBuffer>);
		return true;
	}

	async resetForFreshTransfer(): Promise<void> {
		await this.abortActiveWriter();
		this.manifest = null;
		this.entryById.clear();
		this.folderNames.clear();
		this.manifestFragments = [];
		this.manifestAccumBytes = 0;
		this.streamList = null;
		this.streamLengthBytes = 0;
		this.expectedManifestChunkIndex = 0;
		this.currentFileId = 0;
		this.currentFileBytes = 0;
		this.expectedChunkIndex = 0;
		this.transferredBytes = 0;
		this.authenticatedBytes = 0;
		this.lastFeedbackAuthBytes = 0;
		this.lastFeedbackAt = -Infinity;
		this.perLaneAuthenticatedBytes.clear();
		this.completedFileIds.clear();
		this.reorderMap.clear();
		this.reorderBytes = 0;
		this.pendingFileCompleteId = 0;
		this.creditAccumBytes = 0;
		this.speedSamples = [];
		this.lastProgressAt = 0;
		this.suspended = false;
		if (!this.aborted) this.onResumeState?.(false, null);
	}

	async abort(): Promise<void> {
		if (this.aborted) return;
		this.aborted = true;
		this.suspending = false;
		this.suspended = false;
		this.clearControlFeedbackTimer();
		this.activePrimaryDc = null;
		this.activePrimarySession = null;
		this.reorderMap.clear();
		this.reorderBytes = 0;
		this.queuedWireBytes = 0;
		this.queuedFrameCount = 0;
		await this.abortActiveWriter();
	}

	private maybeRefreshConnType(pc: RTCPeerConnection, now: number): void {
		if (!this.statsPollInFlight && now - this.lastStatsPoll >= STATS_POLL_INTERVAL_MS) {
			this.statsPollInFlight = true;
			this.lastStatsPoll = now;
			void detectConnectionDetails(pc)
				.then((cd) => {
					this.cachedConn = cd;
				})
				.finally(() => {
					this.statsPollInFlight = false;
				});
		}
	}

	private async flushDiskBatch(): Promise<void> {
		if (!this.currentWriter || this.diskBatchBytes === 0) return;
		const t0 = performance.now();
		let payload: Uint8Array;
		if (this.diskBatch.length === 1) {
			payload = this.diskBatch[0];
		} else {
			payload = new Uint8Array(this.diskBatchBytes);
			let off = 0;
			for (const chunk of this.diskBatch) {
				payload.set(chunk, off);
				off += chunk.byteLength;
			}
		}
		// Overlap 1 MiB coalesced OPFS/FSA disk write with Crypto Worker SHA-256 update (64x fewer Worker IPCs!)
		if (this.fileHasher) {
			await Promise.all([
				this.currentWriter.write(payload as unknown as BufferSource),
				this.fileHasher.update(payload)
			]);
		} else {
			await this.currentWriter.write(payload as unknown as BufferSource);
		}
		const dt = Math.round(performance.now() - t0);
		this.lastDiskFlushMs = dt;
		if (dt > this.maxDiskFlushMs) this.maxDiskFlushMs = dt;
		this.diskBatch = [];
		this.diskBatchBytes = 0;
	}

	/**
	 * Decrypt each lane strictly in arrival order (parallel across lanes in Crypto Worker!),
	 * then serialize reassembly & disk writes on `sinkQueue`.
	 * Enqueue consumes the RTC message. The worker may detach its ArrayBuffer.
	 */
	enqueueEncryptedFrame(
		pc: RTCPeerConnection,
		primaryDc: RTCDataChannel,
		laneSession: AsyncTransferSession,
		primarySession: AsyncTransferSession,
		wire: Uint8Array,
		validateManifestJson: (json: string) => Promise<void>,
		onManifest: (m: FileManifest) => void,
		onProgress: (t: TransferTelemetry) => void,
		laneId = 0
	): Promise<void> {
		if (this.aborted || this.suspending) {
			return Promise.resolve();
		}
		if (wire.byteLength > MAX_WIRE_FRAME_BYTES) {
			this.aborted = true;
			this.clearControlFeedbackTimer();
			void this.abortActiveWriter();
			return Promise.reject(
				new Error(`Incoming wire frame (${wire.byteLength} B) exceeds hard maximum (${MAX_WIRE_FRAME_BYTES} B).`)
			);
		}
		// One credit window, and one more that a sender may repeat while the disk is busy.
		const maxQueuedBytes = 2 * this.initialCreditBytes + QUEUED_WIRE_HEADROOM_BYTES;
		if (
			this.queuedFrameCount + 1 > MAX_QUEUED_RECEIVER_FRAMES ||
			this.queuedWireBytes + wire.byteLength > maxQueuedBytes
		) {
			this.aborted = true;
			this.clearControlFeedbackTimer();
			void this.abortActiveWriter();
			return Promise.reject(
				new Error(
					`Incoming encrypted frame queue exceeded memory budget (${this.queuedFrameCount + 1}/${MAX_QUEUED_RECEIVER_FRAMES} frames, ${this.queuedWireBytes + wire.byteLength}/${maxQueuedBytes} B) — transfer aborted.`
				)
			);
		}
		const reservedBytes = wire.byteLength;
		this.queuedFrameCount += 1;
		if (laneId > 0) this.bulkReceiptPending = true;
		this.queuedWireBytes += reservedBytes;
		let released = false;
		const releaseBudget = () => {
			if (released) return;
			released = true;
			this.queuedFrameCount = Math.max(0, this.queuedFrameCount - 1);
			if (!this.queuedFrameCount) this.bulkReceiptPending = false;
			this.queuedWireBytes = Math.max(0, this.queuedWireBytes - reservedBytes);
		};

		this.activePrimaryDc = primaryDc;
		this.activePrimarySession = primarySession;
		this.pendingDecryptCount += 1;

		let bypassDisk = false;
		const prevDecrypt = this.laneDecryptQueues.get(laneId) ?? Promise.resolve();
		const decryptJob = prevDecrypt.then(async () => {
			if (this.aborted || this.suspending) return null;
			try {
				const opened = await laneSession.openFrame(wire, { transferOwnership: true });
				if (this.relayRoute && laneId === 0 && opened.header.frame_type === FRAME_CONTROL) {
					// Replacement offers can expire behind a disk write. Resume decisions still need the sink in order.
					const { type } = JSON.parse(new TextDecoder().decode(opened.plaintext));
					bypassDisk = type === 'relay_offer' || type === 'resume_ticket' || type === 'keepalive';
				}
				return opened;
			} catch (err) {
				this.aborted = true;
				this.clearControlFeedbackTimer();
				await this.abortActiveWriter();
				throw err;
			}
		});
		this.laneDecryptQueues.set(laneId, decryptJob.then(() => {}, () => {}));

		const sinkJob = decryptJob.then(
			(opened) => {
				// Each replacement lane can repeat a full window while the first copy waits for disk.
				const key = opened?.header.frame_type === FRAME_FILE_CHUNK
					? `${opened.header.file_id}:${opened.header.chunk_index}` : null;
				if (key && this.queuedChunks.has(key)) {
					this.duplicateChunkCount += 1;
					this.pendingDecryptCount -= 1;
					releaseBudget();
					return;
				}
				if (key) this.queuedChunks.add(key);
				const handle = async () => {
					this.pendingDecryptCount = Math.max(0, this.pendingDecryptCount - 1);
					try {
						if (this.aborted || this.suspending || !opened) return;
						await this.handleOpenedFrame(
							pc,
							primaryDc,
							primarySession,
							opened.header,
							opened.plaintext,
							validateManifestJson,
							onManifest,
							onProgress,
							laneId
						);
					} catch (err) {
						await this.abort();
						throw this.opfsRoot && isQuotaExceeded(err) ? opfsQuotaError(err) : err;
					} finally {
						if (key) this.queuedChunks.delete(key);
						releaseBudget();
					}
				};
				if (bypassDisk) return handle();
				const next = this.sinkQueue.then(handle);
				this.sinkQueue = next.catch(() => {});
				return next;
			},
			(err) => {
				this.pendingDecryptCount = Math.max(0, this.pendingDecryptCount - 1);
				releaseBudget();
				throw err;
			}
		);
		return sinkJob;
	}

	private async checkOpfsSpace(requiredBytes: number): Promise<void> {
		if (!this.opfsRoot || requiredBytes <= 0) return;
		let available: number;
		try {
			if (!navigator.storage?.estimate) return;
			const { quota, usage } = await navigator.storage.estimate();
			if (quota == null || !Number.isFinite(quota) || quota < 0) return;
			if (usage == null || !Number.isFinite(usage) || usage < 0) return;
			available = Math.max(0, quota - usage);
		} catch {
			// Estimates are optional. Writes and close can still report a real quota failure.
			return;
		}
		if (requiredBytes > available) {
			const oldest = this.exportedOpfsFiles.values().next().value;
			if (oldest) {
				await oldest();
				return this.checkOpfsSpace(requiredBytes);
			}
			throw new Error(
				`Insufficient browser storage quota. A file needs ${requiredBytes.toLocaleString()} bytes, but only about ${available.toLocaleString()} bytes are available. ${OPFS_QUOTA_HELP}`
			);
		}
	}

	private ensureOpfsSupport(): Promise<boolean> {
		if (!this.opfsProbe) {
			this.opfsProbe = (warmedOpfs ?? probeOpfsSupport()).then(root => {
				this.opfsRoot = root;
				return root !== null;
			});
			warmedOpfs = undefined;
		}
		return this.opfsProbe;
	}

	private async abortActiveWriter(): Promise<void> {
		if (this.fileHasher) {
			await this.fileHasher.free().catch(() => {});
			this.fileHasher = null;
		}
		if (this.currentWriter) {
			try {
				await this.currentWriter.abort();
			} catch {
				// ignore
			}
			this.currentWriter = null;
		}
		if (this.currentOpfsName && this.opfsRoot) {
			const name = this.currentOpfsName;
			const release = this.releaseOpfsFile;
			this.currentOpfsName = null;
			this.releaseOpfsFile = null;
			await this.opfsRoot.removeEntry(name).catch(() => {});
			release?.();
		}
		await this.removePlaceholder();
		this.diskBatch = [];
		this.diskBatchBytes = 0;
		this.memoryChunks = [];
		this.memoryParts = [];
		this.memoryChunkBytes = 0;
	}

	private async removePlaceholder(): Promise<void> {
		if (!this.placeholder) return;
		const { dir, file, name } = this.placeholder;
		this.placeholder = null;
		try {
			// Another program may have written to it since. Only our empty file goes.
			if ((await file.getFile()).size === 0) await dir.removeEntry(name);
		} catch {
			// Already gone, or the folder is no longer writable.
		}
	}

	/** Raise the in-flight limits once a relay lane carries data (see RELAY_MAX_REORDER_BYTES). */
	async enableRelayLimits(primaryDc: RTCDataChannel, primarySession: AsyncTransferSession): Promise<void> {
		if (this.relayLimits || this.aborted) return;
		this.relayLimits = true;
		this.maxReorderBytes = Math.max(this.maxReorderBytes, RELAY_MAX_REORDER_BYTES);
		this.initialCreditBytes = Math.max(this.initialCreditBytes, RELAY_FLOW_CREDIT_BYTES);
		try {
			await this.sendPrimaryControlJson(primaryDc, primarySession, {
				type: 'relay_limits',
				initial_credit_bytes: this.initialCreditBytes,
				max_reorder_bytes: this.maxReorderBytes
			});
		} catch (err) {
			// Let the next relay lane announce them again.
			this.relayLimits = false;
			throw err;
		}
	}

	private sendPrimaryControlJson(
		primaryDc: RTCDataChannel,
		primarySession: AsyncTransferSession,
		body: Record<string, unknown>
	): Promise<void> {
		const job = this.controlSendQueue.then(async () => {
			if (this.aborted || primaryDc.readyState !== 'open') return;
			// Directional Receiver->Host control TX ratchet before Rust's 2^24 sequence cap (C-04)
			if (primarySession.getTxControlSeq() >= REKEY_TRIGGER_SEQ) {
				const rekeyWire = await primarySession.sealRekeyAndRatchet();
				if (!this.aborted && primaryDc.readyState === 'open') {
					primaryDc.send(rekeyWire as unknown as ArrayBufferView<ArrayBuffer>);
				}
			}
			const payload = new TextEncoder().encode(JSON.stringify(body));
			const ctrlWire = await primarySession.sealFrame(FRAME_CONTROL, 0, 0n, 0, payload);
			if (!this.aborted && primaryDc.readyState === 'open') {
				primaryDc.send(ctrlWire as unknown as ArrayBufferView<ArrayBuffer>);
			}
		});
		this.controlSendQueue = job.catch(() => {});
		return job;
	}

	/** The host answers at once. If nothing comes after this, the connection hangs. */
	askForSign(): void {
		if (!this.activePrimaryDc || !this.activePrimarySession) return;
		void this.sendPrimaryControlJson(this.activePrimaryDc, this.activePrimarySession, { type: 'ping' }).catch(() => {});
	}

	sendRelayReceipt(totals: Record<string, number>): void {
		const dc = this.activePrimaryDc;
		const session = this.activePrimarySession;
		// After the bulk ACK, ordered files can use every slot in the host control queue.
		if (!this.relayLimits || !this.bulkReceiptPending || !dc || !session) return;
		void this.sendPrimaryControlJson(dc, session, { type: 'rx_receipt', lane_rx_bytes: totals }).catch(() => {});
	}

	private async sendControlFeedback(
		primaryDc: RTCDataChannel,
		primarySession: AsyncTransferSession,
		type: 'credit' | 'progress',
		grantBytes: number
	): Promise<void> {
		this.lastFeedbackAuthBytes = this.authenticatedBytes;
		this.lastFeedbackAt = performance.now();
		this.creditFramesSent += 1;
		const maxAllowedReorderChunks = Math.max(
			MAX_REORDER_WINDOW_CHUNKS,
			Math.ceil(this.maxReorderBytes / CHUNK_PAYLOAD_BYTES)
		);
		const sack =
			this.currentFileId > 0 && this.reorderMap.size > 0
				? encodeReceivedBitmap(
						this.expectedChunkIndex,
						this.reorderMap,
						maxAllowedReorderChunks + 32
					)
				: null;
		const laneAuth: Record<string, number> = {};
		for (const [lid, bytes] of this.perLaneAuthenticatedBytes.entries()) {
			laneAuth[String(lid)] = bytes;
		}
		await this.sendPrimaryControlJson(primaryDc, primarySession, {
			type,
			bytes: grantBytes,
			received_total: this.transferredBytes,
			authenticated_total: this.authenticatedBytes,
			reorder_bytes: this.reorderBytes,
			disk_pending_bytes: this.diskBatchBytes,
			backlog_bytes: this.diskBatchBytes + this.reorderBytes,
			current_file_id: this.currentFileId,
			contiguous_chunk_index: this.expectedChunkIndex,
			...(sack ? { sack_base: sack.base, sack_bitmap: sack.bitmapB64 } : {}),
			lane_auth_bytes: laneAuth,
			relay_protocol: this.cachedConn.localRelayProtocol
		});
	}

	private async acceptManifest(
		full: Uint8Array, validateManifestJson: (json: string) => Promise<void>, pc?: RTCPeerConnection
	): Promise<FileManifest> {
		const json = new TextDecoder().decode(full);
		await validateManifestJson(json);
		this.manifest = JSON.parse(json) as FileManifest;
		this.entryById.clear();
		let largestFileBytes = 0;
		for (const e of this.manifest.entries) {
			this.entryById.set(e.file_id, e);
			largestFileBytes = Math.max(largestFileBytes, e.size);
		}
		const now = performance.now();
		this.startedAt = now;
		this.speedSamples = [{ t: now, bytes: 0 }];
		this.lastProgressAt = 0;
		if (pc) this.maybeRefreshConnType(pc, now + STATS_POLL_INTERVAL_MS);

		if (!this.dirHandle) {
			const hasOpfs = await this.ensureOpfsSupport();
			if (hasOpfs) {
				// Exported files expire independently. A folder needn't fit all at once.
				await this.checkOpfsSpace(largestFileBytes);
			} else {
				const isMobile = isMobileDevice();
				const limit = isMobile ? FALLBACK_MAX_BYTES_MOBILE : FALLBACK_MAX_BYTES_DESKTOP;
				if (this.manifest.total_bytes > limit) {
					throw new Error(
						`Transfer size (${Math.round(this.manifest.total_bytes / 1048576)} MiB) exceeds safe in-memory fallback limit (${Math.round(limit / 1048576)} MiB) for browsers without streaming disk write.`
					);
				}
			}
		}
		return this.manifest;
	}

	private async beginFile(entry: FileManifestEntry): Promise<void> {
		await this.openSink(entry);
		if (this.aborted) {
			// abort() ran while the file was being created and could not see it.
			await this.abortActiveWriter();
			return;
		}
		this.currentFileId = entry.file_id;
		this.currentFileBytes = 0;
		this.expectedChunkIndex = 0;
		this.reorderMap.clear();
		this.reorderBytes = 0;
	}

	private async finishFile(entry: FileManifestEntry): Promise<number> {
		const finalizeStart = performance.now();
		await this.closeSink(entry);
		const finalizeMs = Math.round(performance.now() - finalizeStart);
		this.currentFileId = 0;
		this.currentFileBytes = 0;
		this.expectedChunkIndex = 0;
		this.pendingFileCompleteId = 0;
		this.completedFileIds.add(entry.file_id);
		this.bulkReceiptPending = false;

		return finalizeMs;
	}

	get streamPosition(): number {
		return this.manifest ? 4 + this.manifestAccumBytes + this.transferredBytes : 0;
	}

	get streamSuspending(): boolean { return this.suspending; }
	get streamManifest(): FileManifest | null { return this.manifest; }
	get streamSaved(): number { return this.completedFileIds.size; }
	get streamBytes(): number { return this.transferredBytes; }

	acceptStream(
		bytes: Uint8Array, validateManifestJson: (json: string) => Promise<void>,
		onManifest: (m: FileManifest) => void, onSaved?: () => void
	): Promise<void> {
		this.sinkQueue = this.consumeStream(bytes, validateManifestJson, onManifest, onSaved).catch(async (err) => {
			await this.abort();
			throw this.opfsRoot && isQuotaExceeded(err) ? opfsQuotaError(err) : err;
		});
		return this.sinkQueue;
	}

	private async consumeStream(
		bytes: Uint8Array, validateManifestJson: (json: string) => Promise<void>,
		onManifest: (m: FileManifest) => void, onSaved?: () => void
	): Promise<void> {
		let offset = 0;
		if (this.suspended) {
			const entry = this.entryById.get(this.currentFileId);
			if (entry) await this.checkOpfsSpace(entry.size - this.currentFileBytes);
			this.suspended = false;
		}
		if (!this.manifest) {
			while (this.streamLengthBytes < 4) {
				if (offset === bytes.length) return;
				this.manifestAccumBytes = this.manifestAccumBytes * 256 + bytes[offset++];
				this.streamLengthBytes++;
			}
			const length = this.manifestAccumBytes;
			if (!length || length > MAX_MANIFEST_BYTES) throw new Error('Invalid manifest length.');
			const list = this.streamList ??= new Uint8Array(length);
			const used = this.streamLengthBytes - 4;
			const count = Math.min(length - used, bytes.length - offset);
			list.set(bytes.subarray(offset, offset + count), used);
			offset += count;
			this.streamLengthBytes += count;
			if (used + count < length) return;
			this.streamList = null;
			const manifest = await this.acceptManifest(list, validateManifestJson);
			if (!this.aborted) onManifest(manifest);
		}
		const { entries, total_bytes } = this.manifest!;
		if (bytes.length - offset > total_bytes - this.transferredBytes) {
			throw new Error('Stream exceeded declared manifest size.');
		}
		while (!this.aborted && this.streamSaved < entries.length) {
			const entry = entries[this.streamSaved];
			if (!this.currentFileId) {
				if (entry.size && offset === bytes.length) return;
				await this.beginFile(entry);
				if (this.aborted) return;
			}
			const count = Math.min(entry.size - this.currentFileBytes, bytes.length - offset);
			if (count) {
				await this.writeContiguousChunk(entry, count === bytes.length ? bytes : bytes.subarray(offset, offset + count));
				offset += count;
			}
			if (this.currentFileBytes < entry.size || this.aborted) return;
			await this.finishFile(entry);
			if (!this.aborted) onSaved?.();
		}
	}

	private async writeContiguousChunk(entry: FileManifestEntry, chunk: Uint8Array): Promise<void> {
		if (!this.manifest) return;
		if (this.currentFileBytes + chunk.byteLength > entry.size) {
			throw new Error(`File "${entry.relative_path}" exceeded declared manifest size.`);
		}
		if (this.transferredBytes + chunk.byteLength > this.manifest.total_bytes) {
			throw new Error('Transfer exceeded declared manifest total_bytes.');
		}
		if (this.currentWriter) {
			this.diskBatch.push(chunk);
			this.diskBatchBytes += chunk.byteLength;
			if (this.diskBatchBytes >= DISK_WRITE_COALESCE_BYTES) {
				await this.flushDiskBatch();
			}
		} else {
			if (this.fileHasher) {
				await this.fileHasher.update(chunk);
			}
			this.memoryChunks.push(chunk as unknown as BlobPart);
			this.memoryChunkBytes += chunk.byteLength;
			if (this.memoryChunkBytes >= MEMORY_BLOB_PART_BYTES) {
				this.memoryParts.push(new Blob(this.memoryChunks));
				this.memoryChunks = [];
				this.memoryChunkBytes = 0;
			}
		}
		this.currentFileBytes += chunk.byteLength;
		this.transferredBytes += chunk.byteLength;
		this.creditAccumBytes += chunk.byteLength;
		this.expectedChunkIndex += 1;
	}

	private async finalizeCurrentFile(
		pc: RTCPeerConnection,
		primaryDc: RTCDataChannel,
		primarySession: AsyncTransferSession,
		entry: FileManifestEntry,
		onProgress: (t: TransferTelemetry) => void
	): Promise<void> {
		if (!this.manifest) return;
		const finalizeMs = await this.finishFile(entry);

		const completedAll =
			this.completedFileIds.size === this.manifest.entries.length &&
			this.transferredBytes === this.manifest.total_bytes;

		if (primaryDc.readyState === 'open') {
			this.clearControlFeedbackTimer();
			// Acknowledge completed file so multi-lane host safely advances to the next file
			await this.sendPrimaryControlJson(primaryDc, primarySession, {
				type: 'file_complete_ack',
				file_id: entry.file_id
			});

			if (completedAll) {
				await this.sendPrimaryControlJson(primaryDc, primarySession, {
					type: 'transfer_complete_ack',
					files: this.completedFileIds.size,
					bytes: this.transferredBytes,
					// Diagnostics only: time to flush, verify and export the last file.
					finalize_ms: finalizeMs,
					finalize_steps: this.finalizeSteps,
					sink: this.dirHandle ? 'fsa' : this.opfsRoot ? 'opfs' : 'mem',
					disk_flush_max_ms: this.maxDiskFlushMs
				});
			} else if (this.creditAccumBytes > 0) {
				const grant = this.creditAccumBytes;
				this.creditAccumBytes = 0;
				await this.sendControlFeedback(primaryDc, primarySession, 'credit', grant);
			}
		}

		const now = performance.now();
		const elapsed = Math.max((now - this.startedAt) / 1000, 0.001);
		const oldestSample = this.speedSamples[0];
		const liveCur =
			!completedAll && oldestSample
				? Math.max(
						0,
						(this.transferredBytes - oldestSample.bytes) /
							Math.max((now - oldestSample.t) / 1000, 0.25)
					)
				: 0;
		const liveEta =
			!completedAll && liveCur > 0
				? Math.max(0, (this.manifest.total_bytes - this.transferredBytes) / liveCur)
				: completedAll
					? 0
					: 1;
		const connDetails = completedAll ? await detectConnectionDetails(pc) : this.cachedConn;
		if (this.aborted) return;
		this.cachedConn = connDetails;
		onProgress({
			state: completedAll ? 'completed' : 'transferring',
			transferredBytes: this.transferredBytes,
			totalBytes: this.manifest.total_bytes,
			progressPercent: completedAll
				? 100
				: (this.transferredBytes / Math.max(this.manifest.total_bytes, 1)) * 100,
			currentSpeedBps: liveCur,
			averageSpeedBps: this.transferredBytes / elapsed,
			etaSeconds: liveEta,
			currentFileName: entry.relative_path,
			filesCompleted: this.completedFileIds.size,
			totalFiles: this.manifest.total_files,
			...shownRoute(connDetails.connectionType, connDetails.transportDetail, this.relayLimits || this.relayRoute),
			rttMs: connDetails.rttMs,
			activeLanes: this.activeLaneCount,
			receiverBacklogBytes: 0,
			postQuantumActive: true
		});
	}

	private async handleOpenedFrame(
		pc: RTCPeerConnection,
		primaryDc: RTCDataChannel,
		primarySession: AsyncTransferSession,
		header: {
			frame_type: number;
			file_id: number;
			seq: number;
			chunk_index: number;
			flags: number;
		},
		plaintext: Uint8Array,
		validateManifestJson: (json: string) => Promise<void>,
		onManifest: (m: FileManifest) => void,
		onProgress: (t: TransferTelemetry) => void,
		laneId = 0
	): Promise<void> {
		if (header.frame_type === FRAME_REKEY) {
			return;
		}
		// Security enforcement: Manifest, Control, and FileComplete are strictly restricted to primary lane 0
		if (laneId > 0 && header.frame_type !== FRAME_FILE_CHUNK) {
			throw new Error(`Unexpected frame type ${header.frame_type} on secondary lane ${laneId}.`);
		}

		if (header.frame_type === FRAME_CONTROL) {
			const msg = JSON.parse(new TextDecoder().decode(plaintext)) as {
				type?: string;
				ticket?: string;
				room_id?: unknown;
			};
			if (msg.type === 'resume_ticket' && typeof msg.ticket === 'string' && msg.ticket.length >= 32) {
				const roomId = typeof msg.room_id === 'string' && isValidPublicId(msg.room_id) ? msg.room_id : null;
				this.onResumeTicket?.(msg.ticket, roomId);
			} else if (msg.type === 'relay_offer') {
				if (isRelayOffer(msg)) this.onRelayOffer?.({ lane: msg.lane, incarnation: msg.incarnation, ticket: msg.ticket });
			} else if (msg.type === 'resume_accepted') {
				const current = this.entryById.get(this.currentFileId);
				if (current) await this.checkOpfsSpace(current.size - this.currentFileBytes);
				this.suspended = false;
				// Bulk lanes can fill their initial windows before acceptance reaches L0.
				if (this.creditAccumBytes > 0 || this.authenticatedBytes > this.lastFeedbackAuthBytes) {
					const grant = this.creditAccumBytes;
					this.creditAccumBytes = 0;
					await this.sendControlFeedback(primaryDc, primarySession, grant > 0 ? 'credit' : 'progress', grant);
				}
				const now = performance.now();
				this.speedSamples = [{ t: now, bytes: this.authenticatedBytes }];
				this.lastProgressAt = 0;
				if (this.onResumeState) {
					const checkpoint = await this.getResumeCheckpoint();
					if (!this.aborted) this.onResumeState(true, checkpoint);
				}
			} else if (msg.type === 'resume_rejected') {
				await this.resetForFreshTransfer();
			}
			return;
		}

		if (header.frame_type === FRAME_MANIFEST) {
			// Manual approval can precede the resume proof, so the host may skip resume_rejected.
			if (this.suspended) {
				await this.resetForFreshTransfer();
				if (this.aborted) return;
			}
			if (this.manifest) {
				throw new Error('Duplicate manifest frame rejected.');
			}
			if (header.chunk_index !== this.expectedManifestChunkIndex) {
				throw new Error('Out-of-order manifest fragment rejected.');
			}
			this.expectedManifestChunkIndex += 1;
			this.manifestAccumBytes += plaintext.byteLength;
			if (this.manifestAccumBytes > MAX_MANIFEST_BYTES) {
				throw new Error('Incoming manifest exceeds maximum allowed size.');
			}
			this.manifestFragments.push(plaintext);

			if ((header.flags & FLAG_FINAL_CHUNK) === 0) {
				return;
			}

			const full = new Uint8Array(this.manifestAccumBytes);
			let off = 0;
			for (const frag of this.manifestFragments) {
				full.set(frag, off);
				off += frag.byteLength;
			}
			this.manifestFragments = [];

			const manifest = await this.acceptManifest(full, validateManifestJson, pc);

			// Authenticated readiness barrier: unlocks secondary parallel lanes + negotiates byte budgets
			await this.sendPrimaryControlJson(primaryDc, primarySession, {
				type: 'manifest_ready',
				...(this.onRelayOffer ? { relay_ws: 1 } : {}),
				max_chunk_payload_bytes: DIRECT_PAYLOAD_BYTES,
				max_reorder_bytes: this.maxReorderBytes,
				initial_credit_bytes: this.initialCreditBytes
			});
			if (!this.aborted) onManifest(manifest);
			return;
		}

		if (!this.manifest) {
			throw new Error('Received file data before authenticated manifest.');
		}

		const entry = this.entryById.get(header.file_id);
		if (!entry) {
			throw new Error(`Unknown file_id ${header.file_id} in frame.`);
		}

		if (header.frame_type === FRAME_FILE_CHUNK) {
			if (this.completedFileIds.has(entry.file_id)) {
				// Idempotent drop if a retry arrived after file already completed
				return;
			}
			if (this.currentFileId !== entry.file_id) {
				if (this.currentFileId !== 0 || this.currentWriter) {
					throw new Error('Interleaved file transfer without completion frame rejected.');
				}
				await this.beginFile(entry);
				if (this.aborted) return;
			}

			// Idempotently drop duplicate retried chunks already written contiguously
			if (header.chunk_index < this.expectedChunkIndex) {
				this.duplicateChunkCount += 1;
				return;
			}
			if (header.chunk_index > this.maxReceivedChunkIdx) {
				this.maxReceivedChunkIdx = header.chunk_index;
			}
			const maxAllowedReorderChunks = Math.max(
				MAX_REORDER_WINDOW_CHUNKS,
				Math.ceil(this.maxReorderBytes / CHUNK_PAYLOAD_BYTES)
			);
			if (header.chunk_index - this.expectedChunkIndex > maxAllowedReorderChunks + 32) {
				throw new Error(
					`Chunk ${header.chunk_index} exceeded bounded reorder window (expected ${this.expectedChunkIndex}).`
				);
			}

			// Each opened frame owns a stable buffer including any packed header.
			let drainedGapChunks = 0;
			let receivedNewAuthChunk = false;
			if (header.chunk_index === this.expectedChunkIndex) {
				this.authenticatedBytes += plaintext.byteLength;
				receivedNewAuthChunk = true;
				await this.writeContiguousChunk(entry, plaintext);
				// Drain any contiguous buffered chunks from parallel lanes
				while (this.reorderMap.has(this.expectedChunkIndex)) {
					const buffered = this.reorderMap.get(this.expectedChunkIndex)!;
					this.reorderMap.delete(this.expectedChunkIndex);
					this.reorderBytes = Math.max(0, this.reorderBytes - buffered.byteLength);
					await this.writeContiguousChunk(entry, buffered);
					drainedGapChunks += 1;
				}
			} else if (!this.reorderMap.has(header.chunk_index)) {
				if (this.reorderBytes + plaintext.byteLength > this.maxReorderBytes + 512 * 1024) {
					throw new Error(
						`Out-of-order buffer (${this.reorderBytes + plaintext.byteLength} B) exceeded memory budget.`
					);
				}
				this.reorderMap.set(header.chunk_index, plaintext);
				this.reorderBytes += plaintext.byteLength;
				this.authenticatedBytes += plaintext.byteLength;
				receivedNewAuthChunk = true;
			} else {
				this.duplicateChunkCount += 1;
			}
			if (receivedNewAuthChunk) {
				this.perLaneAuthenticatedBytes.set(
					laneId,
					(this.perLaneAuthenticatedBytes.get(laneId) ?? 0) + plaintext.byteLength
				);
			}

			const now = performance.now();
			// A gap can stall contiguous credit while other lanes keep
			// delivering. Report unique SACK progress without granting those
			// buffered bytes as credit. Merge consecutive tiny gap closures
			// within 8 ms. A large grant or the end of a file always wins.
			// Four 64 KiB envelopes carry 256 bytes less than the legacy credit
			// threshold. Return credit before a cold four-frame lane must idle.
			const earlyFrames = (this.cachedConn.rttMs ?? 0) > SHORT_DIRECT_RTT_MS ? 1 : 2;
			const grantThreshold = plaintext.byteLength === DIRECT_PAYLOAD_BYTES
				? DIRECT_PAYLOAD_BYTES * (this.currentFileBytes < 2 * 1024 * 1024 ? earlyFrames : earlyFrames * 2)
				: FLOW_CREDIT_GRANT_THRESHOLD;
			const sackThreshold = plaintext.byteLength === DIRECT_PAYLOAD_BYTES
				? 2 * DIRECT_PAYLOAD_BYTES : this.tcpFeedback() ? TCP_SACK_THRESHOLD : Infinity;
			const gapClosed = drainedGapChunks > 0 && this.creditAccumBytes > 0;
			const gapWait = this.lastFeedbackAt + TCP_GAP_COALESCE_MS - now;
			const mergeGap = gapClosed && gapWait > 0 && this.tcpFeedback() &&
				this.creditAccumBytes < TCP_SACK_THRESHOLD && this.currentFileBytes < entry.size;
			if (
				this.creditAccumBytes >= grantThreshold ||
				(receivedNewAuthChunk && this.reorderBytes > 0 &&
					this.authenticatedBytes - this.lastFeedbackAuthBytes >= sackThreshold) ||
				(gapClosed && !mergeGap)
			) {
				this.clearControlFeedbackTimer();
				const grant = this.creditAccumBytes;
				this.creditAccumBytes = 0;
				await this.sendControlFeedback(primaryDc, primarySession, grant > 0 ? 'credit' : 'progress', grant);
			} else if (mergeGap) {
				this.scheduleControlFeedback(gapWait);
			} else if (this.creditAccumBytes > 0 || receivedNewAuthChunk) {
				this.scheduleControlFeedback();
			}

			if (this.lastProgressAt === 0 || now - this.lastProgressAt >= TELEMETRY_INTERVAL_MS) {
				this.maybeRefreshConnType(pc, now);
				const displayBytes = Math.min(this.manifest.total_bytes, this.authenticatedBytes);
				const windowMs =
					typeof this.cachedConn.rttMs === 'number' && this.cachedConn.rttMs >= 250
						? HIGH_RTT_SPEED_WINDOW_MS
						: SPEED_WINDOW_MS;
				this.speedSamples.push({ t: now, bytes: displayBytes });
				while (this.speedSamples.length > 2 && now - this.speedSamples[0].t > windowMs) {
					this.speedSamples.shift();
				}
				const oldest = this.speedSamples[0];
				const elapsed = Math.max((now - this.startedAt) / 1000, 0.001);
				const avg = displayBytes / elapsed;
				const cur =
					(displayBytes - oldest.bytes) / Math.max((now - oldest.t) / 1000, 0.25);
				const eta =
					cur > 0 ? Math.max(0, (this.manifest.total_bytes - displayBytes) / cur) : 0;
				const sinkKind = this.dirHandle ? 'fsa' : this.opfsRoot ? 'opfs' : 'mem';
				const timerMode = isTimerWorkerActive() ? 'worker' : 'main';
				const vis = typeof document !== 'undefined' ? document.visibilityState : 'na';
				const rxDiag =
					`sink=${sinkKind} · disk=${Math.round(this.diskBatchBytes / 1024)}K · flushMs=${this.lastDiskFlushMs}/${this.maxDiskFlushMs} · reorder=${this.reorderMap.size}(${Math.round(this.reorderBytes / 1024)}K/${Math.round(this.maxReorderBytes / 1024)}K)\n` +
					`chunk: exp=${this.expectedChunkIndex} · maxRx=${this.maxReceivedChunkIdx} · dups=${this.duplicateChunkCount} · rxQ=${this.pendingDecryptCount} · auth=${(this.authenticatedBytes / 1048576).toFixed(2)}M · contig=${(this.transferredBytes / 1048576).toFixed(2)}M\n` +
					`ctrl: credPend=${Math.round(this.creditAccumBytes / 1024)}K · credSent=${this.creditFramesSent} · lanes=${this.activeLaneCount} · ice=${pc.iceConnectionState} · timer=${timerMode} · vis=${vis}`;
				if (this.aborted) return;
				onProgress({
					state: 'transferring',
					transferredBytes: displayBytes,
					totalBytes: this.manifest.total_bytes,
					progressPercent:
						this.manifest.total_bytes > 0
							? Math.min(100, (displayBytes / this.manifest.total_bytes) * 100)
							: 100,
					currentSpeedBps: cur,
					averageSpeedBps: avg,
					etaSeconds: eta,
					currentFileName: entry.relative_path,
					filesCompleted: this.completedFileIds.size,
					totalFiles: this.manifest.total_files,
					...shownRoute(this.cachedConn.connectionType, this.cachedConn.transportDetail, this.relayLimits || this.relayRoute),
					rttMs: this.cachedConn.rttMs,
					activeLanes: this.activeLaneCount,
					receiverBacklogBytes: this.diskBatchBytes + this.reorderBytes,
					diagDetail: rxDiag,
					postQuantumActive: true
				});
				this.lastProgressAt = now;
			}

			// If FileComplete arrived slightly ahead of the last parallel-lane chunk, finalize now!
			if (
				this.pendingFileCompleteId === entry.file_id &&
				this.currentFileBytes === entry.size &&
				this.reorderMap.size === 0
			) {
				await this.finalizeCurrentFile(pc, primaryDc, primarySession, entry, onProgress);
			}
		} else if (header.frame_type === FRAME_FILE_COMPLETE) {
			if (this.completedFileIds.has(entry.file_id)) {
				throw new Error(`Duplicate FileComplete for "${entry.relative_path}".`);
			}
			// Tolerate early FileComplete arriving before first chunk (including 0-byte files!) if no other file is open
			if (this.currentFileId === 0) {
				this.pendingFileCompleteId = entry.file_id;
				return;
			}
			if (this.currentFileId !== entry.file_id) {
				throw new Error(`Incomplete file "${entry.relative_path}" on FileComplete.`);
			}
			if (this.currentFileBytes === entry.size && this.reorderMap.size === 0) {
				await this.finalizeCurrentFile(pc, primaryDc, primarySession, entry, onProgress);
			} else if (this.currentFileBytes < entry.size) {
				// Parallel lane still delivering final tail chunks — defer finalization until contiguous completion!
				this.pendingFileCompleteId = entry.file_id;
			} else {
				throw new Error(`Incomplete file "${entry.relative_path}" on FileComplete.`);
			}
		}
	}

	private async openSink(entry: FileManifestEntry): Promise<void> {
		if (this.fileHasher) {
			await this.fileHasher.free().catch(() => {});
			this.fileHasher = null;
		}
		if (this.createSha256) {
			this.fileHasher = await this.createSha256();
		}
		if (this.dirHandle) {
			const folders = entry.relative_path.split('/');
			const fileName = savableName(folders.pop()!);
			let dir = this.dirHandle;
			let path = '';
			let saved = '';
			for (const folder of folders) {
				path += `${folder}/`;
				const opened = await openFolder(dir, this.folderNames.get(path) ?? savableName(folder));
				this.folderNames.set(path, opened.name);
				saved += `${opened.name}/`;
				dir = opened.dir;
			}
			const create = async (name: string) => {
				this.placeholder = await reserveFileName(dir, name);
				this.currentWriter = await this.placeholder.file.createWritable();
				saved += this.placeholder.name;
			};
			try {
				await create(fileName);
			} catch (err) {
				const short = shortName(fileName);
				if (short === fileName) throw err;
				await this.removePlaceholder();
				await create(short);
			}
			if (!this.aborted && saved !== entry.relative_path) this.onRenamed?.(entry.relative_path, saved);
		} else if (this.opfsRoot) {
			// Earlier downloads may still be using quota until their object URLs expire.
			if (this.completedFileIds.size > 0) await this.checkOpfsSpace(entry.size);
			const tmpName = `iced_rx_${Date.now()}_${entry.file_id}_${Math.random().toString(36).slice(2, 8)}`;
			this.releaseOpfsFile = await holdTempFile(tmpName);
			this.currentOpfsName = tmpName;
			const fh = await this.opfsRoot.getFileHandle(tmpName, { create: true });
			this.currentWriter = await fh.createWritable();
		} else {
			this.memoryChunks = [];
			this.memoryParts = [];
			this.memoryChunkBytes = 0;
		}
	}

	private async closeSink(entry: FileManifestEntry): Promise<void> {
		const t0 = performance.now();
		// 1. Flush any trailing coalesced disk batch FIRST while `fileHasher` is still alive
		//    so the final bytes are included in the incremental SHA-256 digest!
		if (this.currentWriter) {
			await this.flushDiskBatch();
		}
		const t1 = performance.now();

		// 2. If the manifest declares an optional `sha256_hex`, verify it BEFORE committing or downloading!
		if (entry.sha256_hex !== null && entry.sha256_hex !== undefined && entry.sha256_hex !== '') {
			const expectedHex = entry.sha256_hex.toLowerCase();
			if (!/^[0-9a-f]{64}$/.test(expectedHex)) {
				await this.abortActiveWriter();
				throw new Error(`Manifest declared malformed SHA-256 digest for ${entry.relative_path}.`);
			}
			if (!this.fileHasher) {
				await this.abortActiveWriter();
				throw new Error(`SHA-256 hasher unavailable to verify manifest digest for ${entry.relative_path}.`);
			}
			const actualHex = (await this.fileHasher.snapshotHex()).toLowerCase();
			if (actualHex !== expectedHex) {
				await this.abortActiveWriter();
				throw new Error(
					`SHA-256 digest mismatch for ${entry.relative_path}: expected ${expectedHex}, got ${actualHex}.`
				);
			}
		}

		const hasher = this.fileHasher;
		this.fileHasher = null;
		void hasher?.free().catch(() => {});

		// 3. Commit and present file to user
		const t2 = performance.now();
		let t3 = t2;
		if (this.currentWriter && this.currentOpfsName && this.opfsRoot) {
			const tmpName = this.currentOpfsName;
			const root = this.opfsRoot;
			await this.currentWriter.close();
			this.currentWriter = null;
			t3 = performance.now();

			const fh = await root.getFileHandle(tmpName, { create: false });
			const diskFile = await fh.getFile();
			const url = URL.createObjectURL(diskFile);
			try {
				await saveAsDownload(url, entry.relative_path);
			} catch (err) {
				URL.revokeObjectURL(url);
				throw err;
			}
			// Only successful exports can make room for a later file.
			const release = this.releaseOpfsFile;
			this.currentOpfsName = null;
			this.releaseOpfsFile = null;
			const exported = this.exportedOpfsFiles;
			let removal: Promise<void> | undefined;
			const cleanup = () => {
				if (removal) return removal;
				clearTimeout(timer);
				URL.revokeObjectURL(url);
				removal = root.removeEntry(tmpName).catch(() => {}).finally(() => {
					exported.delete(cleanup);
					release?.();
				});
				return removal;
			};
			const timer = setTimeout(cleanup, 60_000);
			exported.add(cleanup);
		} else if (this.currentWriter) {
			await this.currentWriter.close();
			this.currentWriter = null;
			this.placeholder = null;
		} else {
			const blob = new Blob([...this.memoryParts, ...this.memoryChunks], {
				type: entry.mime_type || 'application/octet-stream'
			});
			this.memoryChunks = [];
			this.memoryParts = [];
			this.memoryChunkBytes = 0;
			const url = URL.createObjectURL(blob);
			await saveAsDownload(url, entry.relative_path);
			setTimeout(() => URL.revokeObjectURL(url), 5000);
		}
		const t4 = performance.now();
		this.finalizeSteps = [t1 - t0, t2 - t1, t3 - t2, t4 - t3].map(Math.round).join('/');
	}
}

/**
 * Chromium drops every programmatic download after the tenth within a second and tells
 * nobody (LocalFrame::ShouldThrottleDownload). A folder of small files then ended as
 * complete on both sides with most of them missing.
 */
const DOWNLOAD_BURST = 10;
const DOWNLOAD_BURST_MS = 1_100;
const downloadTimes: number[] = [];
async function saveAsDownload(url: string, path: string): Promise<void> {
	while (downloadTimes.length >= DOWNLOAD_BURST) {
		const age = performance.now() - downloadTimes[0];
		if (age < 0 || age >= DOWNLOAD_BURST_MS) {
			downloadTimes.shift();
			break;
		}
		await new Promise<void>((resolve) => unthrottledSetTimeout(resolve, Math.ceil(DOWNLOAD_BURST_MS - age)));
	}
	const a = document.createElement('a');
	a.href = url;
	a.download = path.split('/').pop() || 'download';
	document.body.appendChild(a);
	try {
		downloadTimes.push(performance.now());
		a.click();
	} finally {
		a.remove();
	}
}

export function isMobileDevice(): boolean {
	return typeof navigator !== 'undefined' && (/android/i.test(navigator.userAgent) || isIosDevice());
}

/**
 * Chromium refuses some names in a chosen folder that are common elsewhere, such as "notes.txt~"
 * or "desktop.ini", and one refusal would end the whole transfer. The list comes from a run of
 * Chromium 161. What the manifest check refuses anyway is left out, for example ":" and "CON".
 */
function savableName(name: string): string {
	const safe = name
		.replace(/\p{Cf}/gu, '')
		.replace(/["*<>?|\p{Noncharacter_Code_Point}]/gu, '_')
		.replace(/^(\.?)[\s~]/, '$1_')
		.replace(/^\.\./, '._')
		.replace(/[\s.~]$/, '_') || '_';
	return /\.(lnk|url|scf|\{.*\})$|^(desktop\.ini|thumbs\.db)$/i.test(safe) ? `${safe}_` : safe;
}

/**
 * Linux allows 255 bytes in a name, Windows and macOS 255 characters. That must also hold with the
 * ".crswap" that Chromium adds while it writes, and with the prefix of a name that was taken.
 */
function shortName(name: string): string {
	const size = (text: string) => new TextEncoder().encode(text).byteLength;
	if (size(name) <= 220) return name;
	const ending = /\.[^.]{1,15}$/.exec(name)?.[0] ?? '';
	const stem = Array.from(name.slice(0, name.length - ending.length));
	while (size(stem.join('') + ending) > 220) stem.pop();
	return savableName(stem.join('') + ending);
}

/** Open or create a folder, under another name when a file has this one or it is too long. */
async function openFolder(parent: FileSystemDirectoryHandle, wanted: string) {
	const short = shortName(wanted);
	let failure: unknown;
	for (const name of new Set([wanted, short, `iced_${Date.now()}_${short}`])) {
		try {
			return { name, dir: await parent.getDirectoryHandle(name, { create: true }) };
		} catch (err) {
			failure = err;
		}
	}
	throw failure;
}

/**
 * Create an empty file under a name that is still free. Another receiver may
 * save into the same folder, so checking and creating share one lock.
 */
async function reserveFileName(dir: FileSystemDirectoryHandle, fileName: string) {
	const reserve = async () => {
		for (let n = 0; n < 1000; n++) {
			const name = n === 0 ? fileName : `iced_${Date.now() + n}_${fileName}`;
			if (!(await entryExists(dir, name))) {
				return { dir, name, file: await dir.getFileHandle(name, { create: true }) };
			}
		}
		throw new Error(`No free name for "${fileName}" in the chosen folder.`);
	};
	return navigator.locks ? navigator.locks.request('iced_reserve_file_name', reserve) : reserve();
}

async function entryExists(dir: FileSystemDirectoryHandle, name: string): Promise<boolean> {
	try {
		await dir.getFileHandle(name, { create: false });
		return true;
	} catch (err) {
		const kind = (err as { name?: string }).name;
		if (kind === 'NotFoundError') return false;
		if (kind === 'TypeMismatchError') return true;
		throw err;
	}
}

const OPFS_QUOTA_HELP =
	'Free up space, use a regular browser window, or choose a save folder if available.';

function isQuotaExceeded(err: unknown): boolean {
	return (err as { name?: string } | null)?.name === 'QuotaExceededError';
}

function opfsQuotaError(cause: unknown): Error {
	return new Error(`Browser storage quota exceeded while saving the transfer. ${OPFS_QUOTA_HELP}`, {
		cause
	});
}
