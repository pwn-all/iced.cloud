// Real WebRTC DataChannel streaming file & folder transfer engine with:
// - Off-thread Rust/WASM PAKE + X25519 + ML-KEM-768 + XChaCha20-Poly1305 encryption
// - Multi-PeerConnection parallel PQ lane striping (independent SCTP associations & HKDF-SHA384 subkeys)
// - Dynamic work-pull range scheduling + bounded in-order reassembly (zero OOM on mobile)
// - Authoritative W3C `transport.selectedCandidatePairId` route/RTT/TURN-protocol inspection
// - Receiver-confirmed end-to-end goodput & adaptive no-progress ACK watchdog
// - Streaming `file.stream()`, File System Access API / OPFS disk writes, and verified SHA-256 resume

import type { AsyncSha256Handle, AsyncTransferSession } from '$lib/crypto/cryptoWorkerClient';
import type { LaneHealthMetric, LaneScalingSnapshot } from './adaptiveLanes';
import {
	isTimerWorkerActive,
	unthrottledClearInterval,
	unthrottledClearTimeout,
	unthrottledSetInterval,
	unthrottledSetTimeout,
	type UnthrottledTimerHandle
} from './unthrottledTimer';

export const FRAME_MANIFEST = 0x01;
export const FRAME_CONTROL = 0x02;
export const FRAME_FILE_CHUNK = 0x03;
export const FRAME_FILE_COMPLETE = 0x04;
export const FRAME_REKEY = 0x05;

export const FLAG_FINAL_CHUNK = 0x0001;
const FRAME_CRYPTO_OVERHEAD_BYTES = 64; // 26B header + 16B Poly1305 tag + safety margin
/** Exact encrypted wire overhead per frame: 26B binary header + 16B Poly1305 authentication tag. */
export const FRAME_WIRE_OVERHEAD_BYTES = 42;
// 16,320 B plaintext => 16,362 B encrypted wire frame (strictly <= 16 KiB RFC 8831 interop sweet spot)
export const CHUNK_PAYLOAD_BYTES = 16 * 1024 - FRAME_CRYPTO_OVERHEAD_BYTES;
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024; // 4 MiB bounded manifest cap
const REKEY_TRIGGER_SEQ = 16_000_000n; // Trigger synchronized Rekey before Rust's 1 << 24 (16,777,216) cap

// Universal dynamic BDP-adaptive SCTP backpressure bounds (zero hardcoded network assumptions):
// Starts gently to prevent cold-start microbursts on unknown routers/NATs, then scales automatically
// with live receiver-confirmed goodput × measured RTT on any link from slow 3G/5G to gigabit LAN!
const RELAY_MIN_HIGH_WATER = 64 * 1024; // 64 KiB floor (safe below Chromium P2PSocketTcp/IpcPacketSocket in-flight limit!)
const RELAY_INIT_HIGH_WATER = 128 * 1024; // 128 KiB gentle cold-start on TURN UDP
const RELAY_TCP_MIN_HIGH_WATER = 48 * 1024; // 48 KiB floor on TURN TCP/TLS if local socket discards packets
const RELAY_TCP_INIT_HIGH_WATER = 64 * 1024; // 64 KiB cold-start on TURN TCP/TLS (prevents IpcPacketSocket EWOULDBLOCK!)
const RELAY_TCP_MAX_HIGH_WATER = 112 * 1024; // 112 KiB ceiling on TURN TCP/TLS (strictly below Chromium P2PSocketTcp discard cliff!)
const RELAY_TCP_INIT_PACING_BPS = 512 * 1024; // 512 KiB/s gentle per-lane pacing start (~32ms/frame), BBR-bounded!
const RELAY_TCP_MIN_PACING_BPS = 128 * 1024; // 128 KiB/s floor
const RELAY_TCP_MAX_PACING_BPS = 6 * 1024 * 1024; // 6 MiB/s per-lane ceiling (scales freely on fast links)
const RELAY_UDP_INIT_PACING_BPS = 512 * 1024; // 512 KiB/s gentle cold start on TURN UDP (prevents cold cwnd burst loss!)
const RELAY_UDP_MIN_PACING_BPS = 128 * 1024; // 128 KiB/s floor on constrained TURN UDP
const RELAY_UDP_MAX_PACING_BPS = 16 * 1024 * 1024; // 16 MiB/s per-lane ceiling on fast TURN UDP
const DIRECT_COLD_HIGH_WATER = 128 * 1024; // 128 KiB gentle cold-start for freshly opened bulk Direct P2P lanes!
const DIRECT_COLD_PACING_BPS = 1536 * 1024; // 1.5 MiB/s gentle cold-start pacing until first confirmed delivery (~1 RTT)
const DIRECT_MIN_PACING_BPS = 512 * 1024; // 512 KiB/s floor on congested Direct P2P
const DIRECT_MAX_PACING_BPS = 64 * 1024 * 1024; // 64 MiB/s per-lane ceiling (never caps fast LAN/WAN, prevents burst drops!)
const LANE_DISCARD_POLL_INTERVAL_MS = 500; // Fast 500ms closed-loop polling of packetsDiscardedOnSend & per-lane RTT
const RELAY_MAX_HIGH_WATER = 1024 * 1024; // 1 MiB ceiling per lane on fast TURN UDP links
const DIRECT_MIN_HIGH_WATER = 256 * 1024; // 256 KiB floor on direct paths
const DIRECT_INIT_HIGH_WATER = 512 * 1024; // 512 KiB cold-start on direct/LAN
const DIRECT_MAX_HIGH_WATER = 2 * 1024 * 1024; // 2 MiB ceiling per lane for high-throughput LAN

const MAX_SACK_BITMAP_CHUNKS = 1024; // Up to 128 raw bytes covering 1024 out-of-order slots

/** Encode received out-of-order chunk indices relative to `expectedChunkIndex` as a compact base64 bitmap. */
export function encodeReceivedBitmap(
	expectedChunkIndex: number,
	reorderMap: ReadonlyMap<number, unknown>,
	maxSpanChunks = MAX_SACK_BITMAP_CHUNKS
): { base: number; bitmapB64: string; bitCount: number } | null {
	if (reorderMap.size === 0 || maxSpanChunks <= 0) return null;
	const span = Math.min(maxSpanChunks, MAX_SACK_BITMAP_CHUNKS);
	let maxOff = -1;
	for (const chunkIdx of reorderMap.keys()) {
		const off = chunkIdx - expectedChunkIndex;
		if (off >= 0 && off < span && off > maxOff) {
			maxOff = off;
		}
	}
	if (maxOff < 0) return null;
	const byteLen = Math.floor(maxOff / 8) + 1;
	const buf = new Uint8Array(byteLen);
	for (const chunkIdx of reorderMap.keys()) {
		const off = chunkIdx - expectedChunkIndex;
		if (off >= 0 && off <= maxOff) {
			buf[off >> 3] |= 1 << (off & 7);
		}
	}
	let bin = '';
	for (let i = 0; i < buf.byteLength; i++) {
		bin += String.fromCharCode(buf[i]);
	}
	const bitmapB64 =
		typeof btoa === 'function'
			? btoa(bin)
			: Buffer.from(buf).toString('base64');
	return { base: expectedChunkIndex, bitmapB64, bitCount: maxOff + 1 };
}

/** Decode a base64 Selective ACK bitmap into raw bytes (returns empty array on malformed input). */
export function decodeReceivedBitmap(bitmapB64: string): Uint8Array {
	if (!bitmapB64 || bitmapB64.length > 256) return new Uint8Array(0);
	try {
		if (typeof atob === 'function') {
			const bin = atob(bitmapB64);
			const out = new Uint8Array(bin.length);
			for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
			return out;
		}
		return new Uint8Array(Buffer.from(bitmapB64, 'base64'));
	} catch {
		return new Uint8Array(0);
	}
}

/** Check whether bit `offset` is set in a decoded Selective ACK bitmap. */
export function isBitmapBitSet(bitmap: Uint8Array, offset: number): boolean {
	if (offset < 0) return false;
	const byteIdx = offset >> 3;
	if (byteIdx >= bitmap.byteLength) return false;
	return (bitmap[byteIdx] & (1 << (offset & 7))) !== 0;
}

const DISK_WRITE_COALESCE_BYTES = 1024 * 1024; // 1 MiB write batching for File System Access / OPFS
const INITIAL_FLOW_CREDIT_BYTES = 8 * 1024 * 1024; // 8 MiB baseline receiver flow-control window
const MOBILE_FLOW_CREDIT_BYTES = 6 * 1024 * 1024; // 6 MiB conservative mobile RAM budget
const DESKTOP_FLOW_CREDIT_BYTES = 12 * 1024 * 1024; // 12 MiB desktop high-BDP window
const FLOW_CREDIT_GRANT_THRESHOLD = 256 * 1024; // Credit refresh every 256 KiB drained
const CONTROL_FEEDBACK_DELAY_MS = 150; // True coalescing timer for credit & contiguous progress feedback
const STRIPE_BLOCK_CHUNKS = 8; // ~128 KiB dynamic work-pull block per lane
const CRYPTO_BATCH_CHUNKS = 4; // Batch up to 4 chunks per Crypto Worker round-trip (~64 KiB)
export const MAX_REORDER_WINDOW_CHUNKS = 256; // ~4 MiB mobile / ~8 MiB desktop bounded reorder cap
const MOBILE_MAX_REORDER_BYTES = 4 * 1024 * 1024; // 4 MiB hard cap on mobile out-of-order buffer
const DESKTOP_MAX_REORDER_BYTES = 8 * 1024 * 1024; // 8 MiB hard cap on desktop out-of-order buffer
const MAX_WIRE_FRAME_BYTES = 256 * 1024; // Hard receiver cap per incoming wire frame (anti-OOM)

const NO_PROGRESS_WATCHDOG_MS = 45_000; // Adaptive completion watchdog (never kills slow transfers making progress)
const TELEMETRY_INTERVAL_MS = 250;
const SPEED_WINDOW_MS = 3000; // 3-second smoothed goodput window for low/medium RTT links
const HIGH_RTT_SPEED_WINDOW_MS = 5000; // 5-second smoothed goodput window for >= 250ms cellular/WAN links
const STATS_POLL_INTERVAL_MS = 2000;
const RESUME_HANDSHAKE_TIMEOUT_MS = 5_000;
const HASH_SLICE_BYTES = 1024 * 1024;

// Explicit safe fallback ceilings ONLY when neither File System Access API nor OPFS disk streaming is available
export const FALLBACK_MAX_BYTES_DESKTOP = 512 * 1024 * 1024; // 512 MiB
export const FALLBACK_MAX_BYTES_MOBILE = 200 * 1024 * 1024; // 200 MiB

export type ConnectionTypeLabel =
	| 'Local network'
	| 'Direct P2P'
	| 'Secure Relay'
	| 'Connecting'
	| 'Unknown'
	| 'Disconnected';

export interface ConnectionDetails {
	connectionType: ConnectionTypeLabel;
	transportDetail: string | null;
	localRelayProtocol: string | null;
	rttMs: number | null;
}

/**
 * Dynamically compute per-lane SCTP backpressure watermarks from live Bandwidth-Delay Product
 * (`goodput / activeLanes * rtt`). Works universally across any server, client, RTT, or link speed:
 * - Cold start (`goodput <= 0`): uses gentle initial marks so unknown NATs/routers never drop microbursts.
 * - Slow/lossy links: tightens down to `minHigh` so usrsctp avoids bufferbloat and cwnd=1 collapse.
 * - Fast WAN / gigabit LAN: smoothly expands up to `maxHigh` per lane to saturate full link capacity.
 */
export function getBackpressureWatermarks(
	connType: ConnectionTypeLabel,
	confirmedGoodputBps = 0,
	rttMs: number | null = null,
	activeLanes = 1,
	isTcpTurn = false
): {
	high: number;
	low: number;
} {
	const isDirect = connType === 'Local network' || connType === 'Direct P2P';
	const minHigh = isDirect
		? DIRECT_MIN_HIGH_WATER
		: isTcpTurn
			? RELAY_TCP_MIN_HIGH_WATER
			: RELAY_MIN_HIGH_WATER;
	const initHigh = isDirect
		? DIRECT_INIT_HIGH_WATER
		: isTcpTurn
			? RELAY_TCP_INIT_HIGH_WATER
			: RELAY_INIT_HIGH_WATER;
	const maxHigh = isDirect
		? DIRECT_MAX_HIGH_WATER
		: isTcpTurn
			? RELAY_TCP_MAX_HIGH_WATER
			: RELAY_MAX_HIGH_WATER;

	if (!Number.isFinite(confirmedGoodputBps) || confirmedGoodputBps <= 0) {
		return { high: initHigh, low: Math.floor(initHigh / 2) };
	}

	// Default RTT fallback if browser stats haven't reported currentRoundTripTime yet
	const effectiveRttSec =
		typeof rttMs === 'number' && Number.isFinite(rttMs) && rttMs > 0
			? Math.max(0.015, Math.min(2.0, rttMs / 1000))
			: isDirect
				? 0.025
				: 0.15;

	const lanes = Math.max(1, activeLanes);
	const perLaneBdp = (confirmedGoodputBps / lanes) * effectiveRttSec;
	// 1.5x per-lane BDP + 128 KiB cushion, rounded up to 64 KiB steps and clamped cleanly
	const rawHigh = Math.ceil((perLaneBdp * 1.5 + 128 * 1024) / (64 * 1024)) * (64 * 1024);
	const high = Math.max(minHigh, Math.min(maxHigh, rawHigh));
	return { high, low: Math.floor(high / 2) };
}

export interface SelectedFileItem {
	fileId: number;
	file: File;
	relativePath: string;
	size: number;
	mimeType: string;
}

export interface FileManifestEntry {
	file_id: number;
	relative_path: string;
	size: number;
	mime_type: string | null;
	sha256_hex: string | null;
}

export interface FileManifest {
	protocol_version: number;
	total_files: number;
	total_bytes: number;
	entries: FileManifestEntry[];
}

export interface TransferTelemetry {
	state: 'idle' | 'transferring' | 'paused' | 'completed' | 'cancelled' | 'error';
	transferredBytes: number;
	totalBytes: number;
	progressPercent: number;
	currentSpeedBps: number;
	averageSpeedBps: number;
	etaSeconds: number;
	currentFileName: string;
	filesCompleted: number;
	totalFiles: number;
	connectionType: ConnectionTypeLabel;
	transportDetail?: string | null;
	rttMs?: number | null;
	activeLanes?: number;
	senderBufferedBytes?: number;
	receiverBacklogBytes?: number;
	flowCreditBytes?: number;
	diagDetail?: string;
	postQuantumActive: boolean;
	errorMessage?: string;
}

export interface ResumeCheckpoint {
	completedFileIds: number[];
	currentFileId: number;
	byteOffset: number;
	expectedChunkIndex: number;
	prefixSha256Hex: string;
	transferredBytes: number;
	totalBytes: number;
}

export interface HostSendOptions {
	/** Fresh single-use 256-bit resume ticket delivered inside the PQ-encrypted DataChannel. */
	resumeTicket?: string;
	/** True when Host already verified a fresh PQ session + crypto_resume_proof for this peer. */
	expectResumeRequest?: boolean;
	/** Async streaming SHA-256 factory (Worker-backed WasmSha256) for O(1)-RAM prefix verification. */
	createSha256?: () => Promise<AsyncSha256Handle>;
	/** Keep L0 strictly control-only once any bulk lane (L1..LN) is open (enabled for >= 4 MiB transfers). */
	dedicatedControlLane?: boolean;
	/**
	 * Callback asking the room orchestrator to close & respawn a persistently quarantined bulk lane
	 * with a fresh monotonic incarnation. Return `true` if replacement was actually initiated.
	 */
	onRequestLaneReplacement?: (laneId: number, reason: string) => boolean | void;
}

interface ResumeRequestPayload {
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
}

interface ActiveLane {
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
	lastHealthyRateAt: number;
	recentAuthSamples: Array<{ t: number; bytes: number }>;
	recentAuthRateBps: number;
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
	replacementRequested: boolean;
	detachListeners?: () => void;
}

function readBlobSlice(blob: Blob): Promise<ArrayBuffer> {
	if (typeof blob.arrayBuffer === 'function') {
		return blob.arrayBuffer();
	}
	return new Promise<ArrayBuffer>((resolve, reject) => {
		const reader = new FileReader();
		reader.onload = () => resolve(reader.result as ArrayBuffer);
		reader.onerror = () => reject(reader.error ?? new Error('Failed to read file slice.'));
		reader.readAsArrayBuffer(blob);
	});
}

/** Compute standard SHA-256 of `file[0..byteOffset)` in O(1) RAM using Rust/WASM `sha2`. */
export async function computeFilePrefixSha256(
	file: Blob,
	byteOffset: number,
	createSha256: () => Promise<AsyncSha256Handle>
): Promise<string> {
	const hasher = await createSha256();
	try {
		let offset = 0;
		const limit = Math.min(file.size, Math.max(0, byteOffset));
		while (offset < limit) {
			const end = Math.min(limit, offset + HASH_SLICE_BYTES);
			const buf = await readBlobSlice(file.slice(offset, end));
			await hasher.update(new Uint8Array(buf));
			offset = end;
		}
		return await hasher.snapshotHex();
	} finally {
		await hasher.free();
	}
}

/** Recursively collect files & nested folder structure from Drag-and-Drop items without absolute paths. */
export async function collectDroppedFiles(dataTransfer: DataTransfer): Promise<SelectedFileItem[]> {
	const collected: Array<{ file: File; path: string }> = [];

	const traverseEntry = async (entry: FileSystemEntry, prefix: string): Promise<void> => {
		if (entry.isFile) {
			const fileEntry = entry as FileSystemFileEntry;
			const file = await new Promise<File>((resolve, reject) => fileEntry.file(resolve, reject));
			const rel = prefix ? `${prefix}/${file.name}` : file.name;
			collected.push({ file, path: sanitizeLocalPath(rel) });
		} else if (entry.isDirectory) {
			const dirEntry = entry as FileSystemDirectoryEntry;
			const reader = dirEntry.createReader();
			const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
			while (true) {
				const batch = await new Promise<FileSystemEntry[]>((resolve, reject) =>
					reader.readEntries(resolve, reject)
				);
				if (batch.length === 0) break;
				for (const child of batch) {
					await traverseEntry(child, nextPrefix);
				}
			}
		}
	};

	const items = Array.from(dataTransfer.items ?? []);
	const hasEntries = items.some((i) => typeof i.webkitGetAsEntry === 'function');
	if (hasEntries) {
		const entries: FileSystemEntry[] = [];
		for (const item of items) {
			const entry = item.webkitGetAsEntry?.();
			if (entry) entries.push(entry);
		}
		for (const entry of entries) {
			await traverseEntry(entry, '');
		}
	} else {
		for (const file of Array.from(dataTransfer.files ?? [])) {
			const rel = file.webkitRelativePath || file.name;
			collected.push({ file, path: sanitizeLocalPath(rel) });
		}
	}

	return collected.map((c, idx) => ({
		fileId: idx + 1,
		file: c.file,
		relativePath: c.path,
		size: c.file.size,
		mimeType: c.file.type || 'application/octet-stream'
	}));
}

export function collectFileList(list: FileList | File[]): SelectedFileItem[] {
	return Array.from(list).map((file, idx) => ({
		fileId: idx + 1,
		file,
		relativePath: sanitizeLocalPath(file.webkitRelativePath || file.name),
		size: file.size,
		mimeType: file.type || 'application/octet-stream'
	}));
}

export function sanitizeLocalPath(raw: string): string {
	return raw
		.replace(/\\/g, '/')
		.split('/')
		.filter((seg) => seg && seg !== '.' && seg !== '..')
		.join('/');
}

/**
 * Authoritative W3C WebRTC Statistics route inspector:
 * 1) Reads `transport.selectedCandidatePairId` first (never picks an arbitrary non-selected `succeeded` pair).
 * 2) Falls back only to a single `nominated && succeeded` pair if `transport` stats are absent.
 * 3) Reads `local.relayProtocol` for TURN transport (never misclassifies TURN TCP/TLS as UDP from peer-facing `protocol`).
 */
export async function detectConnectionDetails(
	pc: RTCPeerConnection
): Promise<ConnectionDetails> {
	if (
		pc.connectionState === 'disconnected' ||
		pc.connectionState === 'failed' ||
		pc.connectionState === 'closed'
	) {
		return { connectionType: 'Disconnected', transportDetail: null, localRelayProtocol: null, rttMs: null };
	}
	if (pc.connectionState === 'new' || pc.connectionState === 'connecting') {
		return { connectionType: 'Connecting', transportDetail: null, localRelayProtocol: null, rttMs: null };
	}
	try {
		const stats = await pc.getStats();
		const byId = new Map<string, Record<string, unknown>>();
		let selectedPairId: string | null = null;
		const nominatedPairs: Record<string, unknown>[] = [];

		stats.forEach((report) => {
			const r = report as unknown as Record<string, unknown>;
			if (r.id) byId.set(String(r.id), r);
			if (r.type === 'transport' && typeof r.selectedCandidatePairId === 'string') {
				selectedPairId = r.selectedCandidatePairId;
			}
			if (r.type === 'candidate-pair' && r.state === 'succeeded' && (r.selected === true || r.nominated === true)) {
				nominatedPairs.push(r);
			}
		});

		let pair: Record<string, unknown> | undefined = selectedPairId ? byId.get(selectedPairId) : undefined;
		if (!pair) {
			pair = nominatedPairs.find((p) => p.selected === true) ?? (nominatedPairs.length === 1 ? nominatedPairs[0] : undefined);
		}
		if (!pair) {
			return { connectionType: 'Unknown', transportDetail: null, localRelayProtocol: null, rttMs: null };
		}

		const local = byId.get(String(pair.localCandidateId));
		const remote = byId.get(String(pair.remoteCandidateId));
		const lt = String(local?.candidateType ?? '');
		const rt = String(remote?.candidateType ?? '');
		const rawRtt = pair.currentRoundTripTime;
		const rttMs =
			typeof rawRtt === 'number' && Number.isFinite(rawRtt) && rawRtt > 0
				? Math.max(1, Math.round(rawRtt * 1000))
				: null;

		const localProto = String(local?.protocol ?? '').toLowerCase();
		const localRelayProtocol =
			lt === 'relay' && typeof local?.relayProtocol === 'string' && local.relayProtocol
				? local.relayProtocol.toLowerCase()
				: null;

		if (lt === 'relay' || rt === 'relay') {
			let transportDetail = 'TURN';
			if (localRelayProtocol === 'tls' || localRelayProtocol === 'tcp') {
				transportDetail = 'TURN TCP/TLS';
			} else if (localRelayProtocol === 'udp') {
				transportDetail = 'TURN UDP';
			}
			return { connectionType: 'Secure Relay', transportDetail, localRelayProtocol, rttMs };
		}
		if (lt === 'host' && rt === 'host') {
			return {
				connectionType: 'Local network',
				transportDetail: localProto ? localProto.toUpperCase() : 'UDP',
				localRelayProtocol: null,
				rttMs
			};
		}
		if (lt || rt) {
			return {
				connectionType: 'Direct P2P',
				transportDetail: localProto ? localProto.toUpperCase() : 'UDP',
				localRelayProtocol: null,
				rttMs
			};
		}
		return { connectionType: 'Unknown', transportDetail: null, localRelayProtocol: null, rttMs };
	} catch {
		return { connectionType: 'Unknown', transportDetail: null, localRelayProtocol: null, rttMs: null };
	}
}

export async function detectConnectionType(
	pc: RTCPeerConnection
): Promise<ConnectionTypeLabel> {
	return (await detectConnectionDetails(pc)).connectionType;
}

/** Ephemeral in-memory handoff between Home page Freeze setup and `/f#<room>` Host room (never uses localStorage!). */
export interface PendingHostRoomHandoff {
	roomId: string;
	hostToken: string;
	hostPeerId: string;
	shareUrl: string;
	pinOrPassword: string;
	connectionMode: string;
	fallbackEnabled: boolean;
	iceServers: RTCIceServer[];
	files: SelectedFileItem[];
}

/** Tab-scoped non-PIN host room capability stored in sessionStorage so hard reloads never drop Host into Guest mode. */
export interface SessionHostRoomMeta {
	roomId: string;
	hostToken: string;
	hostPeerId: string;
	shareUrl: string;
	connectionMode: string;
	fallbackEnabled: boolean;
	iceServers: RTCIceServer[];
}

const HOST_HANDOFF_KEY = '__icedPendingHostRoom';

function sessionMetaKey(roomId: string): string {
	return `iced_host_meta_${roomId}`;
}

let pendingHandoff: PendingHostRoomHandoff | null = null;

function stripIceCredentials(servers: RTCIceServer[]): RTCIceServer[] {
	return servers.map((s) => ({ urls: s.urls }));
}

export function setPendingHostRoom(data: PendingHostRoomHandoff): void {
	pendingHandoff = data;
	if (typeof window !== 'undefined') {
		(window as unknown as Record<string, unknown>)[HOST_HANDOFF_KEY] = data;
		try {
			const meta: SessionHostRoomMeta = {
				roomId: data.roomId,
				hostToken: data.hostToken,
				hostPeerId: data.hostPeerId,
				shareUrl: data.shareUrl,
				connectionMode: data.connectionMode,
				fallbackEnabled: data.fallbackEnabled,
				iceServers: stripIceCredentials(data.iceServers)
			};
			window.sessionStorage.setItem(sessionMetaKey(data.roomId), JSON.stringify(meta));
		} catch {
			// sessionStorage may be blocked in strict private contexts
		}
	}
}

export function getPendingHostRoom(roomId: string): PendingHostRoomHandoff | null {
	if (pendingHandoff && pendingHandoff.roomId === roomId) {
		if (typeof window !== 'undefined') {
			delete (window as unknown as Record<string, unknown>)[HOST_HANDOFF_KEY];
		}
		return pendingHandoff;
	}
	if (typeof window !== 'undefined') {
		const winObj = window as unknown as Record<string, unknown>;
		const winVal = winObj[HOST_HANDOFF_KEY] as PendingHostRoomHandoff | undefined;
		if (winVal && winVal.roomId === roomId) {
			pendingHandoff = winVal;
			delete winObj[HOST_HANDOFF_KEY];
			return winVal;
		}
	}
	return null;
}

export function getSessionHostRoomMeta(roomId: string): SessionHostRoomMeta | null {
	if (typeof window === 'undefined') return null;
	try {
		const raw = window.sessionStorage.getItem(sessionMetaKey(roomId));
		if (!raw) return null;
		const parsed = JSON.parse(raw) as SessionHostRoomMeta;
		if (parsed && parsed.roomId === roomId && parsed.hostToken) {
			return parsed;
		}
	} catch {
		// ignore
	}
	return null;
}

export function clearPendingHostRoom(roomId?: string): void {
	if (!roomId || pendingHandoff?.roomId === roomId) {
		pendingHandoff = null;
	}
	if (typeof window !== 'undefined') {
		const winObj = window as unknown as Record<string, unknown>;
		const winVal = winObj[HOST_HANDOFF_KEY] as PendingHostRoomHandoff | undefined;
		if (!roomId || winVal?.roomId === roomId) {
			delete winObj[HOST_HANDOFF_KEY];
		}
		if (roomId) {
			try {
				window.sessionStorage.removeItem(sessionMetaKey(roomId));
			} catch {
				// ignore
			}
		}
	}
}

export function consumePendingHostRoom(roomId: string): PendingHostRoomHandoff | null {
	return getPendingHostRoom(roomId);
}

/**
 * Streaming PQ-encrypted Host sender with:
 * - Multi-PeerConnection dynamic work-pull striping (1 primary lane + adaptive parallel lanes)
 * - Bounded reorder window so mobile receivers never exceed ~2 MiB reorder memory
 * - Receiver-confirmed goodput & adaptive no-progress ACK watchdog
 * - Clean retransmission on healthy lanes if a secondary lane drops
 */
export class HostFileSender {
	private paused = false;
	private cancelled = false;
	private resumeResolvers: Array<() => void> = [];
	private wakeResolvers: Array<() => void> = [];
	private flowCreditBytes = INITIAL_FLOW_CREDIT_BYTES;
	private receivedAck: { files: number; bytes: number } | null = null;
	private ackResolver: ((ack: { files: number; bytes: number }) => void) | null = null;
	private ackRejecter: ((err: Error) => void) | null = null;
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
	private cumulativeDiscards = 0;
	private ctrlFramesReceived = 0;
	private remoteRelayProtocol: string | null = null;
	// Separate progress watchdog clocks so reverse control frames never mask a stalled forward data path
	private lastUniqueAuthAt = 0;
	private lastContiguousAt = 0;
	private lastControlAt = 0;
	private lastWireDrainAt = 0;
	private manifestReady = false;
	private dedicatedControlLane = false;
	private hasEverOpenedBulkLane = false;
	private zeroBulkLanesSince = 0;
	private lastZeroBulkReplaceReqAt = 0;
	private onRequestLaneReplacement?: (laneId: number, reason: string) => boolean | void;
	private negotiatedMaxCreditBytes = INITIAL_FLOW_CREDIT_BYTES;
	private negotiatedMaxReorderBytes = MOBILE_MAX_REORDER_BYTES;
	private negotiatedMaxReorderChunks = MAX_REORDER_WINDOW_CHUNKS;
	private transportLost = false;
	private currentTotalBytes = 0;
	private currentGoodputBps = 0;
	private currentEtaSeconds = 0;
	private currentHighWater = RELAY_INIT_HIGH_WATER;
	private currentCachedConn: ConnectionDetails = {
		connectionType: 'Connecting',
		transportDetail: null,
		localRelayProtocol: null,
		rttMs: null
	};
	private currentTransportLabel: string | null = null;
	private recoveryActive = false;
	private fileTransitionActive = false;
	private lastBlockedSampleAt = 0;
	private paceBlockedMs = 0;
	private bufferBlockedMs = 0;
	private outstandingBlockedMs = 0;
	private creditBlockedMs = 0;
	private reorderBlockedMs = 0;
	private blockedWindowTotalMs = 0;
	private lastWaitSummary = '0/0/0/0/0';
	private lastCleanPeakDecayAt = 0;

	// Active parallel lanes (lane 0 = dedicated control plane for >=4 MiB; lanes 1..8 = disposable bulk lanes)
	private lanes = new Map<number, ActiveLane>();
	private lastObservedLaneAuthBytes = new Map<number, number>();
	// Single global map of genuinely unconfirmed (non-contiguous & non-SACKed) chunks
	private outstandingChunks = new Map<string, OutstandingChunkRecord>();
	private retryChunks: Array<{ fileId: number; chunkIndex: number; bytes: Uint8Array; isFinal: boolean }> = [];
	private retryKeys = new Set<string>();
	private lastTelemetry: TransferTelemetry | null = null;
	private progressCb: ((t: TransferTelemetry) => void) | null = null;

	private wakeAll(): void {
		const list = this.wakeResolvers.splice(0);
		for (const fn of list) fn();
	}

	private getLastRealProgressAt(): number {
		return Math.max(this.lastUniqueAuthAt, this.lastContiguousAt, this.lastWireDrainAt);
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
		nextBlockedBy: 'none' | 'pace' | 'buffer' | 'outstanding' | 'credit' | 'reorder' | 'paused'
	): void {
		// Attribute the elapsed interval since the previous transition to the PREVIOUS blocked state!
		if (this.lastBlockedSampleAt > 0) {
			const dt = Math.max(0, Math.min(250, now - this.lastBlockedSampleAt));
			this.blockedWindowTotalMs += dt;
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
		this.currentBlockedBy = nextBlockedBy;
	}

	/**
	 * Advance a bulk lane's smooth wire pacing deadline using a bounded token bucket.
	 * Prevents multi-frame burst dumps into Chromium's UDP/TCP socket while allowing up to
	 * ~4ms burst smoothing so JS timer granularity never artificially caps 10+ MiB/s Direct lanes!
	 */
	private advanceLanePacing(lane: ActiveLane, wireBytes: number, now: number): void {
		if (lane.laneId === 0 || lane.pacingRateBps <= 0) return;
		const frameDelayMs = (wireBytes / lane.pacingRateBps) * 1000;
		const burstAllowanceMs = Math.min(4, frameDelayMs * 1.5);
		const floorTs = now - burstAllowanceMs;
		lane.nextSendAllowedAt = Math.max(floorTs, lane.nextSendAllowedAt) + frameDelayMs;
	}

	/**
	 * Record an authentic first-attempt chunk delivery latency (send -> SACK/contiguous confirmation)
	 * and maintain fast O(1) rolling p25/p50 percentiles for skew-aware scheduling.
	 */
	private recordLaneAckLatency(lane: ActiveLane, latencyMs: number): void {
		if (!Number.isFinite(latencyMs) || latencyMs <= 0) return;
		const clamped = Math.min(10_000, Math.round(latencyMs));
		lane.ackLatenciesMs.push(clamped);
		if (lane.ackLatenciesMs.length > 24) {
			lane.ackLatenciesMs.shift();
		}
		if (lane.ackLatenciesMs.length >= 4) {
			const sorted = [...lane.ackLatenciesMs].sort((a, b) => a - b);
			lane.ackP25Ms = sorted[Math.floor((sorted.length - 1) * 0.25)];
			lane.ackP50Ms = sorted[Math.floor((sorted.length - 1) * 0.5)];
		}
	}

	/**
	 * Compute per-lane unconfirmed outstanding chunk cap strictly from BASE propagation RTT (`minRttMs`)
	 * + receiver SACK coalescing (NEVER queue-inflated loaded RTT or standing-queue ackP25, which create
	 * a positive-feedback loop that fills hidden OS/TCP buffers to 1000ms+ and exhausts mobile reorder lead!).
	 */
	private getLaneOutstandingLimit(lane: ActiveLane): number {
		if (lane.laneId === 0) return 256;
		const ct = this.currentCachedConn.connectionType;
		const isDirect = ct === 'Local network' || ct === 'Direct P2P';
		const isTcpTurn =
			ct === 'Secure Relay' &&
			(this.currentCachedConn.localRelayProtocol === 'tls' ||
				this.currentCachedConn.localRelayProtocol === 'tcp' ||
				this.remoteRelayProtocol === 'tls' ||
				this.remoteRelayProtocol === 'tcp' ||
				this.currentCachedConn.transportDetail === 'TURN TCP/TLS');
		const hasDelivered = lane.lastAuthBytes > lane.initialAuthBytes;
		if (!hasDelivered) {
			// Gentle cold-start unconfirmed budget until this incarnation proves real delivery (~1 RTT)
			return isDirect ? 16 : 12;
		}
		const baseRttMs =
			lane.minRttMs ?? lane.rttMs ?? this.currentCachedConn.rttMs ?? (isDirect ? 80 : 200);
		const baseRttSec = Math.max(0.025, Math.min(0.6, baseRttMs / 1000));
		// Propagation RTT * 1.35 + 150ms receiver SACK coalescing window
		const baseFeedbackSec = Math.max(0.22, baseRttSec * 1.35 + 0.15);
		const estRate = Math.max(
			lane.recentAuthRateBps,
			lane.cleanPeakRateBps * 0.75,
			isTcpTurn ? 384 * 1024 : 512 * 1024
		);
		const target = Math.ceil((estRate * baseFeedbackSec * 1.25) / CHUNK_PAYLOAD_BYTES);
		if (isTcpTurn) return Math.max(14, Math.min(36, target));
		if (isDirect) return Math.max(20, Math.min(96, target));
		return Math.max(12, Math.min(48, target));
	}

	private countOutstandingForLane(laneId: number): number {
		let n = 0;
		for (const rec of this.outstandingChunks.values()) {
			if (rec.lastLaneId === laneId) n += 1;
		}
		return n;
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
		session: AsyncTransferSession
	): void {
		if (this.cancelled || laneId === 0 || dc.readyState !== 'open') return;
		const existing = this.lanes.get(laneId);
		if (existing && !existing.closed) {
			this.detachLane(laneId);
		}
		const now = performance.now();
		const tcpTurn =
			this.currentCachedConn.connectionType === 'Secure Relay' &&
			(this.currentCachedConn.localRelayProtocol === 'tls' ||
				this.currentCachedConn.localRelayProtocol === 'tcp' ||
				this.remoteRelayProtocol === 'tls' ||
				this.remoteRelayProtocol === 'tcp' ||
				this.currentCachedConn.transportDetail === 'TURN TCP/TLS');
		const initMarks = getBackpressureWatermarks(
			this.currentCachedConn.connectionType,
			0,
			null,
			1,
			tcpTurn
		);
		const baselineAuthBytes = this.lastObservedLaneAuthBytes.get(laneId) ?? 0;
		const onLow = () => this.wakeAll();
		const onDrop = () => this.detachLane(laneId);
		const isDirectRoute =
			this.currentCachedConn.connectionType === 'Local network' ||
			this.currentCachedConn.connectionType === 'Direct P2P';
		const lane: ActiveLane = {
			laneId,
			pc,
			dc,
			session,
			closed: false,
			draining: false,
			health: 'healthy',
			openedAt: now,
			lastSentAt: 0,
			initialAuthBytes: baselineAuthBytes,
			lastAuthBytes: baselineAuthBytes,
			lastAuthProgressAt: now,
			lastHealthyRateAt: now,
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
			discardCeilingHw: tcpTurn
				? RELAY_TCP_MAX_HIGH_WATER
				: isDirectRoute
					? DIRECT_MAX_HIGH_WATER
					: RELAY_MAX_HIGH_WATER,
			pacingRateBps: tcpTurn
				? RELAY_TCP_INIT_PACING_BPS
				: isDirectRoute
					? DIRECT_COLD_PACING_BPS
					: RELAY_UDP_INIT_PACING_BPS,
			nextSendAllowedAt: now,
			lastPacingAdjustAt: now,
			reservedWireBytes: 0,
			// Start freshly opened bulk lanes gently (64 KiB on TURN TCP/TLS, 128 KiB on cold Direct P2P)
			// so a cold TCP/SCTP/UDP association NEVER dumps 512 KiB into Chromium's IpcPacketSocket!
			highWater: isDirectRoute ? DIRECT_COLD_HIGH_WATER : initMarks.high,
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
		this.lanes.set(laneId, lane);
		this.hasEverOpenedBulkLane = true;
		this.zeroBulkLanesSince = 0;
		dc.addEventListener('bufferedamountlow', onLow);
		dc.addEventListener('close', onDrop);
		dc.addEventListener('error', onDrop);
		this.wakeAll();
	}

	/** Gracefully detach a dropped secondary lane and requeue ONLY genuinely missing (non-SACKed) chunks onto healthy lanes. */
	detachLane(laneId: number): void {
		if (laneId === 0) return;
		const lane = this.lanes.get(laneId);
		if (!lane || lane.closed) return;
		lane.closed = true;
		lane.reservedWireBytes = 0;
		lane.detachListeners?.();
		this.lanes.delete(laneId);
		const missing: OutstandingChunkRecord[] = [];
		for (const rec of this.outstandingChunks.values()) {
			if (rec.lastLaneId === laneId) {
				// Disown orphaned chunks from the closed incarnation so a freshly spawned
				// replacement on the same laneId NEVER inherits stale stall blame!
				rec.lastLaneId = -1;
				if (!this.isChunkAlreadyConfirmed(rec.fileId, rec.chunkIndex)) {
					missing.push(rec);
				}
			}
		}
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
			!this.cancelled
		) {
			const now = performance.now();
			if (this.zeroBulkLanesSince === 0) {
				this.zeroBulkLanesSince = now;
			}
			this.lastZeroBulkReplaceReqAt = now;
			this.onRequestLaneReplacement?.(laneId, 'all_bulk_lanes_lost');
		}
		this.wakeAll();
	}

	markTransportLost(): void {
		// Never mark an already receiver-confirmed completed transfer as lost/cancelled if receiver closes tab right after ACK!
		if (this.receivedAck) return;
		this.transportLost = true;
		this.cancel();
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
			this.countOutstandingForLane(laneId) === 0 &&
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

	/** True when L0 is strictly reserved for control frames (with controlled L0 fallback if all bulk lanes stay dead > 4s). */
	isControlPlaneDedicated(): boolean {
		if (!this.dedicatedControlLane) return false;
		if (this.getActiveBulkLaneCount() > 0) return true;
		if (!this.hasEverOpenedBulkLane) return false;
		if (this.zeroBulkLanesSince === 0) return true;
		return performance.now() - this.zeroBulkLanesSince < 4_000;
	}

	private applyNegotiatedReceiverLimits(initialCreditBytes: unknown, maxReorderBytes: unknown): void {
		if (typeof maxReorderBytes === 'number' && maxReorderBytes >= 512 * 1024) {
			const clampedReorderBytes = Math.min(DESKTOP_MAX_REORDER_BYTES, Math.floor(maxReorderBytes));
			this.negotiatedMaxReorderBytes = clampedReorderBytes;
			this.negotiatedMaxReorderChunks = Math.max(
				64,
				Math.floor(clampedReorderBytes / CHUNK_PAYLOAD_BYTES)
			);
		}
		if (typeof initialCreditBytes === 'number' && initialCreditBytes >= 1024 * 1024) {
			const negotiatedCredit = Math.min(
				DESKTOP_FLOW_CREDIT_BYTES,
				Math.floor(initialCreditBytes)
			);
			const delta = negotiatedCredit - this.negotiatedMaxCreditBytes;
			this.negotiatedMaxCreditBytes = negotiatedCredit;
			if (delta > 0) {
				this.flowCreditBytes += delta;
			} else if (delta < 0) {
				// Respect conservative mobile receiver memory budgets immediately
				this.flowCreditBytes = Math.min(this.flowCreditBytes, negotiatedCredit);
			}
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
		this.recordBlockedSample(now, this.currentBlockedBy);
		const totalW = Math.max(1, this.blockedWindowTotalMs);
		const transportWaitMs = this.paceBlockedMs + this.bufferBlockedMs + this.outstandingBlockedMs;
		const demandRatio =
			this.blockedWindowTotalMs >= 100 ? Math.min(1, transportWaitMs / totalW) : 0;
		this.lastWaitSummary = `${Math.round((this.paceBlockedMs / totalW) * 100)}/${Math.round((this.bufferBlockedMs / totalW) * 100)}/${Math.round((this.outstandingBlockedMs / totalW) * 100)}/${Math.round((this.creditBlockedMs / totalW) * 100)}/${Math.round((this.reorderBlockedMs / totalW) * 100)}`;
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
		this.paused = false;
		const now = performance.now();
		this.lastUniqueAuthAt = now;
		this.lastContiguousAt = now;
		this.lastWireDrainAt = now;
		if (this.lastTelemetry && this.progressCb && this.lastTelemetry.state === 'paused') {
			this.lastTelemetry = { ...this.lastTelemetry, state: 'transferring' };
			this.progressCb(this.lastTelemetry);
		}
		const list = this.resumeResolvers.splice(0);
		for (const fn of list) fn();
		this.wakeAll();
	}

	cancel(): void {
		// Once the receiver has cryptographically acknowledged 100% of files & bytes (or already completed),
		// closing the receiver tab / signaling socket must NEVER overwrite a completed transfer to 'cancelled'!
		if (this.receivedAck || this.lastTelemetry?.state === 'completed') return;
		this.cancelled = true;
		if (this.lastTelemetry && this.progressCb) {
			this.lastTelemetry = { ...this.lastTelemetry, state: 'cancelled', currentSpeedBps: 0 };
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
		if (opened.header.frame_type !== FRAME_CONTROL) return;
		const msg = JSON.parse(new TextDecoder().decode(opened.plaintext)) as {
			type?: string;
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
			relay_protocol?: string | null;
			max_reorder_bytes?: number;
			initial_credit_bytes?: number;
			completed_file_ids?: unknown;
			byte_offset?: unknown;
			expected_chunk_index?: unknown;
			prefix_sha256_hex?: unknown;
		};

		const now = performance.now();
		this.lastControlAt = now;

		if (msg.type === 'manifest_ready') {
			this.manifestReady = true;
			this.lastUniqueAuthAt = now;
			this.lastContiguousAt = now;
			this.applyNegotiatedReceiverLimits(msg.initial_credit_bytes, msg.max_reorder_bytes);
			this.wakeAll();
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
					if (!Number.isInteger(lid) || typeof rawBytes !== 'number' || rawBytes < 0) continue;
					const prevObserved = this.lastObservedLaneAuthBytes.get(lid) ?? 0;
					if (rawBytes > prevObserved) {
						this.lastObservedLaneAuthBytes.set(lid, rawBytes);
					}
					const lane = this.lanes.get(lid);
					if (!lane || lane.closed) continue;
					if (rawBytes > lane.lastAuthBytes) {
						lane.lastAuthBytes = rawBytes;
						lane.lastAuthProgressAt = now;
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
					if (lane.recentAuthRateBps >= 32 * 1024) {
						lane.lastHealthyRateAt = now;
					}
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

				for (const [k, rec] of this.outstandingChunks.entries()) {
					if (rec.fileId !== msgFileId) continue;
					const confirmedContig = rec.chunkIndex < msgContig;
					const confirmedSack =
						sackBytes !== null && isBitmapBitSet(sackBytes, rec.chunkIndex - sackBase);
					if (confirmedContig || confirmedSack) {
						if (rec.attempts === 1 && !this.fileTransitionActive && !this.recoveryActive) {
							const ackLane = this.lanes.get(rec.lastLaneId);
							if (ackLane && !ackLane.closed && now >= rec.lastSentAt) {
								this.recordLaneAckLatency(ackLane, now - rec.lastSentAt);
							}
						}
						this.outstandingChunks.delete(k);
						this.retryKeys.delete(k);
					}
				}
			}

			if (typeof msg.relay_protocol === 'string' && msg.relay_protocol) {
				this.remoteRelayProtocol = msg.relay_protocol;
			}
			this.wakeAll();
		} else if (msg.type === 'file_complete_ack' && typeof msg.file_id === 'number') {
			this.completedFileAckSet.add(msg.file_id);
			this.lastUniqueAuthAt = now;
			this.lastContiguousAt = now;
			for (const [k, rec] of this.outstandingChunks.entries()) {
				if (rec.fileId === msg.file_id) {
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
		const rtt =
			typeof this.currentCachedConn.rttMs === 'number' && this.currentCachedConn.rttMs > 0
				? this.currentCachedConn.rttMs
				: 200;
		const suspectThresholdMs = Math.max(2_000, Math.min(5_000, rtt * 7));
		const quarantineThresholdMs = Math.max(4_000, Math.min(8_000, rtt * 15));
		const soloDeadThresholdMs = 8_000; // Only quarantine the LAST remaining bulk lane after 8s of total silence
		const rescueCooldownMs = Math.max(900, Math.min(2_500, rtt * 4));
		const replaceAfterQuarantineMs = 3_000;

		// Check if at least one bulk lane is actively delivering authenticated bytes recently
		let deliveringBulkLanes = 0;
		for (const lane of this.lanes.values()) {
			if (
				lane.laneId > 0 &&
				!lane.closed &&
				!lane.draining &&
				lane.health !== 'quarantined' &&
				lane.dc.readyState === 'open' &&
				lane.lastAuthBytes > 0 &&
				nowMs - lane.lastAuthProgressAt <= 2_500
			) {
				deliveringBulkLanes += 1;
			}
		}

		// Map oldest genuinely missing chunk AND total unconfirmed chunks per lane in one single pass
		const oldestByLane = new Map<number, number>();
		const outCountByLane = new Map<number, number>();
		for (const rec of this.outstandingChunks.values()) {
			if (rec.lastLaneId > 0) {
				outCountByLane.set(rec.lastLaneId, (outCountByLane.get(rec.lastLaneId) ?? 0) + 1);
			}
			if (rec.fileId !== currentFileId || rec.lastLaneId <= 0) continue;
			const owner = this.lanes.get(rec.lastLaneId);
			if (!owner || owner.closed || rec.lastSentAt < owner.openedAt) continue;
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
			const laneAgeMs = nowMs - lane.openedAt;
			const oldestTs = oldestByLane.get(lane.laneId);
			const missingAgeMs = oldestTs !== undefined ? nowMs - oldestTs : 0;
			const authIdleMs = nowMs - lane.lastAuthProgressAt;
			const hasOtherDelivering =
				deliveringBulkLanes > (lane.lastAuthBytes > 0 && authIdleMs <= 2_500 ? 1 : 0);
			const otherHealthyBulkCount =
				this.getActiveBulkLaneCount() - (lane.health !== 'quarantined' ? 1 : 0);
			const effectiveQuarantineMs =
				otherHealthyBulkCount > 0 ? quarantineThresholdMs : soloDeadThresholdMs;

			// Never judge or quarantine a freshly opened bulk lane during its startup grace window!
			const pastStartupGrace = laneAgeMs >= quarantineThresholdMs;
			const singleFrameWire = CHUNK_PAYLOAD_BYTES + FRAME_WIRE_OVERHEAD_BYTES;
			// Exact admission-consistent pressure check (closes blind spot when bufferedAmount sits just below highWater!)
			const pressureBlocked =
				lane.dc.bufferedAmount + lane.reservedWireBytes + singleFrameWire > lane.highWater;
			const stuckBuffered =
				pastStartupGrace &&
				pressureBlocked &&
				lane.lastSentAt >= lane.openedAt &&
				authIdleMs >= effectiveQuarantineMs;
			// Detect dcSCTP 1-MTU/RTT fast-recovery trap (~5.8-24 KiB/s crawl while buffer remains pressure-blocked)
			const collapsedCrawl =
				pastStartupGrace &&
				pressureBlocked &&
				lane.lastSentAt >= lane.openedAt &&
				lane.recentAuthRateBps < 28 * 1024 &&
				nowMs - lane.lastHealthyRateAt >= effectiveQuarantineMs;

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
					collapsedCrawl ||
					(pastStartupGrace &&
						oldestTs !== undefined &&
						missingAgeMs >= suspectThresholdMs &&
						authIdleMs >= Math.max(1_500, rtt * 5) &&
						(hasOtherDelivering || authIdleMs >= effectiveQuarantineMs))
				) {
					if (lane.health === 'healthy') {
						lane.health = 'suspect';
						const minHw =
							this.currentCachedConn.connectionType === 'Local network' ||
							this.currentCachedConn.connectionType === 'Direct P2P'
								? DIRECT_MIN_HIGH_WATER
								: RELAY_MIN_HIGH_WATER;
						lane.highWater = Math.max(minHw, Math.floor(lane.highWater * 0.75));
					}
					if (
						stuckBuffered ||
						collapsedCrawl ||
						missingAgeMs >= effectiveQuarantineMs ||
						authIdleMs >= effectiveQuarantineMs
					) {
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
			const replaceDelayMs = this.getActiveBulkLaneCount() === 0 ? 0 : replaceAfterQuarantineMs;
			if (
				lane.health === 'quarantined' &&
				!lane.replacementRequested &&
				lane.quarantinedAt > 0 &&
				nowMs - lane.quarantinedAt >= replaceDelayMs
			) {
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
			!this.cancelled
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
			for (const rec of this.outstandingChunks.values()) {
				if (rec.fileId !== currentFileId) continue;
				if (this.retryKeys.has(rec.key)) continue;
				const owner = this.lanes.get(rec.lastLaneId);
				const ownerImpaired =
					!owner ||
					owner.closed ||
					owner.health === 'quarantined' ||
					owner.health === 'suspect';
				const ownerOutBytes =
					owner && !owner.closed ? (outCountByLane.get(owner.laneId) ?? 0) * CHUNK_PAYLOAD_BYTES : 0;
				const ownerInFlightBytes =
					owner && !owner.closed ? Math.max(owner.dc.bufferedAmount, ownerOutBytes) : 0;
				const ownerRate =
					owner && !owner.closed
						? Math.max(owner.recentAuthRateBps, owner.cleanPeakRateBps * 0.7, 64 * 1024)
						: 64 * 1024;
				const ownerDrainMs =
					owner && !owner.closed ? Math.min(4_500, (ownerInFlightBytes / ownerRate) * 1000) : 600;
				const ageMs = nowMs - rec.lastSentAt;
				if (ownerImpaired || atEof) {
					const cooldown = ownerImpaired
						? rescueCooldownMs
						: Math.max(1_000, Math.min(3_500, rtt * 4 + ownerDrainMs * 0.8));
					if (ageMs >= cooldown) {
						impairedCandidates.push(rec);
					}
				} else if (nearReorderPressure && rec.chunkIndex < this.receiverContiguousChunkIndex + 4) {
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
			const onClose = () => done(new Error('Primary DataChannel closed during transfer.'));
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
		while (this.retryChunks.length > 0 && !this.cancelled) {
			if (
				targetLane.closed ||
				(targetLane.health as ActiveLane['health']) === 'quarantined' ||
				targetLane.dc.readyState !== 'open'
			) {
				break;
			}
			const nextItem = this.retryChunks[0];
			const nextWireBytes = nextItem.bytes.byteLength + FRAME_WIRE_OVERHEAD_BYTES;
			if (!this.laneCanAdmitWire(targetLane, retryHighWater, nextWireBytes)) {
				targetLane.dc.bufferedAmountLowThreshold = Math.max(0, retryHighWater - nextWireBytes);
				break;
			}
			// Respect unified per-lane pacing gate on ALL bulk lanes so retries never burst-overflow!
			const nowGate = performance.now();
			if (targetLane.laneId > 0 && nowGate < targetLane.nextSendAllowedAt) {
				break;
			}
			const item = this.retryChunks.shift()!;
			const key = `${item.fileId}:${item.chunkIndex}`;
			this.retryKeys.delete(key);
			// Skip chunks already confirmed contiguously OR selectively ACKed via bitmap!
			if (
				this.isChunkAlreadyConfirmed(item.fileId, item.chunkIndex) ||
				!this.outstandingChunks.has(key)
			) {
				continue;
			}

			targetLane.reservedWireBytes += nextWireBytes;
			let wire: Uint8Array;
			try {
				await this.maybeRekeyLane(targetLane, retryHighWater, lowWater);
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
				existing.lastLaneId = targetLane.laneId;
				existing.attempts += 1;
			}
			targetLane.lastSentAt = now;
			this.advanceLanePacing(targetLane, nextWireBytes, now);
			// Logical credit was already charged when this chunk was first sent — do NOT deduct again!
			targetLane.dc.send(wire as unknown as ArrayBufferView<ArrayBuffer>);
			sentAny = true;
		}
		return sentAny;
	}

	private async waitForFileCompleteAck(
		primaryDc: RTCDataChannel,
		fileId: number,
		highWater: number,
		lowWater: number
	): Promise<void> {
		while (!this.completedFileAckSet.has(fileId) && !this.cancelled) {
			if (primaryDc.readyState !== 'open') {
				throw new Error('Primary DataChannel closed while confirming file completion.');
			}
			const now = performance.now();
			// Keep lane health & missing-chunk recovery active all the way through EOF!
			this.evaluateLaneHealthAndRecovery(now, fileId, 0, true);
			if (this.retryChunks.length > 0) {
				const retryHw = Math.max(highWater, 256 * 1024);
				// Prefer healthy bulk lanes first; fall back to L0 ONLY if no bulk lane is healthy & open
				const retryLane = this.selectReadyLane(
					retryHw,
					Math.floor(retryHw / 2),
					true,
					CHUNK_PAYLOAD_BYTES + FRAME_WIRE_OVERHEAD_BYTES
				);
				if (retryLane) {
					await this.drainRetriesOnLane(retryLane, retryHw, Math.floor(retryHw / 2));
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
				const onClose = () => finish(new Error('DataChannel closed before file confirmation.'));
				const tmr = unthrottledSetTimeout(() => {
					if (
						!this.paused &&
						performance.now() - this.getLastRealProgressAt() > NO_PROGRESS_WATCHDOG_MS
					) {
						finish(new Error('Timed out waiting for receiver file confirmation (no progress).'));
					} else {
						finish();
					}
				}, 200);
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
		expectedBytes: number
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

		const now0 = performance.now();
		this.lastWireDrainAt = now0;
		let lastBufferedTotal = this.totalBufferedBytes();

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

			// Adaptive no-progress watchdog: never times out slow transfers that are actively draining!
			const watchdog = unthrottledSetInterval(() => {
				if (this.cancelled) {
					finish(undefined, new Error('Transfer cancelled.'));
					return;
				}
				const curBuffered = this.totalBufferedBytes();
				if (curBuffered < lastBufferedTotal) {
					lastBufferedTotal = curBuffered;
					this.lastWireDrainAt = performance.now();
				}
				if (performance.now() - this.getLastRealProgressAt() > NO_PROGRESS_WATCHDOG_MS) {
					finish(
						undefined,
						new Error('Timed out waiting for receiver completion acknowledgment (no progress for 45s).')
					);
				}
			}, 1000);

			const onClose = () => {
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
			const timer = setTimeout(() => finish(null), RESUME_HANDSHAKE_TIMEOUT_MS);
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
		const expectedChunkIdx = Math.ceil(req.byte_offset / chunkPayloadBytes);
		if (
			!Number.isSafeInteger(req.expected_chunk_index) ||
			req.expected_chunk_index !== expectedChunkIdx
		) {
			return null;
		}

		if (req.byte_offset > 0) {
			if (!createSha256 || !/^[0-9a-f]{64}$/i.test(req.prefix_sha256_hex)) {
				return null;
			}
			const expectedHex = await computeFilePrefixSha256(
				activeFile.file,
				req.byte_offset,
				createSha256
			);
			if (expectedHex.toLowerCase() !== req.prefix_sha256_hex.toLowerCase()) {
				return null;
			}
		} else if (req.expected_chunk_index !== 0) {
			return null;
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
		while (!this.cancelled && !lane.closed && lane.dc.bufferedAmount > lowWater) {
			await this.waitForWake(primary.dc, 100);
		}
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
		wireBytes = CHUNK_PAYLOAD_BYTES + FRAME_WIRE_OVERHEAD_BYTES,
		_enforcePacing = true,
		ignoreOutCap = false
	): ActiveLane | null {
		const dedicatedCtrl = allowSecondary && this.isControlPlaneDedicated();
		const now = performance.now();
		// Single pass to count unconfirmed chunks per lane
		const outByLane = new Map<number, number>();
		for (const rec of this.outstandingChunks.values()) {
			if (rec.lastLaneId > 0) {
				outByLane.set(rec.lastLaneId, (outByLane.get(rec.lastLaneId) ?? 0) + 1);
			}
		}
		const baselineRate =
			this.currentCachedConn.connectionType === 'Secure Relay' ? 512 * 1024 : 1024 * 1024;
		const reorderLeadNow =
			this.currentSendingFileId === this.receiverContiguousFileId
				? Math.max(0, this.currentSendingChunkIndex - this.receiverContiguousChunkIndex)
				: 0;
		const leadRatio =
			this.negotiatedMaxReorderChunks > 0
				? reorderLeadNow / this.negotiatedMaxReorderChunks
				: 0;

		const healthyCandidates: Array<{ lane: ActiveLane; score: number; baseRttSec: number }> = [];
		let bestSuspect: ActiveLane | null = null;
		let bestSuspectScore = Infinity;

		for (const lane of this.lanes.values()) {
			if (lane.closed || lane.draining || lane.health === 'quarantined' || lane.dc.readyState !== 'open') {
				continue;
			}
			if (lane.laneId === 0 && dedicatedCtrl) continue;
			if (lane.laneId > 0 && (!allowSecondary || !this.manifestReady)) continue;

			// Unified feedback-controlled pacing on ALL bulk lanes (TURN TCP/TLS, TURN UDP, AND Direct P2P)!
			if (lane.laneId > 0 && now < lane.nextSendAllowedAt) {
				continue;
			}

			const outCnt = outByLane.get(lane.laneId) ?? 0;
			if (!ignoreOutCap && lane.laneId > 0 && outCnt >= this.getLaneOutstandingLimit(lane)) {
				continue;
			}

			const laneHw = lane.laneId > 0 ? lane.highWater : highWater;
			lane.dc.bufferedAmountLowThreshold = Math.max(0, laneHw - wireBytes);
			if (this.laneCanAdmitWire(lane, laneHw, wireBytes)) {
				// Skew-aware Expected Completion Time (ECT) using base RTT + measured application ACK excess delay:
				const outBytes = outCnt * CHUNK_PAYLOAD_BYTES;
				const queuedBytes = Math.max(lane.dc.bufferedAmount + lane.reservedWireBytes, outBytes);
				const effRate = Math.max(lane.recentAuthRateBps, lane.cleanPeakRateBps * 0.45, baselineRate * 0.5);
				const baseRttMs = lane.minRttMs ?? lane.rttMs ?? this.currentCachedConn.rttMs ?? 120;
				const baseRttSec = Math.max(0.015, baseRttMs / 1000);
				const excessDelaySec =
					lane.ackP50Ms !== null && lane.ackP25Ms !== null
						? Math.max(0, (lane.ackP50Ms - lane.ackP25Ms) / 1000)
						: Math.max(0, ((lane.rttMs ?? baseRttMs) - baseRttMs) / 1000);
				const score = queuedBytes / effRate + baseRttSec * 0.5 + excessDelaySec;
				if (lane.health === 'healthy') {
					healthyCandidates.push({ lane, score, baseRttSec });
				} else if (score < bestSuspectScore) {
					bestSuspect = lane;
					bestSuspectScore = score;
				}
			}
		}

		if (healthyCandidates.length > 0) {
			healthyCandidates.sort((a, b) => a.score - b.score);
			const best = healthyCandidates[0];
			// Under elevated reorder pressure (>=70% lead), avoid assigning NEW work to a heavily skewed lane
			// if its delivery estimate exceeds the fastest sibling by > 1 base RTT (let it drain cleanly!).
			if (leadRatio >= 0.7 && healthyCandidates.length === 1 && !ignoreOutCap) {
				// Check if a faster healthy sibling exists (even if temporarily paced/busy) so we don't freeze lead!
				let bestActiveSiblingScore = Infinity;
				let medianBaseRttSec = best.baseRttSec;
				const rtts: number[] = [];
				for (const other of this.lanes.values()) {
					if (
						other.laneId === 0 ||
						other.laneId === best.lane.laneId ||
						other.closed ||
						other.draining ||
						other.health !== 'healthy' ||
						other.dc.readyState !== 'open'
					) {
						continue;
					}
					const oOut = (outByLane.get(other.laneId) ?? 0) * CHUNK_PAYLOAD_BYTES;
					const oQ = Math.max(other.dc.bufferedAmount + other.reservedWireBytes, oOut);
					const oRate = Math.max(other.recentAuthRateBps, other.cleanPeakRateBps * 0.45, baselineRate * 0.5);
					const oBase = Math.max(0.015, (other.minRttMs ?? other.rttMs ?? this.currentCachedConn.rttMs ?? 120) / 1000);
					rtts.push(oBase);
					const oExcess =
						other.ackP50Ms !== null && other.ackP25Ms !== null
							? Math.max(0, (other.ackP50Ms - other.ackP25Ms) / 1000)
							: Math.max(0, ((other.rttMs ?? oBase * 1000) / 1000) - oBase);
					const oScore = oQ / oRate + oBase * 0.5 + oExcess;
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
			const rekeyWire = await lane.session.sealRekeyAndRatchet();
			lane.dc.send(rekeyWire as unknown as ArrayBufferView<ArrayBuffer>);
		}
	}

	private async waitForManifestReady(primaryDc: RTCDataChannel, timeoutMs = 4_000): Promise<void> {
		const deadline = performance.now() + timeoutMs;
		while (!this.manifestReady && !this.cancelled && performance.now() < deadline) {
			if (primaryDc.readyState !== 'open') {
				throw new Error('Primary DataChannel closed while waiting for receiver readiness.');
			}
			const rem = Math.max(20, Math.min(100, deadline - performance.now()));
			await this.waitForWake(primaryDc, rem);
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
		this.progressCb = onProgress;
		this.dedicatedControlLane = Boolean(options?.dedicatedControlLane);
		this.onRequestLaneReplacement = options?.onRequestLaneReplacement;

		let cachedConn: ConnectionDetails = await detectConnectionDetails(pc);
		this.currentCachedConn = cachedConn;
		let watermarks = getBackpressureWatermarks(cachedConn.connectionType);
		this.currentHighWater = watermarks.high;

		const initNow = performance.now();
		const onPrimaryLow = () => this.wakeAll();
		const primaryLane: ActiveLane = {
			laneId: 0,
			pc,
			dc,
			session,
			closed: false,
			draining: false,
			health: 'healthy',
			openedAt: initNow,
			lastSentAt: 0,
			initialAuthBytes: 0,
			lastAuthBytes: 0,
			lastAuthProgressAt: initNow,
			lastHealthyRateAt: initNow,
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
			discardCeilingHw: RELAY_MAX_HIGH_WATER,
			pacingRateBps: RELAY_TCP_INIT_PACING_BPS,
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

		const chunkPayloadBytes = this.computeSafeChunkPayloadBytes(pc);
		const totalBytes = files.reduce((acc, f) => acc + f.size, 0);
		this.currentTotalBytes = totalBytes;
		const manifest: FileManifest = {
			protocol_version: 1,
			total_files: files.length,
			total_bytes: totalBytes,
			entries: files.map((f) => ({
				file_id: f.fileId,
				relative_path: f.relativePath,
				size: f.size,
				mime_type: f.mimeType || null,
				sha256_hex: null
			}))
		};

		// Deliver fresh single-use resume ticket inside the PQ-encrypted channel
		if (options?.resumeTicket && dc.readyState === 'open') {
			const ticketPayload = new TextEncoder().encode(
				JSON.stringify({ type: 'resume_ticket', ticket: options.resumeTicket })
			);
			const ticketWire = await session.sealFrame(FRAME_CONTROL, 0, 0n, 0, ticketPayload);
			dc.send(ticketWire as unknown as ArrayBufferView<ArrayBuffer>);
		}

		// Optional verified resume negotiation (Spec §11.5: only after fresh PQ rekeying + SHA-256 prefix check)
		let resumePlan: {
			completedSet: Set<number>;
			resumeFileId: number;
			resumeByteOffset: number;
			resumeChunkIndex: number;
			alreadyTransferredBytes: number;
		} | null = null;

		if (options?.expectResumeRequest) {
			const req = await this.waitForResumeRequest(dc);
			if (this.cancelled) return;
			if (req) {
				resumePlan = await this.validateResumeRequest(
					req,
					files,
					chunkPayloadBytes,
					options.createSha256
				);
			}
			if (resumePlan && dc.readyState === 'open') {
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
				dc.send(okWire as unknown as ArrayBufferView<ArrayBuffer>);
			} else if (dc.readyState === 'open') {
				const rejPayload = new TextEncoder().encode(JSON.stringify({ type: 'resume_rejected' }));
				const rejWire = await session.sealFrame(FRAME_CONTROL, 0, 0n, 0, rejPayload);
				dc.send(rejWire as unknown as ArrayBufferView<ArrayBuffer>);
			}
		}

		// Send manifest on fresh transfers
		if (!resumePlan) {
			const manifestBytes = new TextEncoder().encode(JSON.stringify(manifest));
			if (manifestBytes.byteLength > MAX_MANIFEST_BYTES) {
				throw new Error('Manifest exceeds maximum supported size (4 MiB).');
			}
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
				dc.send(sealedManifest as unknown as ArrayBufferView<ArrayBuffer>);
				mOffset = end;
				mIdx += 1n;
			} while (mOffset < manifestBytes.byteLength);
			// Wait for Receiver's authenticated `manifest_ready` (after OPFS/disk sink probe finishes)
			await this.waitForManifestReady(dc, 4_000);
			if (this.cancelled) return;
		}

		// Prewarmed bulk lanes (L1..LN) open in parallel via TURN TCP/TLS (~1.5–4s at 200ms+ RTT);
		// wait up to 8s for the first bulk lane so L0 stays strictly 0K pure control from chunk 0!
		if (this.dedicatedControlLane) {
			await this.waitForFirstBulkLane(dc, 8_000);
			if (this.cancelled) return;
		}

		const startedAt = performance.now();
		this.lastUniqueAuthAt = startedAt;
		this.lastContiguousAt = startedAt;
		this.lastWireDrainAt = startedAt;
		const initialBytes = resumePlan ? resumePlan.alreadyTransferredBytes : 0;
		this.receiverConfirmedBytes = initialBytes;
		this.receiverAuthenticatedBytes = initialBytes;
		let queuedBytes = initialBytes;
		let wireBytes = initialBytes;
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
		let discardPollInFlight = false;
		let lastHwUpTs = startedAt;
		let lastHwDownTs = startedAt;
		const isTcpTurnRoute = (cd: ConnectionDetails): boolean => {
			if (cd.connectionType !== 'Secure Relay') return false;
			const localP = cd.localRelayProtocol;
			const remoteP = this.remoteRelayProtocol;
			return (
				localP === 'tls' ||
				localP === 'tcp' ||
				remoteP === 'tls' ||
				remoteP === 'tcp' ||
				cd.transportDetail === 'TURN TCP/TLS'
			);
		};
		const maybeRefreshConnType = (now: number) => {
			if (!statsPollInFlight && now - lastStatsPoll >= STATS_POLL_INTERVAL_MS) {
				statsPollInFlight = true;
				lastStatsPoll = now;
				void detectConnectionDetails(pc)
					.then((cd) => {
						cachedConn = cd;
						this.currentCachedConn = cd;
					})
					.finally(() => {
						statsPollInFlight = false;
					});
			}
			// Fast 500ms closed-loop polling of local packetsDiscardedOnSend on EVERY bulk lane (TCP TURN, UDP TURN & Direct P2P)!
			if (!discardPollInFlight && now - lastDiscardPoll >= LANE_DISCARD_POLL_INTERVAL_MS) {
				discardPollInFlight = true;
				lastDiscardPoll = now;
				const pollNow = now;
				const tcpTurn = isTcpTurnRoute(cachedConn);
				const isDirect =
					cachedConn.connectionType === 'Local network' ||
					cachedConn.connectionType === 'Direct P2P';
				void (async () => {
					for (const lane of this.lanes.values()) {
						if (lane.closed || lane.laneId === 0) continue;
						try {
							const st = await lane.pc.getStats();
							let latestDiscards = lane.packetsDiscardedOnSend;
							let latestRttMs: number | null = lane.rttMs;
							st.forEach((rep) => {
								const r = rep as unknown as Record<string, unknown>;
								if (
									r.type === 'candidate-pair' &&
									(r.selected === true || r.nominated === true)
								) {
									if (typeof r.packetsDiscardedOnSend === 'number') {
										latestDiscards = Math.max(latestDiscards, r.packetsDiscardedOnSend);
									}
									if (
										typeof r.currentRoundTripTime === 'number' &&
										Number.isFinite(r.currentRoundTripTime) &&
										r.currentRoundTripTime > 0
									) {
										latestRttMs = Math.round(r.currentRoundTripTime * 1000);
									}
								}
							});
							lane.rttMs = latestRttMs;
							if (typeof latestRttMs === 'number' && latestRttMs > 0) {
								lane.minRttMs =
									lane.minRttMs === null ? latestRttMs : Math.min(lane.minRttMs, latestRttMs);
							}
							const delta = latestDiscards - lane.packetsDiscardedOnSend;
							lane.packetsDiscardedOnSend = latestDiscards;
							if (delta > 0) {
								this.cumulativeDiscards += delta;
								// Closed-loop AIMD backoff: local Chromium/browser socket dropped packets before wire!
								// Immediately tighten highWater, lock discardCeilingHw below offending point, & enforce lower pacer!
								const minHw = tcpTurn
									? RELAY_TCP_MIN_HIGH_WATER
									: isDirect
										? DIRECT_COLD_HIGH_WATER
										: RELAY_MIN_HIGH_WATER;
								const stepDown = tcpTurn ? 32 * 1024 : 64 * 1024;
								const backedOffHw = Math.max(minHw, lane.highWater - stepDown);
								lane.highWater = backedOffHw;
								lane.discardCeilingHw = Math.min(lane.discardCeilingHw, backedOffHw);
								const minPace = tcpTurn
									? RELAY_TCP_MIN_PACING_BPS
									: isDirect
										? DIRECT_MIN_PACING_BPS
										: RELAY_UDP_MIN_PACING_BPS;
								const paceCap =
									lane.recentAuthRateBps > 0
										? Math.min(Math.round(lane.pacingRateBps * 0.7), Math.round(lane.recentAuthRateBps))
										: Math.round(lane.pacingRateBps * 0.7);
								lane.pacingRateBps = Math.max(minPace, paceCap);
								lane.lastPacingAdjustAt = pollNow;
								lane.lastHwDownAt = pollNow;
							}
						} catch {
							// ignore closed lane stats
						}
					}
				})().finally(() => {
					discardPollInFlight = false;
				});
			}
		};

		const resolveTransportLabel = (cd: ConnectionDetails): string | null => {
			if (cd.connectionType !== 'Secure Relay') return cd.transportDetail;
			if (cd.localRelayProtocol === 'tls' || cd.localRelayProtocol === 'tcp') return 'TURN TCP/TLS';
			if (cd.localRelayProtocol === 'udp') return 'TURN UDP';
			if (this.remoteRelayProtocol === 'tls' || this.remoteRelayProtocol === 'tcp') return 'TURN TCP/TLS';
			if (this.remoteRelayProtocol === 'udp') return 'TURN UDP';
			return cd.transportDetail;
		};

		const emitLiveTelemetry = () => {
			if (this.cancelled) return;
			const now = performance.now();
			maybeRefreshConnType(now);
			const buffered = this.totalBufferedBytes();
			const drainedEstimate = Math.max(initialBytes, Math.min(totalBytes, queuedBytes - buffered));
			if (drainedEstimate > wireBytes) {
				wireBytes = drainedEstimate;
			}
			// Prefer true receiver AEAD-authenticated bytes across all lanes (eliminates multi-lane reorder sawtooth!)
			const confirmedAuthBytes = Math.max(this.receiverAuthenticatedBytes, this.receiverConfirmedBytes);
			const hasReceiverFeedback = confirmedAuthBytes > initialBytes;
			const displayBytes = hasReceiverFeedback
				? Math.min(totalBytes, confirmedAuthBytes)
				: wireBytes;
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
			const transportLabel = resolveTransportLabel(cachedConn);
			this.currentTransportLabel = transportLabel;
			this.currentGoodputBps = hasReceiverFeedback ? cur : 0;
			this.currentEtaSeconds = eta;

			// Per-lane + global BDP-adaptive watermark ramp (capped at 192 KiB on TURN TCP/TLS to prevent dcSCTP 1-MTU trap!)
			if (!this.paused) {
				const confirmedRate = hasReceiverFeedback ? cur : 0;
				const activeDataCount = Math.max(1, this.getActiveLaneCount());
				const tcpTurn = isTcpTurnRoute(cachedConn);
				const targetMarks = getBackpressureWatermarks(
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

				const initMarksForConn = getBackpressureWatermarks(
					cachedConn.connectionType,
					0,
					null,
					1,
					tcpTurn
				);
				const isDirectConn =
					cachedConn.connectionType === 'Local network' ||
					cachedConn.connectionType === 'Direct P2P';
				const appLimitedNow =
					this.recoveryActive ||
					this.fileTransitionActive ||
					this.paused ||
					this.currentBlockedBy === 'reorder' ||
					this.currentBlockedBy === 'credit';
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
						sLane.health === 'healthy' &&
						sLane.lastAuthBytes > sLane.initialAuthBytes &&
						sLane.recentAuthRateBps >= 128 * 1024
					) {
						siblingRates.push(sLane.recentAuthRateBps);
					}
				}
				siblingRates.sort((a, b) => a - b);
				const siblingMedianRate =
					siblingRates.length > 0 ? siblingRates[Math.floor(siblingRates.length / 2)] : 0;

				for (const lane of this.lanes.values()) {
					if (lane.laneId === 0 || lane.closed || lane.draining || lane.health !== 'healthy') continue;
					// Immediately honor route cap & closed-loop discard ceiling on ALL routes
					const routeCap = tcpTurn
						? RELAY_TCP_MAX_HIGH_WATER
						: isDirectConn
							? DIRECT_MAX_HIGH_WATER
							: typeof cachedConn.rttMs === 'number' && cachedConn.rttMs >= 120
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

					const laneRttMs = lane.rttMs ?? cachedConn.rttMs ?? (isDirectConn ? 90 : 215);
					const laneRttSec = Math.max(0.02, Math.min(1.5, laneRttMs / 1000));
					const effectiveLaneRate = Math.max(lane.recentAuthRateBps, lane.cleanPeakRateBps * 0.75);
					const rawTarget =
						effectiveLaneRate > 0
							? getBackpressureWatermarks(
									cachedConn.connectionType,
									effectiveLaneRate,
									laneRttMs,
									1,
									tcpTurn
								).high
							: initMarksForConn.high;
					// Dynamic queue-residence ceiling on Direct P2P & TURN UDP (keeps buffer <= ~2.2 RTTs
					// so a degraded 100K/s UDP lane or 750K/s Direct lane NEVER holds 1-3.8 seconds of stale queue!)
					let queueBoundHw = maxAllowedHw;
					if (!tcpTurn && lane.recentAuthRateBps > 0) {
						const minQueueHw = isDirectConn ? DIRECT_COLD_HIGH_WATER : RELAY_MIN_HIGH_WATER;
						const targetQueueSec = Math.max(0.2, laneRttSec * 2.2);
						const rawQHw =
							Math.ceil((Math.max(lane.recentAuthRateBps, 128 * 1024) * targetQueueSec) / (32 * 1024)) *
							(32 * 1024);
						queueBoundHw = Math.max(minQueueHw, Math.min(maxAllowedHw, rawQHw));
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
						const paceIntervalMs = Math.max(500, Math.min(1_000, Math.round(laneRttMs * 3)));
						if (now - lane.lastPacingAdjustAt >= paceIntervalMs) {
							const bbrGain = 1.4;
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
									lane.lastPacingAdjustAt = now;
								}
							} else {
								lane.fullBufStrikes = 0;
								if (!appLimitedNow && reorderHealthy && lane.dc.bufferedAmount < lane.highWater * 0.75) {
									const growth = lane.packetsDiscardedOnSend === 0 ? 1.28 : 1.2;
									const nextPace = Math.min(
										RELAY_TCP_MAX_PACING_BPS,
										bbrCeiling,
										Math.round(lane.pacingRateBps * growth)
									);
									if (nextPace > lane.pacingRateBps) {
										lane.pacingRateBps = nextPace;
									}
									lane.lastPacingAdjustAt = now;
								}
							}
						}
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
					const outCnt = this.countOutstandingForLane(l.laneId);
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
					const discTag = l.packetsDiscardedOnSend > 0 ? `,disc=${l.packetsDiscardedOnSend}` : '';
					return `L${l.laneId}:${Math.round(l.dc.bufferedAmount / 1024)}K/${Math.round(l.highWater / 1024)}K(out=${outCnt}/${outCap},${tag},${rateK}K/s${paceTag}${rttTag}${ackTag}${qMs}${discTag})`;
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
				`blk=${this.currentBlockedBy}(${this.lastWaitSummary}%) · credit=${Math.round(this.flowCreditBytes / 1024)}K/${Math.round(this.negotiatedMaxCreditBytes / 1024)}K · hw=${Math.round(watermarks.high / 1024)}K · lead=${reorderLead}/${this.negotiatedMaxReorderChunks} · reorder=${Math.round(this.receiverReorderBytes / 1024)}K/${Math.round(this.negotiatedMaxReorderBytes / 1024)}K · disk=${Math.round(this.receiverDiskPendingBytes / 1024)}K · out=${this.outstandingChunks.size}${oldestMissingTag} · retry=${this.retryChunks.length} · rescue=${this.holRescueCount} · totDisc=${this.cumulativeDiscards} · ctrlRx=${this.ctrlFramesReceived}\n` +
				`bytes: queued=${(queuedBytes / 1048576).toFixed(2)}M · auth=${(this.receiverAuthenticatedBytes / 1048576).toFixed(2)}M · contig=${(this.receiverConfirmedBytes / 1048576).toFixed(2)}M · sctpMax=${sctpMax} · timer=${timerMode} · vis=${vis}\n` +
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
				connectionType: cachedConn.connectionType,
				transportDetail: transportLabel,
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
			connectionType: cachedConn.connectionType,
			transportDetail: resolveTransportLabel(cachedConn),
			rttMs: cachedConn.rttMs,
			activeLanes: this.getActiveLaneCount(),
			senderBufferedBytes: 0,
			receiverBacklogBytes: 0,
			flowCreditBytes: this.flowCreditBytes,
			postQuantumActive: true
		});

		const telemetryTimer = unthrottledSetInterval(emitLiveTelemetry, TELEMETRY_INTERVAL_MS);
		let lastSchedulerBuffered = 0;
		let transferCompleted = false;
		try {
			const waitForSchedulerCapacity = async (
				fileId: number,
				chunkIdx: number,
				payloadLen: number,
				preferredLane: ActiveLane | null,
				allowSecondary: boolean,
				enforceMultiLaneOrder: boolean
			): Promise<ActiveLane> => {
				const singleWireBytes = payloadLen + FRAME_WIRE_OVERHEAD_BYTES;
				while (!this.cancelled) {
					if (this.paused) {
						await this.waitIfPaused();
						if (this.cancelled) throw new Error('Transfer cancelled.');
					}
					if (dc.readyState !== 'open') {
						throw new Error('Primary DataChannel closed during transfer.');
					}

					const nowMs = performance.now();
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

					// Evaluate per-lane health, quarantine stalled bulk lanes, and queue ONLY genuinely missing chunks
					this.evaluateLaneHealthAndRecovery(nowMs, fileId, reorderLead, false);

					const tcpTurnNow = isTcpTurnRoute(cachedConn);
					// ALWAYS drain retries FIRST (respecting unified per-lane pacing; ignoreOutCap=true so retries never deadlock!)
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
							if (sentRetry) {
								this.lastWireDrainAt = performance.now();
								continue;
							}
						}
					}

					const curBuffered = this.totalBufferedBytes();
					if (curBuffered < lastSchedulerBuffered) {
						this.lastWireDrainAt = nowMs;
					}
					lastSchedulerBuffered = curBuffered;

					if (
						!this.paused &&
						nowMs - this.getLastRealProgressAt() > NO_PROGRESS_WATCHDOG_MS
					) {
						throw new Error('Transfer stalled (no progress for 45s).');
					}

					const hasCredit = this.flowCreditBytes >= payloadLen;
					const withinReorder = !trackOrder || reorderLead < this.negotiatedMaxReorderChunks;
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
						preferredLane.dc.readyState === 'open' &&
						!(preferredLane.laneId === 0 && dedicatedCtrl) &&
						(preferredLane.laneId === 0 || (allowSecondary && this.manifestReady)) &&
						(preferredLane.laneId === 0 || nowMs >= preferredLane.nextSendAllowedAt) &&
						(preferredLane.laneId === 0 ||
							this.countOutstandingForLane(preferredLane.laneId) <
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
							true
						);
					}

					if (hasCredit && withinReorder && lane) {
						this.recordBlockedSample(nowMs, 'none');
						return lane;
					}
					// Granular block classification: distinguish intentional pacing ('pace'),
					// outstanding-window cap ('outstanding'), and actual DataChannel buffer saturation ('buffer')!
					let waitMs = hasCredit && withinReorder && !lane ? 20 : 100;
					let transportReason: 'pace' | 'buffer' | 'outstanding' = 'buffer';
					if (hasCredit && withinReorder && !lane) {
						let earliestPace = Infinity;
						let anyOutBlocked = false;
						for (const cand of this.lanes.values()) {
							if (
								cand.laneId > 0 &&
								!cand.closed &&
								!cand.draining &&
								cand.health === 'healthy' &&
								cand.dc.readyState === 'open'
							) {
								const canBuf = this.laneCanAdmitWire(cand, cand.highWater, singleWireBytes);
								const outOk =
									this.countOutstandingForLane(cand.laneId) < this.getLaneOutstandingLimit(cand);
								if (canBuf && outOk && cand.nextSendAllowedAt > nowMs) {
									earliestPace = Math.min(earliestPace, cand.nextSendAllowedAt - nowMs);
								} else if (canBuf && !outOk) {
									anyOutBlocked = true;
								}
							}
						}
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
					this.recordBlockedSample(nowMs, nextBlocked);
					await this.waitForWake(dc, waitMs);
				}
				throw new Error('Transfer cancelled.');
			};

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
					wires =
						batch.length === 1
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
				} catch (err) {
					// Refund logical credit & wire reservation if sealing throws
					this.flowCreditBytes += batchBytes;
					lane.reservedWireBytes = Math.max(0, lane.reservedWireBytes - batchWireBytes);
					throw err;
				}
				lane.reservedWireBytes = Math.max(0, lane.reservedWireBytes - batchWireBytes);

				if (lane.closed || lane.dc.readyState !== 'open') {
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
							lastLaneId: lane.laneId,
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

				const trackOutstanding =
					lane.laneId > 0 ||
					this.getActiveLaneCount() > 1 ||
					this.dedicatedControlLane ||
					totalBytes >= 4 * 1024 * 1024;
				const sendNow = performance.now();
				lane.lastSentAt = sendNow;
				// Unified feedback-controlled wire pacing across ALL bulk lanes (Direct P2P, TURN UDP, TURN TCP/TLS)!
				this.advanceLanePacing(lane, batchWireBytes, sendNow);
				for (let i = 0; i < batch.length; i++) {
					const b = batch[i];
					if (trackOutstanding && this.outstandingChunks.size < 2048) {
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
							attempts: 1
						});
					}
					lane.dc.send(wires[i] as unknown as ArrayBufferView<ArrayBuffer>);
				}
				return true;
			};

			for (const item of files) {
				if (this.cancelled) break;
				if (resumePlan?.completedSet.has(item.fileId)) {
					continue;
				}
				this.fileTransitionActive = false;
				activeFileName = item.relativePath;
				const isResumedFile = resumePlan !== null && resumePlan.resumeFileId === item.fileId;
				const startOffset = isResumedFile && resumePlan ? resumePlan.resumeByteOffset : 0;
				let chunkIndex = isResumedFile && resumePlan ? resumePlan.resumeChunkIndex : 0;
				let bytesRemaining = Math.max(0, item.size - startOffset);
				this.receiverContiguousFileId = item.fileId;
				this.receiverContiguousChunkIndex = chunkIndex;
				this.currentSendingFileId = item.fileId;
				this.currentSendingChunkIndex = chunkIndex;
				let usedMultiLaneOnFile = false;
				let currentBlockLane: ActiveLane | null = null;
				let blockRemaining = 0;

				if (startOffset < item.size || (item.size === 0 && !isResumedFile)) {
					const sourceBlob = startOffset > 0 ? item.file.slice(startOffset) : item.file;
					const reader = sourceBlob.stream().getReader();
					let pendingBuf = new Uint8Array(0);
					let pendingOffset = 0;

					while (!this.cancelled) {
						await this.waitIfPaused();
						if (this.cancelled) break;

						const { done, value } = await reader.read();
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
							const isFirstChunk = chunkIndex === 0;
							// Keep chunk 0 on healthy bulk lanes when dedicated control plane is active;
							// never pin chunk 0 to L0 (which would defeat control/data separation!)
							const pinToPrimary = isFirstChunk && !this.manifestReady;
							if (blockRemaining <= 0) {
								currentBlockLane = null;
								const isHighRttDirect =
									cachedConn.connectionType === 'Direct P2P' &&
									typeof cachedConn.rttMs === 'number' &&
									cachedConn.rttMs >= 40;
								// On Secure Relay (TCP & UDP TURN), interleave single 16 KiB frames across lanes
								// (eliminates 65-128 KiB synchronous microbursts into IpcPacketSocket & coturn UDP!);
								// on high-RTT WAN Direct P2P, use 4-chunk blocks for smooth multi-lane striping.
								blockRemaining =
									cachedConn.connectionType === 'Secure Relay'
										? 1
										: isHighRttDirect
											? 4
											: STRIPE_BLOCK_CHUNKS;
							}
							const chosen = await waitForSchedulerCapacity(
								item.fileId,
								chunkIndex,
								chunkPayloadBytes,
								pinToPrimary ? primaryLane : currentBlockLane,
								!pinToPrimary,
								usedMultiLaneOnFile
							);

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
								? CRYPTO_BATCH_CHUNKS
								: Math.max(
										1,
										this.negotiatedMaxReorderChunks -
											(chunkIndex - this.receiverContiguousChunkIndex)
									);
							const creditChunks = Math.max(1, Math.floor(this.flowCreditBytes / chunkPayloadBytes));
							const availChunks = Math.floor((pendingBuf.byteLength - pendingOffset) / chunkPayloadBytes);
							// On Secure Relay (TURN TCP/TLS & TURN UDP) OR any cold bulk lane (before first confirmed delivery),
							// emit 1 frame (16.36 KiB) per send step; on warmed WAN Direct P2P (>=40ms RTT) cap at 2 frames.
							const isChosenCold = chosen.laneId > 0 && chosen.lastAuthBytes <= chosen.initialAuthBytes;
							const outRoomChunks =
								chosen.laneId > 0
									? Math.max(
											1,
											this.getLaneOutstandingLimit(chosen) -
												this.countOutstandingForLane(chosen.laneId)
										)
									: CRYPTO_BATCH_CHUNKS;
							const isHighRttDirectBatch =
								cachedConn.connectionType === 'Direct P2P' &&
								typeof cachedConn.rttMs === 'number' &&
								cachedConn.rttMs >= 40;
							const batchCap =
								cachedConn.connectionType === 'Secure Relay' || isChosenCold
									? 1
									: isHighRttDirectBatch
										? chosen.pacingRateBps >= 4 * 1024 * 1024
											? 2
											: 1
										: this.ctrlFramesReceived > 0
											? CRYPTO_BATCH_CHUNKS
											: 2;
							const maxBatch = Math.min(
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

							const ok = await sendBatchOnLane(chosen, batch);
							if (ok && chosen.laneId > 0) usedMultiLaneOnFile = true;
							currentBlockLane = ok ? chosen : null;
							blockRemaining = ok ? Math.max(0, blockRemaining - batch.length) : 0;
						}

						if (done) {
							const tail = pendingBuf.subarray(pendingOffset);
							const isEmptyFile = tail.byteLength === 0 && chunkIndex === 0 && startOffset === 0;
							if (tail.byteLength > 0 || isEmptyFile) {
								// For 0-byte files, send the empty final chunk on L0 right before FileComplete
								// (same ordered stream -> zero cross-lane race). Non-empty tails use healthy bulk lanes.
								const chosen = isEmptyFile
									? primaryLane
									: await waitForSchedulerCapacity(
											item.fileId,
											chunkIndex,
											Math.max(1, tail.byteLength),
											currentBlockLane,
											this.manifestReady,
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
					// Flush any pending retries on healthy bulk lanes (never forcing retries onto L0!)
					while (this.retryChunks.length > 0 && !this.cancelled) {
						const retryHw = Math.max(watermarks.high, 256 * 1024);
						const retryLane = this.selectReadyLane(
							retryHw,
							Math.floor(retryHw / 2),
							true,
							CHUNK_PAYLOAD_BYTES + FRAME_WIRE_OVERHEAD_BYTES,
							cachedConn.connectionType === 'Secure Relay',
							true
						);
						if (retryLane) {
							await this.drainRetriesOnLane(retryLane, retryHw, Math.floor(retryHw / 2));
						} else {
							await this.waitForWake(dc, 50);
						}
					}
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
					// Wait for receiver file confirmation before advancing to next file (keeps EOF recovery active!)
					if (
						usedMultiLaneOnFile ||
						this.getActiveLaneCount() > 1 ||
						this.isControlPlaneDedicated() ||
						this.outstandingChunks.size > 0
					) {
						await this.waitForFileCompleteAck(dc, item.fileId, watermarks.high, watermarks.low);
					}
					this.fileTransitionActive = false;
					filesCompleted += 1;
				}
			}

			if (!this.cancelled) {
				this.fileTransitionActive = true;
				await this.waitForTransferAck(dc, files.length, totalBytes);
				transferCompleted = true;
			}
		} finally {
			this.fileTransitionActive = false;
			unthrottledClearInterval(telemetryTimer);
			for (const lane of this.lanes.values()) {
				lane.detachListeners?.();
			}
			this.lanes.clear();
			this.outstandingChunks.clear();
		}

		const connDetails = await detectConnectionDetails(pc);
		const elapsed = Math.max((performance.now() - startedAt) / 1000, 0.001);
		const isCancelled = !transferCompleted && this.cancelled;
		const finalBytes = isCancelled
			? Math.max(this.receiverConfirmedBytes, wireBytes)
			: totalBytes;
		emit({
			state: isCancelled ? 'cancelled' : 'completed',
			transferredBytes: finalBytes,
			totalBytes,
			progressPercent: isCancelled ? (finalBytes / Math.max(totalBytes, 1)) * 100 : 100,
			currentSpeedBps: 0,
			averageSpeedBps: Math.max(0, finalBytes - initialBytes) / elapsed,
			etaSeconds: 0,
			currentFileName: '',
			filesCompleted,
			totalFiles: files.length,
			connectionType: connDetails.connectionType,
			transportDetail: resolveTransportLabel(connDetails),
			rttMs: connDetails.rttMs,
			activeLanes: this.getActiveLaneCount(),
			postQuantumActive: true
		});
	}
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
	private expectedManifestChunkIndex = 0;
	private dirHandle: FileSystemDirectoryHandle | null = null;
	private opfsRoot: FileSystemDirectoryHandle | null = null;
	private opfsChecked = false;
	private currentOpfsName: string | null = null;
	private currentWriter: FileSystemWritableFileStream | null = null;
	private diskBatch: Uint8Array[] = [];
	private diskBatchBytes = 0;
	private memoryChunks: BlobPart[] = [];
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
	private duplicateChunkCount = 0;
	private maxReceivedChunkIdx = 0;
	private creditFramesSent = 0;
	private pendingDecryptCount = 0;

	// Per-lane decrypt queues run in parallel in Crypto Worker; sinkQueue serializes file/reorder state
	private laneDecryptQueues = new Map<number, Promise<void>>();
	private sinkQueue: Promise<void> = Promise.resolve();
	private aborted = false;
	private suspending = false;
	private suspended = false;
	private fileHasher: AsyncSha256Handle | null = null;
	private createSha256?: () => Promise<AsyncSha256Handle>;
	private onResumeTicket?: (ticket: string) => void;
	private onResumeState?: (accepted: boolean, checkpoint: ResumeCheckpoint | null) => void;

	constructor(
		dirHandle: FileSystemDirectoryHandle | null,
		opts?: {
			createSha256?: () => Promise<AsyncSha256Handle>;
			onResumeTicket?: (ticket: string) => void;
			onResumeState?: (accepted: boolean, checkpoint: ResumeCheckpoint | null) => void;
		}
	) {
		this.dirHandle = dirHandle;
		this.createSha256 = opts?.createSha256;
		this.onResumeTicket = opts?.onResumeTicket;
		this.onResumeState = opts?.onResumeState;
		const isMobile =
			typeof navigator !== 'undefined' && /android|iphone|ipad/i.test(navigator.userAgent);
		this.maxReorderBytes = isMobile ? MOBILE_MAX_REORDER_BYTES : DESKTOP_MAX_REORDER_BYTES;
		this.initialCreditBytes = isMobile ? MOBILE_FLOW_CREDIT_BYTES : DESKTOP_FLOW_CREDIT_BYTES;
	}

	private clearControlFeedbackTimer(): void {
		if (this.controlFeedbackTimer) {
			unthrottledClearTimeout(this.controlFeedbackTimer);
			this.controlFeedbackTimer = null;
		}
	}

	private scheduleControlFeedback(): void {
		if (this.controlFeedbackTimer || this.aborted || this.suspending || this.suspended) return;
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
					if (!this.aborted && !this.suspending) {
						this.creditAccumBytes += grant;
					}
				}
			);
		}, CONTROL_FEEDBACK_DELAY_MS);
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
			this.authenticatedBytes = this.transferredBytes;
			this.perLaneAuthenticatedBytes.clear();
			this.pendingFileCompleteId = 0;
			this.laneDecryptQueues.clear();
			await this.flushDiskBatch();
			const cp = await this.getResumeCheckpoint();
			if (!cp) return null;
			this.suspended = true;
			return cp;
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

	private async resetForFreshTransfer(): Promise<void> {
		await this.abortActiveWriter();
		this.manifest = null;
		this.entryById.clear();
		this.manifestFragments = [];
		this.manifestAccumBytes = 0;
		this.expectedManifestChunkIndex = 0;
		this.currentFileId = 0;
		this.currentFileBytes = 0;
		this.expectedChunkIndex = 0;
		this.transferredBytes = 0;
		this.authenticatedBytes = 0;
		this.perLaneAuthenticatedBytes.clear();
		this.completedFileIds.clear();
		this.reorderMap.clear();
		this.reorderBytes = 0;
		this.pendingFileCompleteId = 0;
		this.creditAccumBytes = 0;
		this.speedSamples = [];
		this.lastProgressAt = 0;
		this.suspended = false;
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
			void this.abortActiveWriter();
			return Promise.reject(
				new Error(`Incoming wire frame (${wire.byteLength} B) exceeds hard maximum (${MAX_WIRE_FRAME_BYTES} B).`)
			);
		}
		this.activePrimaryDc = primaryDc;
		this.activePrimarySession = primarySession;
		this.pendingDecryptCount += 1;

		const prevDecrypt = this.laneDecryptQueues.get(laneId) ?? Promise.resolve();
		const decryptJob = prevDecrypt.then(async () => {
			if (this.aborted || this.suspending) return null;
			return laneSession.openFrame(wire);
		});
		this.laneDecryptQueues.set(laneId, decryptJob.then(() => {}, () => {}));

		const sinkJob = decryptJob.then((opened) => {
			const next = this.sinkQueue.then(async () => {
				this.pendingDecryptCount = Math.max(0, this.pendingDecryptCount - 1);
				if (this.aborted || this.suspending || !opened) return;
				try {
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
					this.aborted = true;
					this.clearControlFeedbackTimer();
					await this.abortActiveWriter();
					throw err;
				}
			});
			this.sinkQueue = next.catch(() => {});
			return next;
		});
		return sinkJob;
	}

	private async ensureOpfsSupport(): Promise<boolean> {
		if (this.opfsChecked) return this.opfsRoot !== null;
		this.opfsChecked = true;
		if (typeof navigator === 'undefined' || !navigator.storage?.getDirectory) {
			return false;
		}
		try {
			const root = await navigator.storage.getDirectory();
			const probeName = `iced_probe_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
			const fh = await root.getFileHandle(probeName, { create: true });
			const hasWritable = typeof fh.createWritable === 'function';
			if (hasWritable) {
				const w = await fh.createWritable();
				await w.close();
			}
			await root.removeEntry(probeName).catch(() => {});
			if (hasWritable) {
				this.opfsRoot = root;
				return true;
			}
		} catch {
			// OPFS unavailable
		}
		return false;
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
			this.currentOpfsName = null;
			await this.opfsRoot.removeEntry(name).catch(() => {});
		}
		this.diskBatch = [];
		this.diskBatchBytes = 0;
		this.memoryChunks = [];
	}

	private sendPrimaryControlJson(
		primaryDc: RTCDataChannel,
		primarySession: AsyncTransferSession,
		body: Record<string, unknown>
	): Promise<void> {
		const job = this.controlSendQueue.then(async () => {
			if (this.aborted || primaryDc.readyState !== 'open') return;
			const payload = new TextEncoder().encode(JSON.stringify(body));
			const ctrlWire = await primarySession.sealFrame(FRAME_CONTROL, 0, 0n, 0, payload);
			if (!this.aborted && primaryDc.readyState === 'open') {
				primaryDc.send(ctrlWire as unknown as ArrayBufferView<ArrayBuffer>);
			}
		});
		this.controlSendQueue = job.catch(() => {});
		return job;
	}

	private async sendControlFeedback(
		primaryDc: RTCDataChannel,
		primarySession: AsyncTransferSession,
		type: 'credit' | 'progress',
		grantBytes: number
	): Promise<void> {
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
		await this.closeSink(entry);
		this.currentFileId = 0;
		this.currentFileBytes = 0;
		this.expectedChunkIndex = 0;
		this.pendingFileCompleteId = 0;
		this.completedFileIds.add(entry.file_id);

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
					bytes: this.transferredBytes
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
			connectionType: connDetails.connectionType,
			transportDetail: connDetails.transportDetail,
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
			};
			if (msg.type === 'resume_ticket' && typeof msg.ticket === 'string' && msg.ticket.length >= 32) {
				this.onResumeTicket?.(msg.ticket);
			} else if (msg.type === 'resume_accepted') {
				this.suspended = false;
				this.creditAccumBytes = 0;
				this.authenticatedBytes = this.transferredBytes;
				const now = performance.now();
				this.speedSamples = [{ t: now, bytes: this.authenticatedBytes }];
				this.lastProgressAt = 0;
				this.onResumeState?.(true, await this.getResumeCheckpoint());
			} else if (msg.type === 'resume_rejected') {
				await this.resetForFreshTransfer();
				this.onResumeState?.(false, null);
			}
			return;
		}

		if (header.frame_type === FRAME_MANIFEST) {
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
			const copy = new Uint8Array(plaintext.byteLength);
			copy.set(plaintext);
			this.manifestFragments.push(copy);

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

			const json = new TextDecoder().decode(full);
			await validateManifestJson(json);
			this.manifest = JSON.parse(json) as FileManifest;
			this.entryById.clear();
			for (const e of this.manifest.entries) {
				this.entryById.set(e.file_id, e);
			}
			const now = performance.now();
			this.startedAt = now;
			this.speedSamples = [{ t: now, bytes: 0 }];
			this.lastProgressAt = 0;
			this.maybeRefreshConnType(pc, now + STATS_POLL_INTERVAL_MS);

			if (!this.dirHandle) {
				const hasOpfs = await this.ensureOpfsSupport();
				if (!hasOpfs) {
					const isMobile = /android|iphone|ipad/i.test(navigator.userAgent);
					const limit = isMobile ? FALLBACK_MAX_BYTES_MOBILE : FALLBACK_MAX_BYTES_DESKTOP;
					if (this.manifest.total_bytes > limit) {
						throw new Error(
							`Transfer size (${Math.round(this.manifest.total_bytes / 1048576)} MiB) exceeds safe in-memory fallback limit (${Math.round(limit / 1048576)} MiB) for browsers without streaming disk write.`
						);
					}
				}
			}

			// Authenticated readiness barrier: unlocks secondary parallel lanes + negotiates byte budgets
			await this.sendPrimaryControlJson(primaryDc, primarySession, {
				type: 'manifest_ready',
				max_reorder_bytes: this.maxReorderBytes,
				initial_credit_bytes: this.initialCreditBytes
			});
			onManifest(this.manifest);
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
				await this.openSink(entry);
				this.currentFileId = entry.file_id;
				this.currentFileBytes = 0;
				this.expectedChunkIndex = 0;
				this.reorderMap.clear();
				this.reorderBytes = 0;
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

			const copy = new Uint8Array(plaintext.byteLength);
			copy.set(plaintext);

			let drainedGapChunks = 0;
			let receivedNewAuthChunk = false;
			if (header.chunk_index === this.expectedChunkIndex) {
				this.authenticatedBytes += copy.byteLength;
				receivedNewAuthChunk = true;
				await this.writeContiguousChunk(entry, copy);
				// Drain any contiguous buffered chunks from parallel lanes
				while (this.reorderMap.has(this.expectedChunkIndex)) {
					const buffered = this.reorderMap.get(this.expectedChunkIndex)!;
					this.reorderMap.delete(this.expectedChunkIndex);
					this.reorderBytes = Math.max(0, this.reorderBytes - buffered.byteLength);
					await this.writeContiguousChunk(entry, buffered);
					drainedGapChunks += 1;
				}
			} else if (!this.reorderMap.has(header.chunk_index)) {
				if (this.reorderBytes + copy.byteLength > this.maxReorderBytes + 512 * 1024) {
					throw new Error(
						`Out-of-order buffer (${this.reorderBytes + copy.byteLength} B) exceeded memory budget.`
					);
				}
				this.reorderMap.set(header.chunk_index, copy);
				this.reorderBytes += copy.byteLength;
				this.authenticatedBytes += copy.byteLength;
				receivedNewAuthChunk = true;
			} else {
				this.duplicateChunkCount += 1;
			}
			if (receivedNewAuthChunk) {
				this.perLaneAuthenticatedBytes.set(
					laneId,
					(this.perLaneAuthenticatedBytes.get(laneId) ?? 0) + copy.byteLength
				);
			}

			const now = performance.now();
			// Grant flow-control credit every 256 KiB drained OR immediately on closing a reorder gap;
			// otherwise arm a real 150ms coalescing timer (even for out-of-order chunks so Host gets smooth authenticated goodput!)
			if (
				this.creditAccumBytes >= FLOW_CREDIT_GRANT_THRESHOLD ||
				(drainedGapChunks > 0 && this.creditAccumBytes > 0)
			) {
				this.clearControlFeedbackTimer();
				const grant = this.creditAccumBytes;
				this.creditAccumBytes = 0;
				await this.sendControlFeedback(primaryDc, primarySession, 'credit', grant);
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
					connectionType: this.cachedConn.connectionType,
					transportDetail: this.cachedConn.transportDetail,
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
			const parts = entry.relative_path.split('/');
			let dir = this.dirHandle;
			for (let i = 0; i < parts.length - 1; i++) {
				dir = await dir.getDirectoryHandle(parts[i], { create: true });
			}
			const fileName = parts[parts.length - 1];
			let finalName = fileName;
			try {
				await dir.getFileHandle(finalName, { create: false });
				finalName = `iced_${Date.now()}_${fileName}`;
			} catch {
				// File does not exist; safe to create
			}
			const fh = await dir.getFileHandle(finalName, { create: true });
			this.currentWriter = await fh.createWritable();
		} else if (this.opfsRoot) {
			const tmpName = `iced_rx_${Date.now()}_${entry.file_id}`;
			const fh = await this.opfsRoot.getFileHandle(tmpName, { create: true });
			this.currentOpfsName = tmpName;
			this.currentWriter = await fh.createWritable();
		} else {
			this.memoryChunks = [];
		}
	}

	private async closeSink(entry: FileManifestEntry): Promise<void> {
		if (this.fileHasher) {
			await this.fileHasher.free().catch(() => {});
			this.fileHasher = null;
		}
		if (this.currentWriter && this.currentOpfsName && this.opfsRoot) {
			const tmpName = this.currentOpfsName;
			const root = this.opfsRoot;
			await this.flushDiskBatch();
			await this.currentWriter.close();
			this.currentWriter = null;
			this.currentOpfsName = null;

			const fh = await root.getFileHandle(tmpName, { create: false });
			const diskFile = await fh.getFile();
			const url = URL.createObjectURL(diskFile);
			const a = document.createElement('a');
			a.href = url;
			a.download = entry.relative_path.split('/').pop() || 'download';
			document.body.appendChild(a);
			a.click();
			a.remove();
			setTimeout(() => {
				URL.revokeObjectURL(url);
				void root.removeEntry(tmpName).catch(() => {});
			}, 60_000);
		} else if (this.currentWriter) {
			await this.flushDiskBatch();
			await this.currentWriter.close();
			this.currentWriter = null;
		} else {
			const blob = new Blob(this.memoryChunks, {
				type: entry.mime_type || 'application/octet-stream'
			});
			this.memoryChunks = [];
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = entry.relative_path.split('/').pop() || 'download';
			document.body.appendChild(a);
			a.click();
			a.remove();
			setTimeout(() => URL.revokeObjectURL(url), 5000);
		}
	}
}
