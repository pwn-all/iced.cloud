// Shared WebRTC DataChannel wire protocol constants, Selective ACK bitmap codec,
// BDP-adaptive SCTP watermark math, file manifest/telemetry types, W3C route inspection,
// and ephemeral Host room handoff helpers.

import type { AsyncSha256Handle } from '@lib/crypto/cryptoWorkerClient';
import { iceReceiptTime } from './iceHelpers';
import { unthrottledClearTimeout, unthrottledSetTimeout, type UnthrottledTimerHandle } from './unthrottledTimer';

export const FRAME_MANIFEST = 0x01;
export const FRAME_CONTROL = 0x02;
export const FRAME_FILE_CHUNK = 0x03;
export const FRAME_FILE_COMPLETE = 0x04;
export const FRAME_REKEY = 0x05;

export const FLAG_FINAL_CHUNK = 0x0001;
export const FRAME_CRYPTO_OVERHEAD_BYTES = 64; // 26B header + 16B Poly1305 tag + safety margin
/** Exact encrypted wire overhead per frame: 26B binary header + 16B Poly1305 authentication tag. */
export const FRAME_WIRE_OVERHEAD_BYTES = 42;
// 16,320 B plaintext => 16,362 B encrypted wire frame (strictly <= 16 KiB RFC 8831 interop sweet spot)
export const CHUNK_PAYLOAD_BYTES = 16 * 1024 - FRAME_CRYPTO_OVERHEAD_BYTES;

// Universal dynamic BDP-adaptive SCTP backpressure bounds (zero hardcoded network assumptions):
// Starts gently to prevent cold-start microbursts on unknown routers/NATs, then scales automatically
// with live receiver-confirmed goodput x measured RTT on any link from slow 3G/5G to gigabit LAN.
export const RELAY_MIN_HIGH_WATER = 64 * 1024; // 64 KiB floor (safe below Chromium P2PSocketTcp/IpcPacketSocket in-flight limit)
export const RELAY_INIT_HIGH_WATER = 128 * 1024; // 128 KiB gentle cold-start on TURN UDP
export const RELAY_TCP_MIN_HIGH_WATER = 48 * 1024; // 48 KiB floor on TURN TCP/TLS if local socket discards packets
export const RELAY_TCP_INIT_HIGH_WATER = 64 * 1024; // 64 KiB cold-start on TURN TCP/TLS (prevents IpcPacketSocket EWOULDBLOCK)
export const RELAY_TCP_MAX_HIGH_WATER = 112 * 1024; // 112 KiB ceiling on TURN TCP/TLS (strictly below Chromium P2PSocketTcp discard cliff)
export const RELAY_TCP_INIT_PACING_BPS = 512 * 1024; // 512 KiB/s gentle per-lane pacing start (~32ms/frame), BBR-bounded
export const RELAY_TCP_MIN_PACING_BPS = 128 * 1024; // 128 KiB/s floor
export const RELAY_TCP_MAX_PACING_BPS = 6 * 1024 * 1024; // 6 MiB/s per-lane ceiling (scales freely on fast links)
export const RELAY_UDP_INIT_PACING_BPS = 512 * 1024; // 512 KiB/s gentle cold start on TURN UDP (prevents cold cwnd burst loss)
export const RELAY_UDP_MIN_PACING_BPS = 128 * 1024; // 128 KiB/s floor on constrained TURN UDP
export const RELAY_UDP_MAX_PACING_BPS = 16 * 1024 * 1024; // 16 MiB/s per-lane ceiling on fast TURN UDP
export const DIRECT_COLD_HIGH_WATER = 128 * 1024; // 128 KiB gentle cold-start for freshly opened bulk Direct P2P lanes
export const DIRECT_COLD_PACING_BPS = 1536 * 1024; // 1.5 MiB/s gentle cold-start pacing until first confirmed delivery (~1 RTT)
export const DIRECT_MIN_PACING_BPS = 512 * 1024; // 512 KiB/s floor on congested Direct P2P
export const DIRECT_MAX_PACING_BPS = 64 * 1024 * 1024; // 64 MiB/s per-lane ceiling (never caps fast LAN/WAN, prevents burst drops)
export const RELAY_MAX_HIGH_WATER = 1024 * 1024; // 1 MiB ceiling per lane on fast TURN UDP links
export const DIRECT_MIN_HIGH_WATER = 256 * 1024; // 256 KiB floor on direct paths
export const DIRECT_INIT_HIGH_WATER = 512 * 1024; // 512 KiB cold-start on direct/LAN
export const DIRECT_MAX_HIGH_WATER = 2 * 1024 * 1024; // 2 MiB ceiling per lane for high-throughput LAN

export const MAX_SACK_BITMAP_CHUNKS = 1032; // The 16 MiB relay window holds 1,028 legacy payloads.
export const MAX_REORDER_WINDOW_CHUNKS = 256; // ~4 MiB mobile / ~8 MiB desktop bounded reorder cap
export const HASH_SLICE_BYTES = 1024 * 1024;

// Explicit safe fallback ceilings ONLY when neither File System Access API nor OPFS disk streaming is available
export const FALLBACK_MAX_BYTES_DESKTOP = 512 * 1024 * 1024; // 512 MiB
export const FALLBACK_MAX_BYTES_MOBILE = 200 * 1024 * 1024; // 200 MiB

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
		typeof btoa === 'function' ? btoa(bin) : Buffer.from(buf).toString('base64');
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

export const MAX_MANIFEST_BYTES = 4 * 1024 * 1024; // 4 MiB bounded manifest cap

/** The file list exactly as the receiver gets it. */
export function encodeManifest(files: SelectedFileItem[]): Uint8Array<ArrayBuffer> {
	const manifest: FileManifest = {
		protocol_version: 1,
		total_files: files.length,
		total_bytes: files.reduce((acc, f) => acc + f.size, 0),
		entries: files.map((f) => ({
			file_id: f.fileId,
			relative_path: f.relativePath,
			size: f.size,
			mime_type: f.mimeType || null,
			sha256_hex: null
		}))
	};
	const bytes = new TextEncoder().encode(JSON.stringify(manifest));
	if (bytes.byteLength > MAX_MANIFEST_BYTES) {
		throw new Error('The file list is too long (more than 4 MiB of names). Send fewer files, or pack them into an archive.');
	}
	return bytes;
}

/** Check a selection the way the receiver will, before a room is opened for it. */
export async function checkFileSelection(
	files: SelectedFileItem[],
	validateManifestJson: (json: string) => Promise<void>
): Promise<void> {
	try {
		await validateManifestJson(new TextDecoder().decode(encodeManifest(files)));
	} catch (err) {
		throw new Error(`Invalid file selection: ${err instanceof Error ? err.message : String(err)}`);
	}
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

/**
 * Pre-negotiated, unordered and unreliable channel on the control
 * connection that only echoes small round-trip probes. It carries no file
 * data or secrets, and the browser drops its packets at an older peer that
 * never opened it. It bypasses the crypto workers and every bulk SCTP queue,
 * so its round trip tracks the network queue.
 */
export const RTT_CHANNEL_ID = 77;
const RTT_PROBE_BYTES = 8;

const RX_RECEIPT_MAGIC = 0x69637278; // 'icrx'
const RX_RECEIPT_INTERVAL_MS = 5;
const CONTROL_RECEIPT_INTERVAL_MS = 100;

/**
 * Receiver side of the probe channel: echoes probes and reports how many
 * wire bytes each bulk lane has delivered to the page, before decryption.
 * The sender maps these counts onto its own per-lane send order, so its
 * rate controller sees deliveries within one path RTT instead of after the
 * receiver's crypto and feedback pipeline. It also does not repeat what the
 * page already holds while the disk is busy. Authenticated feedback still
 * decides credit and completion.
 */
export interface RttEcho {
	channel: RTCDataChannel | null;
	noteLaneBytes(laneId: number, bytes: number): void;
	resetLane(laneId: number): void;
}

export function openRttEcho(
	pc: RTCPeerConnection,
	sendControlReceipt?: (totals: Record<string, number>) => void
): RttEcho {
	const channel = openRttChannel(pc, true);
	const totals = new Map<number, number>();
	let timer: UnthrottledTimerHandle | null = null;
	let lastSent = -Infinity;
	const flush = () => {
		timer = null;
		if (!totals.size) return;
		if (channel?.readyState !== 'open') {
			sendControlReceipt?.(Object.fromEntries(totals));
			return;
		}
		if (channel.bufferedAmount > 4096) return;
		const buf = new ArrayBuffer(5 + 9 * totals.size);
		const view = new DataView(buf);
		view.setUint32(0, RX_RECEIPT_MAGIC);
		view.setUint8(4, totals.size);
		let o = 5;
		for (const [lane, total] of totals) {
			view.setUint8(o, lane);
			view.setFloat64(o + 1, total);
			o += 9;
		}
		lastSent = performance.now();
		try {
			channel.send(buf);
		} catch {
			// Receipts are best effort.
		}
	};
	return {
		channel,
		noteLaneBytes(laneId, bytes) {
			if (laneId <= 0 || laneId > 255) return;
			totals.set(laneId, (totals.get(laneId) ?? 0) + bytes);
			if (channel?.readyState !== 'open') {
				if (sendControlReceipt && !timer) timer = unthrottledSetTimeout(flush, CONTROL_RECEIPT_INTERVAL_MS);
				return;
			}
			const wait = RX_RECEIPT_INTERVAL_MS - (performance.now() - lastSent);
			if (wait <= 0) {
				unthrottledClearTimeout(timer);
				flush();
			} else if (!timer) {
				timer = unthrottledSetTimeout(flush, wait);
			}
		},
		resetLane(laneId) {
			totals.delete(laneId);
		}
	};
}

/** Parse a receiver receipt: lane id -> cumulative wire bytes delivered. */
export function decodeRxReceipt(data: unknown): Map<number, number> | null {
	if (!(data instanceof ArrayBuffer) || data.byteLength < 5) return null;
	const view = new DataView(data);
	if (view.getUint32(0) !== RX_RECEIPT_MAGIC) return null;
	const n = view.getUint8(4);
	if (data.byteLength !== 5 + 9 * n) return null;
	const out = new Map<number, number>();
	for (let i = 0, o = 5; i < n; i++, o += 9) {
		const total = view.getFloat64(o + 1);
		if (Number.isFinite(total) && total >= 0) out.set(view.getUint8(o), total);
	}
	return out;
}

export function openRttChannel(pc: RTCPeerConnection, echo: boolean): RTCDataChannel | null {
	try {
		const ch = pc.createDataChannel('iced-rtt', {
			negotiated: true, id: RTT_CHANNEL_ID, ordered: false, maxRetransmits: 0
		});
		ch.binaryType = 'arraybuffer';
		if (echo) {
			let last = -Infinity;
			ch.onmessage = (ev) => {
				const now = performance.now();
				// Echo only well-formed probes, at most one per 2 ms.
				if (!(ev.data instanceof ArrayBuffer) || ev.data.byteLength !== RTT_PROBE_BYTES ||
					now - last < 2 || ch.readyState !== 'open') return;
				last = now;
				try {
					ch.send(ev.data);
				} catch {
					// A full or closing channel simply misses this probe.
				}
			};
		}
		return ch;
	} catch {
		return null;
	}
}

export function encodeRttProbe(id: number): ArrayBuffer {
	const buf = new ArrayBuffer(RTT_PROBE_BYTES);
	const view = new DataView(buf);
	view.setUint32(0, id >>> 0);
	view.setUint32(4, 0x69636564); // 'iced'
	return buf;
}

export function decodeRttProbe(data: unknown): number | null {
	if (!(data instanceof ArrayBuffer) || data.byteLength !== RTT_PROBE_BYTES) return null;
	const view = new DataView(data);
	return view.getUint32(4) === 0x69636564 ? view.getUint32(0) : null;
}

export interface HostSendOptions {
	/** Round-trip probe channel on the control connection (see `openRttChannel`). */
	rttChannel?: RTCDataChannel | null;
	/** Fresh 256-bit resume ticket delivered inside the PQ-encrypted DataChannel. */
	resumeTicket?: string;
	/** Room ID that a receiver needs to come back with this ticket. */
	roomId?: string;
	/** True when Host already verified a fresh PQ session + crypto_resume_proof for this peer. */
	expectResumeRequest?: boolean;
	/** The receiver holds a checkpoint that cannot be verified. Tell it to start over. */
	rejectResume?: boolean;
	/** Async streaming SHA-256 factory (Worker-backed WasmSha256) for O(1)-RAM prefix verification. */
	createSha256?: () => Promise<AsyncSha256Handle>;
	/** Keep L0 strictly control-only once any bulk lane (L1..LN) is open (enabled for >= 4 MiB transfers). */
	dedicatedControlLane?: boolean;
	/**
	 * Callback asking the room orchestrator to close & respawn a persistently quarantined bulk lane
	 * with a fresh monotonic incarnation. Return `true` if replacement was actually initiated.
	 */
	onRequestLaneReplacement?: (laneId: number, reason: string) => boolean | void;
	/** Called once the receiver's manifest_ready arrives, with its optional capabilities. */
	onPeerReady?: (peer: { relayWs: boolean }) => void;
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

/**
 * Compute standard SHA-256 of `file[0..byteOffset)` in O(1) RAM using Rust/WASM `sha2`.
 * Returns null once `stopped` says that nobody waits for the result any more.
 */
export async function computeFilePrefixSha256(
	file: Blob,
	byteOffset: number,
	createSha256: () => Promise<AsyncSha256Handle>,
	stopped: () => boolean
): Promise<string | null> {
	const hasher = await createSha256();
	try {
		let offset = 0;
		const limit = Math.min(file.size, Math.max(0, byteOffset));
		while (offset < limit) {
			if (stopped()) return null;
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

export interface ConnectionPath {
	details: ConnectionDetails;
	pairId: string | null;
	discards: number | null;
	remoteRelay: boolean;
	/** Cumulative STUN consent RTT on the selected pair, for interval averages. */
	stun?: { totalSec: number; responses: number } | null;
}

function unknownPath(connectionType: ConnectionTypeLabel): ConnectionPath {
	return {
		details: { connectionType, transportDetail: null, localRelayProtocol: null, rttMs: null },
		pairId: null, discards: null, remoteRelay: false, stun: null
	};
}

export async function detectConnectionDetails(pc: RTCPeerConnection): Promise<ConnectionDetails> {
	return (await readConnectionPath(pc)).details;
}

/**
 * Authoritative W3C WebRTC Statistics route inspector:
 * 1) Reads `transport.selectedCandidatePairId` first (never picks an arbitrary non-selected `succeeded` pair).
 * 2) Falls back only to a single `nominated && succeeded` pair if `transport` stats are absent.
 * 3) Reads `local.relayProtocol` for TURN transport (never misclassifies TURN TCP/TLS as UDP from peer-facing `protocol`).
 */
export async function readConnectionPath(pc: RTCPeerConnection): Promise<ConnectionPath> {
	if (['disconnected', 'failed', 'closed'].includes(pc.connectionState)) {
		return unknownPath('Disconnected');
	}
	// The nominated pair can be ready while DTLS/SCTP is still connecting.
	if (pc.connectionState === 'new' || (pc.connectionState === 'connecting' &&
		pc.iceConnectionState !== 'connected' && pc.iceConnectionState !== 'completed')) {
		return unknownPath('Connecting');
	}
	try {
		const stats = await pc.getStats();
		const byId = stats as unknown as ReadonlyMap<string, Record<string, unknown>>;
		let selectedPairId: string | null = null;
		const nominated: Record<string, unknown>[] = [];
		for (const r of byId.values()) {
			if (r.type === 'transport' && typeof r.selectedCandidatePairId === 'string') {
				selectedPairId = r.selectedCandidatePairId;
			}
			if (r.type === 'candidate-pair' && r.state === 'succeeded' &&
				(r.selected === true || r.nominated === true)) {
				nominated.push(r);
			}
		}
		// Never substitute a stale nominated pair when a transport points to a missing report.
		const selected = nominated.filter((p) => p.selected === true);
		const pair = selectedPairId ? byId.get(selectedPairId)
			: selected.length === 1 ? selected[0] : nominated.length === 1 ? nominated[0] : undefined;
		if (pair?.type !== 'candidate-pair' || typeof pair.id !== 'string') return unknownPath('Unknown');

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

		const totalRtt = pair.totalRoundTripTime;
		const responses = pair.responsesReceived;
		const stun = typeof totalRtt === 'number' && Number.isFinite(totalRtt) && totalRtt >= 0 &&
			typeof responses === 'number' && Number.isSafeInteger(responses) && responses >= 0
			? { totalSec: totalRtt, responses } : null;
		const count = pair.packetsDiscardedOnSend;
		const discards = typeof count === 'number' && Number.isSafeInteger(count) && count >= 0
			? count : null;
		const relay = lt === 'relay' || rt === 'relay';
		// Missing candidate reports do not establish a direct path.
		const connectionType = relay ? 'Secure Relay' : !lt || !rt ? 'Unknown'
			: lt === 'host' && rt === 'host' ? 'Local network' : 'Direct P2P';
		const transportDetail = relay
			? localRelayProtocol === 'tls' || localRelayProtocol === 'tcp' ? 'TURN TCP/TLS'
				: localRelayProtocol === 'udp' ? 'TURN UDP' : 'TURN'
			: connectionType === 'Unknown' ? null : localProto.toUpperCase() || 'UDP';
		return {
			details: { connectionType, transportDetail, localRelayProtocol, rttMs },
			pairId: pair.id, discards, remoteRelay: rt === 'relay' || !rt, stun
		};
	} catch {
		return unknownPath('Unknown');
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
	/** Backend that created the room. The host token must never go to another one. */
	apiBase: string;
	pinOrPassword: string;
	connectionMode: string;
	fallbackEnabled: boolean;
	/** The host chose iced.cloud's relays. Only then may bulk data use the API's WebSocket relay. */
	hostedRelay?: boolean;
	iceServers: RTCIceServer[];
	iceReceivedAt?: ReturnType<typeof iceReceiptTime>;
	/** The part of `iceServers` that the user entered. The server cannot supply it again. */
	customIce?: RTCIceServer[];
	files: SelectedFileItem[];
}

/** Tab-scoped non-PIN host room capability stored in sessionStorage so hard reloads never drop Host into Guest mode. */
export interface SessionHostRoomMeta {
	roomId: string;
	hostToken: string;
	hostPeerId: string;
	shareUrl: string;
	apiBase: string;
	connectionMode: string;
	fallbackEnabled: boolean;
	hostedRelay?: boolean;
	iceServers: RTCIceServer[];
	customIce?: RTCIceServer[];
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
	data.iceReceivedAt ??= iceReceiptTime();
	pendingHandoff = data;
	if (typeof window !== 'undefined') {
		(window as unknown as Record<string, unknown>)[HOST_HANDOFF_KEY] = data;
		try {
			const meta: SessionHostRoomMeta = {
				roomId: data.roomId,
				hostToken: data.hostToken,
				hostPeerId: data.hostPeerId,
				shareUrl: data.shareUrl,
				apiBase: data.apiBase,
				connectionMode: data.connectionMode,
				fallbackEnabled: data.fallbackEnabled,
				hostedRelay: data.hostedRelay,
				iceServers: stripIceCredentials(data.iceServers),
				customIce: data.customIce && stripIceCredentials(data.customIce)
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
