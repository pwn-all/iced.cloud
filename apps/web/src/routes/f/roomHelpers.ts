import { Blob as NodeBlob } from 'node:buffer';
import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { resetApiBaseUrl } from '@lib/api';
import {
	clearPendingHostRoom,
	CHUNK_PAYLOAD_BYTES,
	FLAG_FINAL_CHUNK,
	FRAME_CONTROL,
	FRAME_FILE_CHUNK,
	FRAME_MANIFEST,
	setPendingHostRoom,
	type PendingHostRoomHandoff
} from '@lib/webrtc/transferEngine';
import Page from './+page.svelte';

const crypto = vi.hoisted(() => ({ load: vi.fn() }));
vi.mock('@lib/crypto/cryptoWorkerClient', () => ({ loadAsyncCryptoEngine: crypto.load }));
export { crypto };

export class FakeSocket extends EventTarget {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	static readonly CLOSED = 3;
	/** Signaling sockets. Relay sockets are kept apart. */
	static all: FakeSocket[] = [];
	static relays: FakeSocket[] = [];
	readyState = 0;
	bufferedAmount = 0;
	/** Like after a network change that nobody told the browser about. */
	dead = false;
	confirmApprovals = true;
	sent: Array<Record<string, unknown>> = [];
	onopen: (() => void) | null = null;
	onclose: (() => void) | null = null;
	onmessage: ((ev: { data: string }) => void) | null = null;

	constructor(readonly url: string) {
		super();
		(url.endsWith('/relay') ? FakeSocket.relays : FakeSocket.all).push(this);
	}
	data: { at: number; bytes: Uint8Array }[] = [];
	controls: Array<Record<string, unknown>> = [];
	send(data: string | Uint8Array) {
		if (this.readyState === 0) throw new Error('Socket is not open.');
		// A browser drops the message without an error.
		if (this.readyState !== 1) return;
		if (typeof data !== 'string') {
			const { header, plaintext } = decodeFrame(data);
			const body = header.frame_type === FRAME_CONTROL ? JSON.parse(new TextDecoder().decode(plaintext)) : null;
			if (body) this.controls.push(body);
			else this.data.push({ at: header.chunk_index, bytes: plaintext });
			return;
		}
		const message = JSON.parse(data);
		this.sent.push(message);
		if (message.type === 'host_approve_peer' && !this.dead && this.confirmApprovals) {
			queueMicrotask(() => this.deliver({ type: 'peer_approved', peer_id: message.peer_id }));
		}
		if (message.type === 'ping' && !this.dead) queueMicrotask(() => this.deliver({ type: 'pong' }));
	}
	private deliver(message: object) {
		const data = JSON.stringify(message);
		this.onmessage?.({ data });
		this.dispatchEvent(new MessageEvent('message', { data }));
	}
	open() {
		this.readyState = 1;
		this.onopen?.();
		this.dispatchEvent(new Event('open'));
	}
	close() {
		if (this.readyState === 3) return;
		this.readyState = 3;
		this.onclose?.();
		this.dispatchEvent(new Event('close'));
	}
	async receive(...messages: object[]) {
		for (const message of messages) this.deliver(message);
		await settle();
	}
	types() {
		return this.sent.map((m) => m.type).filter((type) => type !== 'ping');
	}
	last(type: string) {
		return this.sent.filter((m) => m.type === type).at(-1);
	}
}

export class FakeChannel extends EventTarget {
	readyState = 'connecting';
	binaryType = 'arraybuffer';
	bufferedAmount = 0;
	bufferedAmountLowThreshold = 0;
	onopen: (() => void) | null = null;
	onclose: (() => void) | null = null;
	onerror: (() => void) | null = null;
	onmessage: ((ev: { data: unknown }) => void) | null = null;
	frames: Array<{ type: number; body: Record<string, unknown> | null }> = [];

	constructor(readonly label: string) {
		super();
	}
	send(wire: Uint8Array) {
		const { header, plaintext } = decodeFrame(wire);
		let body = null;
		try {
			body = JSON.parse(new TextDecoder().decode(plaintext));
		} catch {
			// file data
		}
		this.frames.push({ type: header.frame_type, body });
	}
	open() {
		this.readyState = 'open';
		this.onopen?.();
		this.dispatchEvent(new Event('open'));
	}
	close() {
		if (this.readyState === 'closed') return;
		this.readyState = 'closed';
		this.onclose?.();
		this.dispatchEvent(new Event('close'));
	}
	async receive(...frames: Uint8Array[]) {
		for (const frame of frames) this.onmessage?.({ data: frame.slice().buffer });
		await settle();
	}
	/** Names of the control messages and manifests sent so far. */
	log() {
		return this.frames.map(({ type, body }) => (type === FRAME_MANIFEST ? 'manifest' : body?.type ?? 'data'));
	}
}

export class FakePeerConnection extends EventTarget {
	static all: FakePeerConnection[] = [];
	connectionState = 'new';
	iceConnectionState = 'new';
	iceGatheringState = 'new';
	onicegatheringstatechange: (() => void) | null = null;
	signalingState = 'stable';
	localDescription: unknown = null;
	remoteDescription: { type: string; sdp: string } | null = null;
	channels: FakeChannel[] = [];
	ondatachannel: ((ev: { channel: FakeChannel }) => void) | null = null;
	onconnectionstatechange: (() => void) | null = null;
	onicecandidate: ((ev: { candidate: { candidate: string; toJSON(): object } }) => void) | null = null;
	oniceconnectionstatechange: (() => void) | null = null;

	constructor(readonly config: RTCConfiguration) {
		super();
		FakePeerConnection.all.push(this);
	}
	createDataChannel(label: string) {
		const channel = new FakeChannel(label);
		this.channels.push(channel);
		return channel;
	}
	async createOffer() {
		return { type: 'offer', sdp: 'v=0' };
	}
	async createAnswer() {
		return { type: 'answer', sdp: 'v=0' };
	}
	async setLocalDescription(d: { type: string }) {
		this.localDescription = d;
		if (d.type === 'offer') this.signalingState = 'have-local-offer';
	}
	async setRemoteDescription(d: { type: string; sdp: string }) {
		this.remoteDescription = d;
		this.signalingState = d.type === 'answer' ? 'stable' : 'have-remote-offer';
		this.dispatchEvent(new Event('signalingstatechange'));
	}
	readonly candidates: RTCIceCandidateInit[] = [];
	async addIceCandidate(candidate: RTCIceCandidateInit) {
		if (!this.remoteDescription) throw new DOMException('Missing remote description', 'InvalidStateError');
		this.candidates.push(candidate);
	}
	async getStats() {
		return new Map();
	}
	close() {
		this.connectionState = 'closed';
	}
	/** The page's own transfer channel (not a probe or round-trip channel). */
	get main() {
		return this.channels.find((c) => c.label === 'iced-pq-transfer')!;
	}
	static get rooms() {
		return FakePeerConnection.all.filter((pc) => pc.main || pc.ondatachannel);
	}
}

/** Test framing: [type, flags, file, chunk] followed by the plaintext. */
export function encodeFrame(type: number, plaintext: Uint8Array, file = 0, chunk = 0, flags = FLAG_FINAL_CHUNK) {
	const wire = new Uint8Array(11 + plaintext.byteLength);
	wire.set([type, flags, file]);
	new DataView(wire.buffer).setBigUint64(3, BigInt(chunk));
	wire.set(plaintext, 11);
	return wire;
}
function decodeFrame(wire: Uint8Array) {
	const [frame_type, flags, file_id] = wire;
	const chunk_index = Number(new DataView(wire.buffer, wire.byteOffset).getBigUint64(3));
	return { header: { frame_type, flags, file_id, chunk_index, seq: 0 }, plaintext: wire.slice(11) };
}
export const control = (body: object) => encodeFrame(FRAME_CONTROL, new TextEncoder().encode(JSON.stringify(body)));

let sessions = 0;
export const openLaneFrame = vi.fn(async (wire: Uint8Array) => decodeFrame(wire));

function fakeSession(open = async (wire: Uint8Array) => decodeFrame(wire)): AsyncTransferSession {
	const id = ++sessions;
	let freed = false;
	const incarnations = new Map<number, number>();
	return {
		sasCode: `SAS-${id}`,
		sessionIdHex: `session-${id}`,
		getTxDataSeq: () => 0n,
		getTxControlSeq: () => 0n,
		deriveLane: async (id: number, n: number) => {
			if (id < 1 || id > 8 || n <= (incarnations.get(id) ?? 0)) throw new Error('Lane key reused');
			incarnations.set(id, n);
			return fakeSession((wire) => openLaneFrame(wire));
		},
		sealFrame: async (type: number, file: number, chunk: bigint, flags: number, plaintext: Uint8Array) =>
			encodeFrame(type, plaintext, file, Number(chunk), flags),
		sealFrameBatch: async (items: Parameters<AsyncTransferSession['sealFrameBatch']>[0]) =>
			items.map((f) => encodeFrame(f.frameType, f.plaintext, f.fileId, Number(f.chunkIndex), f.flags)),
		openFrame: async (wire: Uint8Array) => {
			if (freed) throw new Error('Session handle not found.');
			return open(wire);
		},
		free: async () => { freed = true; }
	} as unknown as AsyncTransferSession;
}

export const engine = {
	isWorkerBacked: true,
	validateManifestJson: vi.fn(async (_json: string) => {}),
	computeResumeProof: vi.fn(async (ticket: string, session: string) => `${ticket}/${session}`),
	verifyResumeProof: vi.fn(async (ticket: string, _session: string, proof: string) => proof.startsWith(`${ticket}/`)),
	createSha256: async () => ({ update: async () => {}, snapshotHex: async () => 'a'.repeat(64), free: async () => {} }),
	hostHandshakeRespond: vi.fn(async (..._args: string[]) => ({
		serverHelloJson: 'server-hello', finish: async () => fakeSession(), free: async () => {}
	})),
	receiverHandshakeStart: vi.fn(async (..._args: string[]) => ({
		clientHelloJson: 'client-hello',
		finish: async (): Promise<{ clientConfirmJson: string; session: AsyncTransferSession }> =>
			({ clientConfirmJson: 'client-confirm', session: fakeSession() }),
		free: async () => {}
	}))
};

export async function settle() {
	for (let i = 0; i < 20; i++) await Promise.resolve();
	await vi.advanceTimersByTimeAsync(0);
	await tick();
}

export const text = () => document.body.textContent!.replace(/\s+/g, ' ');

/** jsdom files cannot be streamed. */
export function source(data: string): File {
	return Object.assign(new File([data], 'a.txt'), {
		stream: () => new Response(data).body as ReadableStream<Uint8Array<ArrayBuffer>>
	});
}

export const HOST: PendingHostRoomHandoff = {
	roomId: 'abcdefg',
	hostToken: 'host-token',
	hostPeerId: 'host-1',
	shareUrl: 'https://one.example/f#abcdefg',
	apiBase: 'https://one.example',
	pinOrPassword: '48205917',
	connectionMode: 'Direct',
	fallbackEnabled: true,
	hostedRelay: true,
	iceServers: [{ urls: 'stun:stun.example' }],
	files: [{ fileId: 1, relativePath: 'a.txt', file: source('data'), size: 4, mimeType: '' }]
};

let app: Record<string, unknown> | null = null;

export async function open(hash = HOST.roomId) {
	window.location.hash = `#${hash}`;
	app = mount(Page, { target: document.body });
	await settle();
}

export async function openHost(room: Partial<PendingHostRoomHandoff> = {}) {
	setPendingHostRoom({ ...HOST, ...room });
	await open();
	const ws = FakeSocket.all.at(-1)!;
	ws.open();
	await ws.receive({ type: 'authenticated', role: 'host', room_id: HOST.roomId, peer_id: HOST.hostPeerId });
	return ws;
}

export const joined = (peer_id: string, stage = 'authenticating') =>
	({ type: 'peer_joined', peer_id, peer_name: `Name ${peer_id}`, browser_family: 'Firefox', os_label: 'Linux', stage });
export const hello = (from_peer_id: string) => ({ type: 'crypto_client_hello', from_peer_id, payload: '{}' });
export const confirmed = (from_peer_id: string) => ({ type: 'crypto_client_confirm', from_peer_id, payload: '{}' });

/** A receiver joins and proves that it knows the PIN. */
export async function authenticate(ws: FakeSocket, id = 'p1') {
	await ws.receive(joined(id));
	await ws.receive(hello(id));
	await ws.receive(confirmed(id));
	await ws.receive({ type: 'peer_auth_updated', peer_id: id, stage: 'awaiting_host_approval' });
}

export const button = (label: string | RegExp) =>
	[...document.querySelectorAll('button')].find((b) => b.textContent!.replace(/\s+/g, ' ').match(label));
export async function click(label: string | RegExp) {
	const target = button(label);
	if (!target) throw new Error(`No button "${label}" in: ${text()}`);
	target.click();
	await settle();
}

/** The state after a page reload: only the tab's session storage is left. */
export async function reloadHost(room: Partial<PendingHostRoomHandoff> = {}) {
	setPendingHostRoom({ ...HOST, ...room });
	clearPendingHostRoom();
	await open();
}

export async function submitResume(pin = HOST.pinOrPassword, files = [new File(['data'], 'a.txt')]) {
	const picker = document.querySelector<HTMLInputElement>('input[type=file]')!;
	Object.defineProperty(picker, 'files', { value: files, configurable: true });
	picker.dispatchEvent(new Event('change', { bubbles: true }));
	const field = document.querySelector<HTMLInputElement>('input[type=password]')!;
	field.value = pin;
	field.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
	document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
	await settle();
}

export const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
export const fetchMock = vi.fn(async (url: string, _init?: RequestInit): Promise<Response> => {
	throw new Error(`Unexpected request to ${url}`);
});

beforeEach(() => {
	vi.useFakeTimers();
	fetchMock.mockReset();
	vi.stubGlobal('fetch', fetchMock);
	FakeSocket.all = [];
	FakeSocket.relays = [];
	resetApiBaseUrl();
	clearPendingHostRoom();
	window.sessionStorage.clear();
	vi.stubGlobal('WebSocket', FakeSocket);
	vi.stubGlobal('RTCPeerConnection', FakePeerConnection);
	URL.createObjectURL = () => 'blob:test';
	URL.revokeObjectURL = () => {};
	vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
	FakePeerConnection.all = [];
	sessions = 0;
	openLaneFrame.mockReset();
	crypto.load.mockResolvedValue(engine);
	engine.hostHandshakeRespond.mockClear();
});

export async function leaveRoom() {
	if (app) await unmount(app);
	app = null;
}

afterEach(async () => {
	await leaveRoom();
	// The module keeps sockets that were opened early.
	for (const socket of [...FakeSocket.relays, ...FakeSocket.all]) socket.close();
	document.body.innerHTML = '';
	vi.useRealTimers();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

export async function sending() {
	const ws = await openHost();
	await authenticate(ws);
	await click('Send files');
	const dc = FakePeerConnection.rooms[0].main;
	dc.open();
	await settle();
	await dc.receive(control({ type: 'manifest_ready' }));
	expect(dc.log()).toContain('manifest');
	return { ws, dc };
}

export const ADMISSION = {
	room_id: HOST.roomId, admission_token: 'admission', peer_id: 'me', peer_name: 'Blue Fox',
	host_peer_id: HOST.hostPeerId, hosted_relay: false, ice_servers: [{ urls: 'stun:stun.example' }]
};
export const FILE_SIZE = 2 * CHUNK_PAYLOAD_BYTES;
export const manifestFrame = (size = FILE_SIZE, name = 'a.bin') => encodeFrame(FRAME_MANIFEST, manifestBytes(size, name));
export const manifestBytes = (size = FILE_SIZE, name = 'a.bin') => new TextEncoder().encode(JSON.stringify({
	protocol_version: 1, total_files: 1, total_bytes: size,
	entries: [{ file_id: 1, relative_path: name, size, mime_type: null, sha256_hex: null }]
}));
export const chunkFrame = (index: number, last = false) =>
	encodeFrame(FRAME_FILE_CHUNK, new Uint8Array(CHUNK_PAYLOAD_BYTES), 1, index, last ? FLAG_FINAL_CHUNK : 0);
export const TICKET = 't'.repeat(43);

export const lastSocket = () => FakeSocket.all.at(-1)!;
export const lastRoom = () => FakePeerConnection.rooms.at(-1)!;
export const alertText = () => document.querySelector('.alert-error')?.textContent ?? '';
export const atForm = () => Boolean(button('Authenticate & Request Access'));

export async function submitPin(pin = HOST.pinOrPassword) {
	const field = document.querySelector<HTMLInputElement>('input[type=password]')!;
	field.value = pin;
	field.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
	document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
	await settle();
}

/** Run the handshake on the newest socket up to the host's approval. */
export async function handshake() {
	const ws = lastSocket();
	ws.open();
	await ws.receive({ type: 'authenticated', role: 'peer', room_id: HOST.roomId, peer_id: 'me' });
	await ws.receive({ type: 'crypto_server_hello', from_peer_id: HOST.hostPeerId, payload: '{}' });
	await ws.receive({ type: 'peer_auth_updated', peer_id: 'me', stage: 'awaiting_host_approval' });
	return ws;
}

/** Approve, offer and open the channel. The ticket is the first frame of every host. */
export async function connect(ws: FakeSocket, attempt = 1, ticket = true) {
	await ws.receive({ type: 'peer_approved', peer_id: 'me' });
	await ws.receive({
		type: 'rtc_offer', from_peer_id: HOST.hostPeerId, sdp: 'v=0', stage: 'auto', attempt_id: attempt, lane_id: 0
	});
	const dc = new FakeChannel('iced-pq-transfer');
	lastRoom().ondatachannel!({ channel: dc });
	dc.open();
	await settle();
	if (ticket) await dc.receive(control({ type: 'resume_ticket', ticket: TICKET }));
	return dc;
}

export async function join() {
	fetchMock.mockImplementation(async () => json(ADMISSION));
	await open();
	await submitPin();
	return handshake();
}

export async function receiving({ ticket = true } = {}) {
	const ws = await join();
	const dc = await connect(ws, 1, ticket);
	await dc.receive(manifestFrame(), chunkFrame(0));
	expect(dc.log()).toContain('manifest_ready');
	expect(text()).toContain('Screen awake');
	return { ws, dc };
}

/** Lose the data channel and wait for the first new attempt. */
export async function interrupted() {
	const { ws, dc } = await receiving();
	dc.close();
	await settle();
	expect(text()).toContain('Connection interrupted');
	const before = FakeSocket.all.length;
	await vi.advanceTimersByTimeAsync(1200);
	expect(FakeSocket.all.length).toBe(before + 1);
	return { ws, dc };
}

export async function pair(lane: FakeSocket, rtt_ms = [5, 95]) {
	lane.open();
	await lane.receive({ paired: true, n: lane.sent[0].n, rtt_ms });
	return lane;
}

export async function relayHost(count = 1, distances = [5, 95], size = 1024, iceServers = HOST.iceServers) {
	// jsdom blobs lack arrayBuffer. Allocate only the slices actually read.
	vi.stubGlobal('Blob', NodeBlob);
	const file = Object.assign(source(''), {
		slice: (from: number, to: number) => new Blob([new Uint8Array(to - from)])
	});
	const ws = await openHost({ iceServers, files: [{ ...HOST.files[0], file, size }] });
	await authenticate(ws);
	const lanes = FakeSocket.relays;
	for (let i = 0; i < count; i++) await pair(lanes[i], distances);
	return { ws, lanes, lane: lanes[0] };
}

export async function relayReceiver() {
	fetchMock.mockImplementation(async () => json({ ...ADMISSION, hosted_relay: true }));
	await open();
	await submitPin();
	const ws = await handshake();
	const lane = await pair(FakeSocket.relays[0]);
	return { ws, lane };
}

export async function overRelay(lane: FakeSocket, ...frames: (Uint8Array | object)[]) {
	for (const frame of frames) {
		const wire = frame instanceof Uint8Array ? frame
			: encodeFrame(FRAME_CONTROL, new TextEncoder().encode(JSON.stringify(frame)), 0, 0, 0);
		lane.dispatchEvent(new MessageEvent('message', { data: wire.slice().buffer }));
	}
	await settle();
}

export const streamFrame = (at: number, bytes: Uint8Array) => encodeFrame(FRAME_FILE_CHUNK, bytes, 0, at, 0);

export function streamBytes() {
	const list = manifestBytes(1024);
	const bytes = new Uint8Array(4 + list.length + 1024);
	new DataView(bytes.buffer).setUint32(0, list.length);
	bytes.set(list, 4);
	return bytes;
}
