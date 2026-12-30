import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { resetApiBaseUrl, setApiBaseUrl } from '@lib/api';
import {
	clearPendingHostRoom,
	CHUNK_PAYLOAD_BYTES,
	FLAG_FINAL_CHUNK,
	FRAME_CONTROL,
	FRAME_FILE_CHUNK,
	FRAME_FILE_COMPLETE,
	FRAME_MANIFEST,
	HostFileSender,
	ReceiverFileSaver,
	setPendingHostRoom,
	type PendingHostRoomHandoff
} from '@lib/webrtc/transferEngine';
import Page from './+page.svelte';

const crypto = vi.hoisted(() => ({ load: vi.fn() }));
vi.mock('@lib/crypto/cryptoWorkerClient', () => ({ loadAsyncCryptoEngine: crypto.load }));

class FakeSocket extends EventTarget {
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
	/** Names of the control messages and manifests sent through a relay socket. */
	frames: string[] = [];
	send(data: string | Uint8Array) {
		if (this.readyState === 0) throw new Error('Socket is not open.');
		// A browser drops the message without an error.
		if (this.readyState !== 1) return;
		if (typeof data !== 'string') {
			const { header, plaintext } = decodeFrame(data);
			this.frames.push(header.frame_type === FRAME_MANIFEST ? 'manifest' : header.frame_type === FRAME_CONTROL
				? JSON.parse(new TextDecoder().decode(plaintext)).type : 'data');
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

class FakeChannel extends EventTarget {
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

class FakePeerConnection extends EventTarget {
	static all: FakePeerConnection[] = [];
	connectionState = 'new';
	iceConnectionState = 'new';
	iceGatheringState = 'new';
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
	}
	async addIceCandidate() {}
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
function encodeFrame(type: number, plaintext: Uint8Array, file = 0, chunk = 0, flags = FLAG_FINAL_CHUNK) {
	const wire = new Uint8Array(4 + plaintext.byteLength);
	wire.set([type, flags, file, chunk]);
	wire.set(plaintext, 4);
	return wire;
}
function decodeFrame(wire: Uint8Array) {
	const [frame_type, flags, file_id, chunk_index] = wire;
	return { header: { frame_type, flags, file_id, chunk_index, seq: 0 }, plaintext: wire.slice(4) };
}
const control = (body: object) => encodeFrame(FRAME_CONTROL, new TextEncoder().encode(JSON.stringify(body)));

let sessions = 0;
let openLaneFrame = async (wire: Uint8Array) => decodeFrame(wire);

function fakeSession(open = async (wire: Uint8Array) => decodeFrame(wire)): AsyncTransferSession {
	const id = ++sessions;
	let freed = false;
	return {
		sasCode: `SAS-${id}`,
		sessionIdHex: `session-${id}`,
		getTxDataSeq: () => 0n,
		getTxControlSeq: () => 0n,
		deriveLane: async () => fakeSession((wire) => openLaneFrame(wire)),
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

const engine = {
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

async function settle() {
	for (let i = 0; i < 20; i++) await Promise.resolve();
	await vi.advanceTimersByTimeAsync(0);
	await tick();
}

const text = () => document.body.textContent!.replace(/\s+/g, ' ');

/** jsdom files cannot be streamed. */
function source(data: string): File {
	return Object.assign(new File([data], 'a.txt'), {
		stream: () => new Response(data).body as ReadableStream<Uint8Array<ArrayBuffer>>
	});
}

const HOST: PendingHostRoomHandoff = {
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

async function open(hash = HOST.roomId) {
	window.location.hash = `#${hash}`;
	app = mount(Page, { target: document.body });
	await settle();
}

async function openHost(room: Partial<PendingHostRoomHandoff> = {}) {
	setPendingHostRoom({ ...HOST, ...room });
	await open();
	const ws = FakeSocket.all.at(-1)!;
	ws.open();
	await ws.receive({ type: 'authenticated', role: 'host', room_id: HOST.roomId, peer_id: HOST.hostPeerId });
	return ws;
}

const joined = (peer_id: string, stage = 'authenticating') =>
	({ type: 'peer_joined', peer_id, peer_name: `Name ${peer_id}`, browser_family: 'Firefox', os_label: 'Linux', stage });
const hello = (from_peer_id: string) => ({ type: 'crypto_client_hello', from_peer_id, payload: '{}' });
const confirmed = (from_peer_id: string) => ({ type: 'crypto_client_confirm', from_peer_id, payload: '{}' });

/** A receiver joins and proves that it knows the PIN. */
async function authenticate(ws: FakeSocket, id = 'p1') {
	await ws.receive(joined(id));
	await ws.receive(hello(id));
	await ws.receive(confirmed(id));
	await ws.receive({ type: 'peer_auth_updated', peer_id: id, stage: 'awaiting_host_approval' });
}

const button = (label: string | RegExp) =>
	[...document.querySelectorAll('button')].find((b) => b.textContent!.replace(/\s+/g, ' ').match(label));
async function click(label: string | RegExp) {
	const target = button(label);
	if (!target) throw new Error(`No button "${label}" in: ${text()}`);
	target.click();
	await settle();
}

/** The state after a page reload: only the tab's session storage is left. */
async function reloadHost(room: Partial<PendingHostRoomHandoff> = {}) {
	setPendingHostRoom({ ...HOST, ...room });
	clearPendingHostRoom();
	await open();
}

async function submitResume(pin = HOST.pinOrPassword, files = [new File(['data'], 'a.txt')]) {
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

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const fetchMock = vi.fn(async (url: string, _init?: RequestInit): Promise<Response> => {
	throw new Error(`Unexpected request to ${url}`);
});

beforeEach(() => {
	vi.useFakeTimers();
	fetchMock.mockClear();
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
	openLaneFrame = async (wire) => decodeFrame(wire);
	crypto.load.mockResolvedValue(engine);
	engine.hostHandshakeRespond.mockClear();
});

afterEach(async () => {
	if (app) await unmount(app);
	app = null;
	// The module keeps sockets that were opened early.
	for (const socket of [...FakeSocket.relays, ...FakeSocket.all]) socket.close();
	document.body.innerHTML = '';
	vi.useRealTimers();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

describe('backend of a room', () => {
	it('keeps the host on the backend that created the room', async () => {
		setApiBaseUrl('https://two.example');
		const ws = await openHost();
		expect(ws.url).toBe('wss://one.example/api/v1/signaling');
		expect(ws.last('auth_host')).toMatchObject({ host_token: 'host-token' });
	});

	it('still knows that backend after a reload', async () => {
		setApiBaseUrl('https://two.example');
		fetchMock.mockResolvedValue(json({ ice_servers: [] }));
		await reloadHost();
		await submitResume();
		expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(['https://one.example/api/v1/rooms/ice']);
		expect(FakeSocket.all.map((ws) => ws.url)).toEqual(['wss://one.example/api/v1/signaling']);
	});
});

describe('host approval', () => {
	it('shows only the code of its own handshake and does not tell the server', async () => {
		const ws = await openHost();
		await authenticate(ws);
		expect(text()).toContain('SAS: SAS-1');
		expect(ws.last('host_auth_outcome')).toMatchObject({ authenticated: true, sas_code: null });

		await ws.receive(joined('p2'));
		await ws.receive({
			type: 'peer_auth_updated', peer_id: 'p2', stage: 'awaiting_host_approval', sas_code: 'FORGED'
		});
		expect(text()).not.toContain('FORGED');
		expect(button('Send files to Name p2')).toBeUndefined();
	});

	it('does not let a second handshake replace the receiver whose code was compared', async () => {
		const ws = await openHost();
		await authenticate(ws);
		await ws.receive(hello('p1'));
		await ws.receive(confirmed('p1'));
		expect(engine.hostHandshakeRespond).toHaveBeenCalledOnce();
		expect(text()).toContain('SAS: SAS-1');

		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		await ws.receive(joined('p1'));
		await ws.receive(hello('p1'));
		await ws.receive(confirmed('p1'));
		expect(engine.hostHandshakeRespond).toHaveBeenCalledOnce();
		expect(button('Send files')).toBeUndefined();
	});

	it('retries an unconfirmed authentication outcome before sending a pending approval', async () => {
		const ws = await openHost();
		await ws.receive(joined('p1'), hello('p1'), confirmed('p1'));
		const outcome = ws.last('host_auth_outcome');
		await vi.advanceTimersByTimeAsync(6_000);
		expect(ws.types().filter((type) => type === 'host_auth_outcome')).toHaveLength(1);
		await ws.receive({ type: 'error', code: 'SERVICE_UNAVAILABLE', message: 'Room store unavailable.' });
		await click('Send files');
		await vi.advanceTimersByTimeAsync(3_000);
		expect(ws.sent.filter((m) => m.type === 'host_auth_outcome')).toEqual([outcome, outcome]);
		expect(ws.last('host_approve_peer')).toBeUndefined();
		const notice = { type: 'peer_auth_updated', peer_id: 'p1', stage: 'awaiting_host_approval' };
		await ws.receive(notice, notice);
		expect(ws.types().filter((type) => type === 'host_approve_peer')).toHaveLength(1);
		expect(FakePeerConnection.rooms).toHaveLength(1);
	});

	it('repeats an unconfirmed approval after reconnect and lets the host retry a failed one', async () => {
		const ws = await openHost();
		await authenticate(ws);
		ws.dead = true;
		await click('Send files');
		expect(ws.types().at(-1)).toBe('host_approve_peer');
		expect(button('Send files')).toBeUndefined();
		expect(FakePeerConnection.rooms).toHaveLength(0);

		await vi.advanceTimersByTimeAsync(52_000);
		const next = lastSocket();
		next.confirmApprovals = false;
		next.open();
		await next.receive(
			{ type: 'authenticated', role: 'host' }, joined('p1', 'approved'),
			{ type: 'peer_auth_updated', peer_id: 'p1', stage: 'approved' }
		);
		expect(next.last('host_approve_peer')).toMatchObject({ peer_id: 'p1' });
		expect(next.last('rtc_offer')).toBeUndefined();
		const asked = () => next.types().filter((type) => type === 'host_approve_peer').length;
		expect(asked()).toBe(1);
		await next.receive({ type: 'error', code: 'SERVICE_UNAVAILABLE', message: 'Room store unavailable.' });
		await vi.advanceTimersByTimeAsync(2_500);
		expect(asked()).toBe(2);
		await vi.advanceTimersByTimeAsync(60_000);
		await click('Send files');
		const sent = next.types().length;
		await vi.advanceTimersByTimeAsync(10_000);
		expect(next.types().slice(sent)).toEqual(['host_approve_peer']);
		const approval = { type: 'peer_approved', peer_id: 'p1' };
		await next.receive(approval, approval);
		expect(FakePeerConnection.rooms).toHaveLength(1);
	});

	it('says why Send cannot run while the server is unreachable', async () => {
		const ws = await openHost();
		await authenticate(ws);
		ws.close();
		await click('Send files');
		expect(document.querySelector('.alert-error')?.textContent).toMatch(/server/i);
		expect(FakePeerConnection.rooms).toEqual([]);
	});
});

describe('failed PIN attempts', () => {
	it('turns receivers away without blaming them once the local limit is reached', async () => {
		const ws = await openHost();
		for (let i = 0; i < 12; i++) {
			await ws.receive(joined(`guess${i}`));
			await ws.receive(hello(`guess${i}`));
			await ws.receive({ type: 'peer_disconnected', peer_id: `guess${i}` });
		}
		await ws.receive(joined('honest'));
		await ws.receive(hello('honest'));
		expect(ws.last('host_reject_peer')).toMatchObject({ peer_id: 'honest' });
		expect(ws.last('host_auth_outcome')).toBeUndefined();
		expect(text()).toContain('Room locally locked');
	});

	it('accepts receivers again after the invitation was rotated', async () => {
		const ws = await openHost();
		for (let i = 0; i < 12; i++) {
			await ws.receive(joined(`guess${i}`));
			await ws.receive(hello(`guess${i}`));
		}
		fetchMock.mockResolvedValue(json({ new_room_id: 'hijkmnp', new_share_url: 'https://one.example/f#hijkmnp' }));
		await click(/^ ?Rotate/);
		await authenticate(ws, 'honest');
		expect(button('Send files to Name honest')).toBeDefined();
	});

	it('does not report its own crypto failure as a wrong PIN', async () => {
		const ws = await openHost();
		engine.hostHandshakeRespond.mockRejectedValueOnce(new Error('Crypto worker terminated.'));
		await ws.receive(joined('p1'));
		await ws.receive(hello('p1'));
		expect(ws.last('host_reject_peer')).toMatchObject({ peer_id: 'p1' });
		expect(ws.last('host_auth_outcome')).toBeUndefined();
	});
});

async function sending() {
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

it.each([65536, 512])('pipelines a 4 MiB folder of small files with %i-byte SCTP messages', async (maxMessageSize) => {
	const file = source('a'.repeat(32 * 1024));
	const files = Array.from({ length: 128 }, (_, i) => ({
		fileId: i + 1, relativePath: `f${i}`, file, size: file.size, mimeType: ''
	}));
	const ws = await openHost({ files });
	await authenticate(ws);
	await click('Send files');
	const pc = FakePeerConnection.rooms[0];
	Object.assign(pc, { sctp: { maxMessageSize } });
	const dc = pc.main;
	dc.open();
	await settle();
	await dc.receive(control({ type: 'manifest_ready' }));
	const completed = () => dc.frames.filter((f) => f.type === FRAME_FILE_COMPLETE).length;
	const first = completed();
	expect(first).toBeGreaterThan(1);
	expect(first).toBeLessThan(files.length);
	expect(dc.frames.length).toBeLessThan(4096);
	expect(FakePeerConnection.all.flatMap((pc) => pc.channels).some((c) => c.label.startsWith('iced-pq-lane-'))).toBe(false);
	await dc.receive(control({ type: 'file_complete_ack', file_id: 1 }));
	expect(completed()).toBe(first + 1);
});

describe('host connection to the server', () => {
	const alive = () => FakeSocket.all.at(-1)!;

	it('keeps trying to reconnect with a capped delay', async () => {
		await openHost();
		for (let i = 0; i < 12; i++) {
			const before = FakeSocket.all.length;
			alive().close();
			await vi.advanceTimersByTimeAsync(Math.min(15_000, 1500 * (i + 1)));
			expect(FakeSocket.all.length).toBe(before + 1);
		}
	});

	it('counts attempts until the server accepts the host again', async () => {
		await openHost();
		alive().close();
		for (const delay of [1500, 3000, 4500]) {
			const before = FakeSocket.all.length;
			await vi.advanceTimersByTimeAsync(delay - 1);
			expect(FakeSocket.all.length).toBe(before);
			await vi.advanceTimersByTimeAsync(1);
			expect(FakeSocket.all.length).toBe(before + 1);
			alive().open();
			alive().close();
		}
	});

	it('reconnects at once when the network returns', async () => {
		await openHost();
		alive().close();
		window.dispatchEvent(new Event('online'));
		await settle();
		expect(FakeSocket.all.length).toBe(2);
		alive().open();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(FakeSocket.all.length).toBe(2);
	});

	it('retries without waiting for close events after a missed ping and a stalled upgrade', async () => {
		const ws = await openHost();
		ws.dead = true;
		vi.spyOn(ws, 'close').mockImplementation(() => { ws.readyState = FakeSocket.CLOSING; });
		await vi.advanceTimersByTimeAsync(51_500);
		const stalled = alive();
		expect(stalled).not.toBe(ws);
		vi.spyOn(stalled, 'close').mockImplementation(() => { stalled.readyState = FakeSocket.CLOSING; });
		await vi.advanceTimersByTimeAsync(9_999);
		expect(stalled.readyState).toBe(FakeSocket.CONNECTING);
		await vi.advanceTimersByTimeAsync(1);
		expect(stalled.readyState).toBe(FakeSocket.CLOSING);
		await vi.advanceTimersByTimeAsync(3_000);
		expect(FakeSocket.all).toHaveLength(3);
		alive().open();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(FakeSocket.all).toHaveLength(3);
	});

	it('notices a connection that died silently', async () => {
		const ws = await openHost();
		await vi.advanceTimersByTimeAsync(120_000);
		expect(FakeSocket.all.length).toBe(1);
		ws.dead = true;
		await vi.advanceTimersByTimeAsync(35_000);
		expect(ws.readyState).toBe(FakeSocket.CLOSED);
		expect(FakeSocket.all.length).toBe(2);
	});

	/** The server names the receivers that are in the room right behind its welcome. */
	async function reconnected(...present: string[]) {
		alive().close();
		await vi.advanceTimersByTimeAsync(1500);
		alive().open();
		await alive().receive(
			{ type: 'authenticated', role: 'host', room_id: HOST.roomId, peer_id: HOST.hostPeerId },
			...present.map((id) => joined(id, 'awaiting_host_approval'))
		);
	}
	const rows = () => [...document.querySelectorAll('.peer-row')].map((row) =>
		`${row.querySelector('strong')!.textContent}: ${row.querySelector('.badge')!.textContent}`);

	it('sends a rejection made offline when the waiting receiver reappears', async () => {
		const ws = await openHost();
		await authenticate(ws);
		ws.close();
		await click('Reject');
		await reconnected('p1');
		expect(alive().last('host_reject_peer')).toMatchObject({ peer_id: 'p1' });
		expect(rows()).toEqual(['Name p1: rejected']);
	});

	it('drops the receivers that left while it was gone, and only those', async () => {
		const ws = await openHost();
		await ws.receive(joined('handshake'));
		for (const id of ['left', 'stays', 'refused']) await authenticate(ws, id);
		[...document.querySelectorAll('button')].filter((b) => b.textContent!.trim() === 'Reject').at(-1)!.click();
		await settle();
		await reconnected('stays', 'new');
		expect(rows()).toEqual([
			'Name handshake: disconnected', 'Name left: disconnected', 'Name stays: awaiting host approval',
			'Name refused: rejected', 'Name new: authenticating'
		]);
		await click('Send files to Name stays');
		expect(FakePeerConnection.rooms).toHaveLength(1);
	});

	it('waits for the end of the list before it drops a receiver', async () => {
		const ws = await openHost();
		await authenticate(ws, 'left');
		ws.close();
		await vi.advanceTimersByTimeAsync(1500);
		alive().dead = true;
		alive().open();
		await alive().receive({ type: 'authenticated', role: 'host', room_id: HOST.roomId, peer_id: HOST.hostPeerId });
		expect(rows()).toEqual(['Name left: awaiting host approval']);
		await alive().receive({ type: 'pong' });
		expect(rows()).toEqual(['Name left: disconnected']);
	});

	it('goes on sending to a receiver that lost only its server connection', async () => {
		const { dc } = await sending();
		await reconnected();
		expect(dc.readyState).toBe('open');
		expect(rows()).toEqual(['Name p1: approved']);
	});

	async function refused(code: string, message: string) {
		alive().open();
		await alive().receive({ type: 'error', code, message });
		alive().close();
		await settle();
	}

	it('stops when the server answers that the room is gone', async () => {
		await openHost();
		alive().close();
		await vi.advanceTimersByTimeAsync(1500);
		await refused('ROOM_UNAVAILABLE', 'This room has expired.');
		await vi.advanceTimersByTimeAsync(120_000);
		expect(FakeSocket.all.length).toBe(2);
		expect(text()).toContain('This room has expired.');
	});

	it('tries once more when the server refuses the host, because a short outage can look like this', async () => {
		const taken = 'Superseded by a newer Host connection.';
		await openHost();
		alive().close();
		await vi.advanceTimersByTimeAsync(1500);
		await refused('UNAUTHORIZED', taken);
		expect(text()).toContain('File Room');
		await vi.advanceTimersByTimeAsync(3_000);
		expect(FakeSocket.all.length).toBe(3);
		alive().open();
		await alive().receive({ type: 'authenticated', role: 'host', room_id: HOST.roomId, peer_id: HOST.hostPeerId });
		expect(text()).toContain('File Room');

		await refused('UNAUTHORIZED', taken);
		await vi.advanceTimersByTimeAsync(120_000);
		expect(FakeSocket.all.length).toBe(3);
		expect(text()).toContain(taken);
		expect(text()).not.toContain('File Room');
	});

	it('opens no connection after the page was left during startup', async () => {
		let ready!: (value: unknown) => void;
		crypto.load.mockReturnValue(new Promise((resolve) => { ready = resolve; }));
		setPendingHostRoom(HOST);
		await open();
		await unmount(app!);
		app = null;
		ready(engine);
		await settle();
		expect(FakeSocket.all).toEqual([]);
	});

	it('counts both completion ACKs queued just before the receiver closes', async () => {
		const { dc } = await sending();
		const queued = dc.receive(
			control({ type: 'file_complete_ack', file_id: 1 }),
			control({ type: 'transfer_complete_ack', files: 1, bytes: 4 })
		);
		await Promise.resolve();
		dc.close();
		await queued;
		expect(text()).toContain('100.0%');
	});

	it('lets a running transfer finish when the room ends', async () => {
		const { ws, dc } = await sending();
		await ws.receive({ type: 'room_closed', reason: 'Room expired.' });
		ws.close();
		expect(dc.readyState).toBe('open');
		expect(text()).toContain('Room expired.');
		expect(text()).toContain('File Room');
		await vi.advanceTimersByTimeAsync(5_000);
		expect(FakeSocket.all.length).toBe(1);
	});

	it('does not look live any more when the room ended during a transfer', async () => {
		const { ws, dc } = await sending();
		await authenticate(ws, 'p2');
		expect(button('Send files')).toBeDefined();
		await ws.receive({ type: 'room_closed', reason: 'Room expired.' });
		expect(text()).toContain('HOST · ENDED');
		for (const label of ['Send files', 'Copy Link', 'QR', 'Rotate', /^ ?Close/]) expect(button(label)).toBeUndefined();
		expect(window.sessionStorage.length).toBe(0);
		await dc.receive(
			control({ type: 'file_complete_ack', file_id: 1 }),
			control({ type: 'transfer_complete_ack', files: 1, bytes: 4 })
		);
		await vi.advanceTimersByTimeAsync(2_000);
		expect(text()).toContain('100.0%');
	});
});

describe('another room link opened in the same tab', () => {
	async function openLink() {
		window.location.hash = '#hijkmnp';
		await vi.advanceTimersByTimeAsync(10);
		expect(window.location.hash).toBe(`#${HOST.roomId}`);
		expect(alertText()).toContain('new tab');
	}

	it('does not end the room that is hosted here', async () => {
		const ws = await openHost();
		await openLink();
		expect(ws.readyState).toBe(FakeSocket.OPEN);
	});

	it('does not end a running download', async () => {
		const { dc } = await receiving();
		await openLink();
		expect(dc.readyState).toBe('open');
	});
});

describe('rotated invitation', () => {
	it('tells connected receivers the new room ID over the encrypted channel', async () => {
		const { ws, dc } = await sending();
		const { ticket, room_id } = dc.frames.find((f) => f.body?.type === 'resume_ticket')!.body!;
		expect(room_id).toBe(HOST.roomId);
		fetchMock.mockResolvedValue(json({ new_room_id: 'hijkmnp', new_share_url: 'https://one.example/f#hijkmnp' }));
		await click(/^ ?Rotate/);
		expect(dc.frames.at(-1)!.body).toEqual({ type: 'resume_ticket', ticket, room_id: 'hijkmnp' });
		expect(JSON.stringify(ws.sent)).not.toContain('hijkmnp');
	});
});

describe('rotation whose answer got lost', () => {
	const rotated = json({ new_room_id: 'hijkmnp', new_share_url: 'https://one.example/f#hijkmnp' });

	async function reconnectWithOldId() {
		const ws = await openHost();
		fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
		await click(/^ ?Rotate/);
		expect(alertText()).toContain('the old link may no longer work');
		ws.close();
		await vi.advanceTimersByTimeAsync(1500);
		return lastSocket();
	}
	async function unavailable(ws: FakeSocket) {
		ws.open();
		await ws.receive({ type: 'error', code: 'ROOM_UNAVAILABLE', message: 'This file room is unavailable or has expired.' });
		ws.close();
		await vi.advanceTimersByTimeAsync(15_000);
	}

	it.each([
		['the network fails', async () => { throw new TypeError('Failed to fetch'); }],
		['the server is busy', async () => json({ error: { code: 'RATE_LIMITED', message: 'Too many requests.' } }, 429)]
	])('asks again when %s and goes on under the new room ID', async (_name, answer) => {
		const ws = await reconnectWithOldId();
		fetchMock.mockImplementationOnce(answer).mockResolvedValueOnce(rotated.clone());
		await unavailable(ws);
		await unavailable(lastSocket());
		expect(fetchMock.mock.calls.map(([, init]) => JSON.parse(String(init!.body)).room_id))
			.toEqual(Array(3).fill(HOST.roomId));
		lastSocket().open();
		expect(lastSocket().last('auth_host')).toMatchObject({ room_id: 'hijkmnp', host_token: 'host-token' });
		expect(window.location.hash).toBe('#hijkmnp');
		expect(text()).toContain('File Room');
		expect(alertText()).toBe('');
	});

	it('shows the new link when the user presses Rotate again', async () => {
		await openHost();
		fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch')).mockResolvedValueOnce(rotated.clone());
		await click(/^ ?Rotate/);
		await click(/^ ?Rotate/);
		expect(fetchMock.mock.calls.map(([, init]) => JSON.parse(String(init!.body)).room_id))
			.toEqual(Array(2).fill(HOST.roomId));
		expect(window.location.hash).toBe('#hijkmnp');
		expect(alertText()).toBe('');
	});

	it('ends when the room is really gone', async () => {
		const ws = await reconnectWithOldId();
		fetchMock.mockResolvedValueOnce(json({ error: { code: 'ROOM_UNAVAILABLE', message: 'Gone.' } }, 404));
		await unavailable(ws);
		expect(lastSocket()).toBe(ws);
		expect(text()).toContain('Room Unavailable');
	});
});

describe('host page after a reload', () => {
	async function resumed() {
		fetchMock.mockResolvedValue(json({ ice_servers: [] }));
		await reloadHost();
		await submitResume();
		const ws = FakeSocket.all.at(-1)!;
		ws.open();
		await ws.receive({ type: 'authenticated', role: 'host', room_id: HOST.roomId, peer_id: HOST.hostPeerId });
		return ws;
	}

	it('sends back a waiting receiver whose handshake was lost, but no approved one', async () => {
		const ws = await resumed();
		await ws.receive(
			joined('waiting', 'awaiting_host_approval'),
			{ type: 'peer_auth_updated', peer_id: 'waiting', stage: 'awaiting_host_approval' },
			joined('busy', 'approved'),
			{ type: 'peer_auth_updated', peer_id: 'busy', stage: 'approved' }
		);
		expect(ws.sent.filter((m) => m.type === 'host_reject_peer').map((m) => m.peer_id)).toEqual(['waiting']);
		expect(button('Send files')).toBeUndefined();
	});

	it('restarts a transfer whose checkpoint it no longer knows', async () => {
		const ws = await resumed();
		await authenticate(ws);
		await ws.receive({ type: 'crypto_resume_proof', from_peer_id: 'p1', proof: 'old-ticket/session' });
		expect(ws.last('host_approve_peer')).toBeUndefined();
		await click('Send files');
		const dc = FakePeerConnection.rooms[0].main;
		dc.open();
		await settle();
		const log = dc.log();
		expect(log).toContain('resume_rejected');
		expect(log.indexOf('resume_rejected')).toBeLessThan(log.indexOf('manifest'));
	});
});

const ADMISSION = {
	room_id: HOST.roomId, admission_token: 'admission', peer_id: 'me', peer_name: 'Blue Fox',
	host_peer_id: HOST.hostPeerId, ice_servers: [{ urls: 'stun:stun.example' }]
};
const FILE_SIZE = 2 * CHUNK_PAYLOAD_BYTES;
const manifestFrame = (size = FILE_SIZE, name = 'a.bin') => encodeFrame(FRAME_MANIFEST, new TextEncoder().encode(JSON.stringify({
	protocol_version: 1, total_files: 1, total_bytes: size,
	entries: [{ file_id: 1, relative_path: name, size, mime_type: null, sha256_hex: null }]
})));
const chunkFrame = (index: number, last = false) =>
	encodeFrame(FRAME_FILE_CHUNK, new Uint8Array(CHUNK_PAYLOAD_BYTES), 1, index, last ? FLAG_FINAL_CHUNK : 0);
const TICKET = 't'.repeat(43);

const lastSocket = () => FakeSocket.all.at(-1)!;
const lastRoom = () => FakePeerConnection.rooms.at(-1)!;
const alertText = () => document.querySelector('.alert-error')?.textContent ?? '';
const atForm = () => Boolean(button('Authenticate & Request Access'));

async function submitPin() {
	const field = document.querySelector<HTMLInputElement>('input[type=password]')!;
	field.value = HOST.pinOrPassword;
	field.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
	document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
	await settle();
}

/** Run the handshake on the newest socket up to the host's approval. */
async function handshake() {
	const ws = lastSocket();
	ws.open();
	await ws.receive({ type: 'authenticated', role: 'peer', room_id: HOST.roomId, peer_id: 'me' });
	await ws.receive({ type: 'crypto_server_hello', from_peer_id: HOST.hostPeerId, payload: '{}' });
	await ws.receive({ type: 'peer_auth_updated', peer_id: 'me', stage: 'awaiting_host_approval' });
	return ws;
}

/** Approve, offer and open the channel. The ticket is the first frame of every host. */
async function connect(ws: FakeSocket, attempt = 1, ticket = true) {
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

async function join() {
	fetchMock.mockImplementation(async () => json(ADMISSION));
	await open();
	await submitPin();
	return handshake();
}

async function receiving({ ticket = true } = {}) {
	const ws = await join();
	const dc = await connect(ws, 1, ticket);
	await dc.receive(manifestFrame(), chunkFrame(0));
	expect(dc.log()).toContain('manifest_ready');
	expect(text()).toContain('Screen awake');
	return { ws, dc };
}

/** Lose the data channel and wait for the first new attempt. */
async function interrupted() {
	const { ws, dc } = await receiving();
	dc.close();
	await settle();
	expect(text()).toContain('Connection interrupted');
	const before = FakeSocket.all.length;
	await vi.advanceTimersByTimeAsync(1200);
	expect(FakeSocket.all.length).toBe(before + 1);
	return { ws, dc };
}

describe('receiver during a transfer', () => {
	it('keeps receiving when the server reports an error, and can still resume later', async () => {
		const { ws, dc } = await receiving();
		await ws.receive({ type: 'error', code: 'ROOM_UNAVAILABLE', message: 'Host offline.' });
		expect(dc.readyState).toBe('open');
		expect(text()).toContain('Screen awake');
		dc.close();
		await settle();
		expect(text()).toContain('Connection interrupted');
	});

	it('says what to do when the browser did not save a file', async () => {
		const { dc } = await receiving();
		expect(text()).not.toContain('is missing');
		await dc.receive(chunkFrame(1, true), encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1));
		expect(dc.log()).toContain('transfer_complete_ack');
		expect(text()).toMatch(/download folder.*is missing.*ask the sender/);
	});

	it('names a file that got another name in the chosen folder', async () => {
		const file = { createWritable: async () => ({ write: async () => {}, close: async () => {} }) };
		const folder = {
			getFileHandle: async (_name: string, opts: { create: boolean }) => {
				if (opts.create) return file;
				throw new DOMException('No such file', 'NotFoundError');
			}
		};
		vi.stubGlobal('showDirectoryPicker', async () => folder);
		let dc = await connect(await join());
		await dc.receive(manifestFrame(FILE_SIZE, 'why?.txt'), chunkFrame(0));
		expect(text()).toContain('1 file has another name in your folder');
		expect(text()).toContain('"why?.txt" is saved as "why_.txt"');
		await dc.receive(encodeFrame(FRAME_FILE_CHUNK, new Uint8Array(4), 9, 0));
		expect(atForm()).toBe(true);

		await submitPin();
		dc = await connect(await handshake());
		await dc.receive(manifestFrame(), chunkFrame(0));
		expect(text()).toContain('Current: a.bin');
		expect(text()).not.toContain('another name');
		await dc.receive(chunkFrame(1, true), encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1));
		expect(dc.log()).toContain('transfer_complete_ack');
	});

	it('finishes over the open channel after the room was closed', async () => {
		const { ws, dc } = await receiving();
		await ws.receive({ type: 'room_closed', reason: 'Room expired.' });
		ws.close();
		expect(dc.readyState).toBe('open');
		await dc.receive(chunkFrame(1, true), encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1));
		expect(dc.log()).toContain('transfer_complete_ack');
	});

	it('shows its code when it comes back, for a host that has to approve it again', async () => {
		await interrupted();
		expect(text()).not.toContain('Session SAS');
		const ws = await handshake();
		expect(ws.last('crypto_resume_proof')).toBeDefined();
		expect(text()).toContain('Session SAS');
		await connect(ws, 2);
		expect(text()).not.toContain('Session SAS');
	});

	it('goes on when only the server ended its place in the room, and can still resume later', async () => {
		const { ws, dc } = await receiving();
		await ws.receive({ type: 'peer_rejected', peer_id: 'me' });
		ws.close();
		await vi.advanceTimersByTimeAsync(10_000);
		expect(dc.readyState).toBe('open');
		dc.close();
		await settle();
		expect(text()).toContain('Connection interrupted');
	});

	it.each([['before', true], ['after', false]])(
		'says that the host declined when the channel closes %s the message', async (_order, channelFirst) => {
			const { ws, dc } = await receiving();
			if (channelFirst) dc.close();
			await settle();
			await ws.receive({ type: 'peer_rejected', peer_id: 'me' });
			if (!channelFirst) dc.close();
			await vi.advanceTimersByTimeAsync(10_000);
			expect(text()).toContain('Connection was declined by the Host.');
			expect(FakeSocket.all.length).toBe(1);
		}
	);

	it('keeps the finished transfer on the page when the host removes the receiver', async () => {
		const { ws, dc } = await receiving();
		await dc.receive(chunkFrame(1, true), encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1));
		await ws.receive({ type: 'peer_rejected', peer_id: 'me' });
		expect(text()).toContain('ask the sender');
		expect(text()).not.toContain('declined');
	});

	it('says that the room is closed when the channel ends with it', async () => {
		const { ws, dc } = await receiving();
		await ws.receive({ type: 'room_closed', reason: 'Closed by host.' });
		dc.close();
		await settle();
		expect(text()).toContain('Room Unavailable');
		expect(text()).toContain('Closed by host.');
	});

	it('keeps that reason when it arrives while the partial file is still being saved', async () => {
		const { ws, dc } = await receiving();
		let write = () => {};
		const suspend = ReceiverFileSaver.prototype.suspendForReconnect;
		vi.spyOn(ReceiverFileSaver.prototype, 'suspendForReconnect').mockImplementation(async function (this: ReceiverFileSaver) {
			await new Promise<void>((resolve) => (write = resolve));
			return suspend.call(this);
		});
		dc.close();
		await settle();
		expect(text()).toContain('Connection interrupted');
		await ws.receive({ type: 'room_closed', reason: 'Closed by host.' });
		write();
		await settle();
		expect(text()).toContain('Room Unavailable');
		expect(text()).toContain('Closed by host.');
	});

	it('returns to the form when a lost transfer cannot be resumed', async () => {
		const { dc } = await receiving({ ticket: false });
		dc.close();
		await settle();
		expect(atForm()).toBe(true);
		expect(alertText()).toMatch(/connection lost/i);
	});

	it('returns to the form when received data is invalid', async () => {
		const { dc } = await receiving();
		await dc.receive(encodeFrame(FRAME_FILE_CHUNK, new Uint8Array(4), 9, 0));
		expect(atForm()).toBe(true);
		expect(alertText()).toContain('Unknown file_id 9');
	});
});

describe('host bulk lanes', () => {
	async function relayTransfer({ refused = 0 } = {}) {
		const ws = await openHost({
			files: [{ ...HOST.files[0], size: 64 * 1024 * 1024 }],
			iceServers: [{ urls: 'turns:turn.example?transport=tcp', username: 'u', credential: 'c' }]
		});
		await authenticate(ws);
		await click('Send files');
		lastRoom().connectionState = 'failed';
		lastRoom().onconnectionstatechange!();
		// The control channel over the relay never pairs here, so TURN is next.
		await vi.advanceTimersByTimeAsync(2_000);
		const dc = lastRoom().main;
		dc.open();
		await settle();
		const relays = FakeSocket.relays.slice(-2);
		for (const [i, relay] of relays.entries()) {
			relay.open();
			await relay.receive(i < relays.length - refused ? { paired: true } : { error: 'relay_busy' });
		}
		return { ws, dc, relays };
	}

	it.each([[64 * 1024 * 1024, 3], [1024, 1]])('opens the relay sockets of a %i byte transfer before the route is known', async (size, sockets) => {
		const ws = await openHost({ files: [{ ...HOST.files[0], size }] });
		await authenticate(ws);
		await click('Send files');
		expect(lastRoom().main.readyState).not.toBe('open');
		expect(FakeSocket.relays).toHaveLength(sockets);
		// Unused ones close by themselves, the control channel after a second try.
		await vi.advanceTimersByTimeAsync(21_000);
		expect(FakeSocket.relays.filter((socket) => socket.readyState !== FakeSocket.CLOSED)).toHaveLength(0);
	});

	it('replaces a closed relay lane while its sibling keeps carrying data', async () => {
		const { dc, relays } = await relayTransfer();
		const offers = () => dc.frames.filter((f) => f.body?.type === 'relay_offer');
		const first = offers().find((f) => f.body?.lane === 2)!.body!;
		relays[1].close();
		await settle();
		expect(offers()).toHaveLength(3);
		expect(offers().at(-1)!.body).toMatchObject({ lane: 2, incarnation: Number(first.incarnation) + 1 });
		const replacement = FakeSocket.relays.at(-1)!;
		replacement.open();
		await replacement.receive({ paired: true });
		replacement.close();
		await settle();
		expect(offers()).toHaveLength(3);
		await vi.advanceTimersByTimeAsync(8_000);
		expect(offers()).toHaveLength(4);
		expect(relays[0].readyState).toBe(FakeSocket.OPEN);

		const late = FakeSocket.relays.at(-1)!;
		vi.spyOn(relays[0], 'send').mockImplementation(() => {});
		await dc.receive(control({ type: 'manifest_ready', relay_ws: 1 }));
		await dc.receive(
			control({ type: 'file_complete_ack', file_id: 1 }),
			control({ type: 'transfer_complete_ack', files: 1, bytes: 64 * 1024 * 1024 })
		);
		await vi.advanceTimersByTimeAsync(1_000);
		expect(text()).toContain('100.0%');
		late.open();
		await late.receive({ paired: true });
		expect(late.readyState).toBe(FakeSocket.CLOSED);
	});

	it('asks for a lost relay lane until it is back, also while a WebRTC lane tries in vain', async () => {
		const { relays, dc } = await relayTransfer();
		relays[1].close();
		await settle();
		// The restarting server refuses the relay, and nobody answers the WebRTC offer.
		FakeSocket.relays.at(-1)!.dispatchEvent(new Event('error'));
		await settle();
		// Its fallback gives up after twelve seconds. Then the relay is asked again.
		const offers = () => dc.frames.filter((f) => f.body?.type === 'relay_offer' && f.body.lane === 2).length;
		const asked = offers();
		for (let t = 0; t < 25 && offers() === asked; t++) await vi.advanceTimersByTimeAsync(1_000);
		expect(offers()).toBe(asked + 1);
		const back = FakeSocket.relays.at(-1)!;
		back.open();
		await back.receive({ paired: true });
		await vi.advanceTimersByTimeAsync(10_000);
		expect(offers()).toBe(asked + 1);
		expect(back.readyState).toBe(FakeSocket.OPEN);
		expect(dc.readyState).toBe('open');
	});

	it('keeps its lanes when the receiver has lost the server and could not answer an offer', async () => {
		const send = vi.spyOn(HostFileSender.prototype, 'sendFiles');
		const ws = await openHost({ files: [{ ...HOST.files[0], size: 64 * 1024 * 1024 }], hostedRelay: false });
		await authenticate(ws);
		await click('Send files');
		const dc = lastRoom().main;
		dc.open();
		await settle();
		const lanes = () => ws.sent.filter((m) => m.type === 'rtc_offer' && m.lane_id).length;
		await vi.advanceTimersByTimeAsync(500);
		const offered = lanes();
		expect(offered).toBeGreaterThan(0);
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		const replace = send.mock.calls[0][5]!.onRequestLaneReplacement!;
		await vi.advanceTimersByTimeAsync(20_000);
		expect(replace(1, 'direct_recycle')).toBe(false);
		await settle();
		expect(lanes()).toBe(offered);
	});

	it('lets L1 finish pairing and then gives its WebRTC fallback time to open', async () => {
		const send = vi.spyOn(HostFileSender.prototype, 'sendFiles');
		const { ws, dc, relays } = await relayTransfer();
		const replace = send.mock.calls[0][5]!.onRequestLaneReplacement!;
		relays[1].close();
		relays[0].close();
		await settle();
		const pairing = FakeSocket.relays.at(-1)!;
		await vi.advanceTimersByTimeAsync(3_000);
		replace(1, 'all_bulk_lanes_lost');
		await settle();
		expect(FakeSocket.relays.at(-1)!).toBe(pairing);
		await vi.advanceTimersByTimeAsync(5_000);
		// Both lanes get a stand-in under an ID of its own.
		const offers = () => ws.sent.filter((m) => m.type === 'rtc_offer' && m.attempt_id === 2 && m.lane_id).map((m) => m.lane_id).sort();
		expect(offers()).toEqual([3, 4]);
		replace(1, 'all_bulk_lanes_lost');
		await settle();
		expect(offers()).toEqual([3, 4]);
		expect(dc.readyState).toBe('open');
	});

	it('goes back to the relay although a slower WebRTC lane stands in', async () => {
		const { relays } = await relayTransfer();
		relays[1].close();
		await settle();
		FakeSocket.relays.at(-1)!.dispatchEvent(new Event('error'));
		await settle();
		const standIn = FakePeerConnection.all.flatMap((pc) => pc.channels).find((c) => c.label === 'iced-pq-lane-4')!;
		standIn.open();
		await settle();
		expect(standIn.readyState).toBe('open');
		await vi.advanceTimersByTimeAsync(3_000);
		const back = FakeSocket.relays.at(-1)!;
		back.open();
		await back.receive({ paired: true });
		await settle();
		expect(standIn.readyState).toBe('closed');
		expect(back.readyState).toBe(FakeSocket.OPEN);
	});

	it('asks again for a relay lane that did not open at the start', async () => {
		const { dc } = await relayTransfer({ refused: 1 });
		const offers = () => dc.frames.filter((f) => f.body?.type === 'relay_offer').map((f) => f.body!.lane);
		expect(offers()).toEqual([1, 2]);
		await vi.advanceTimersByTimeAsync(3_000);
		expect(offers()).toEqual([1, 2, 2]);
	});
});

describe('control lane over the relay', () => {
	const relaySocket = () => FakeSocket.relays[0];
	const route = (seconds: number) => async () => new Map<string, object>([
		['t', { type: 'transport', selectedCandidatePairId: 'p' }],
		['p', { id: 'p', type: 'candidate-pair', state: 'succeeded', currentRoundTripTime: seconds, localCandidateId: 'l', remoteCandidateId: 'r' }],
		['l', { candidateType: 'srflx', protocol: 'udp' }], ['r', { candidateType: 'srflx' }]
	]);

	async function approved(seconds: number, size = 4) {
		const ws = await openHost({ files: [{ ...HOST.files[0], size }], iceServers: [{ urls: 'turns:turn.example?transport=tcp', username: 'u', credential: 'c' }] });
		await authenticate(ws);
		await click('Send files');
		const pc = lastRoom();
		Object.assign(pc, { getStats: route(seconds) });
		relaySocket().open();
		await settle();
		return { ws, pc, relay: relaySocket() };
	}
	async function connected(pc: FakePeerConnection) {
		// DTLS is still under way at this point.
		Object.assign(pc, { iceConnectionState: 'connected', connectionState: 'connecting' });
		pc.oniceconnectionstatechange!();
		await settle();
	}
	async function lose(pc: FakePeerConnection) {
		pc.connectionState = 'failed';
		pc.onconnectionstatechange?.();
		await settle();
	}

	it('starts as soon as the route turns out to be long, and outlives the WebRTC connection', async () => {
		const { pc, relay } = await approved(0.2);
		await relay.receive({ paired: true });
		expect(relay.frames).toEqual([]);
		await connected(pc);
		expect(relay.frames).toEqual(['resume_ticket', 'manifest', 'data', 'data']);
		pc.main.open();
		await lose(pc);
		expect(pc.main.frames).toEqual([]);
		expect(relay.readyState).toBe(FakeSocket.OPEN);
		expect(text()).toContain('WebSocket');
		await vi.advanceTimersByTimeAsync(25_000);
		expect(relay.frames.at(-1)).toBe('keepalive');
		const relayed = (body: object) => relay.dispatchEvent(new MessageEvent('message', { data: control(body).slice().buffer }));
		relayed({ type: 'manifest_ready' });
		relayed({ type: 'transfer_complete_ack', files: 1, bytes: 4 });
		await vi.advanceTimersByTimeAsync(1_000);
		expect(text()).toContain('100.0%');
		// A finished transfer must not hold its place on the relay while the tab stays open.
		const sent = relay.frames.length;
		await vi.advanceTimersByTimeAsync(60_000);
		expect(relay.frames).toHaveLength(sent);
	});

	it('keeps the control lane of a large transfer on a long direct route', async () => {
		const { ws, pc, relay } = await approved(0.2, 64 * 1024 * 1024);
		await relay.receive({ paired: true });
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0' });
		pc.dispatchEvent(new Event('signalingstatechange'));
		await vi.advanceTimersByTimeAsync(1_000);
		await connected(pc);
		expect(relay.frames).toEqual([]);
		pc.main.open();
		await vi.advanceTimersByTimeAsync(300);
		expect(pc.main.log()).toEqual(expect.arrayContaining(['manifest', 'relay_offer']));
	});

	it('does not send a large transfer between neighbours through the server after one slow answer', async () => {
		const { pc, relay } = await approved(0.2, 64 * 1024 * 1024);
		await relay.receive({ paired: true });
		await connected(pc);
		pc.main.open();
		await settle();
		Object.assign(pc, { getStats: route(0.004) });
		await vi.advanceTimersByTimeAsync(60);
		Object.assign(pc, { getStats: route(0.2) });
		await vi.advanceTimersByTimeAsync(200);
		expect(pc.main.log()).toContain('manifest');
		expect(pc.main.log()).not.toContain('relay_offer');
	});

	it('leaves a short route to WebRTC', async () => {
		const { pc, relay } = await approved(0.02);
		await relay.receive({ paired: true });
		await connected(pc);
		expect(relay.frames).toEqual([]);
		pc.main.open();
		await settle();
		expect(pc.main.log()).toContain('manifest');
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
	});

	it('pairs the next receiver over the relay after a bulk upgrade fails', async () => {
		const { ws, pc, relay } = await approved(0.2, 64 * 1024 * 1024);
		await relay.receive({ paired: true });
		await lose(pc);
		await vi.advanceTimersByTimeAsync(200);
		expect(relay.frames).toContain('relay_offer');
		FakeSocket.relays[1].dispatchEvent(new Event('error'));
		await settle();
		const count = FakeSocket.relays.length;
		await authenticate(ws, 'p2');
		await click('Send files to Name p2');
		const next = FakeSocket.relays[count];
		expect(next).toBeDefined();
		next.open();
		await next.receive({ paired: true });
		await lose(lastRoom());
		expect(next.frames).toContain('manifest');
		expect(next.frames).toContain('relay_offer');
	});

	/** The receiver stands at the relay while the host compares the code. */
	async function waitingReceiver(rtt_gap_ms: number | undefined, size: number | PendingHostRoomHandoff['files'] = 4) {
		const ws = await openHost({ files: typeof size === 'number' ? [{ ...HOST.files[0], size }] : size });
		await authenticate(ws);
		const relay = relaySocket();
		relay.open();
		expect(relay.sent[0]).toMatchObject({ role: 'host', ticket: expect.stringContaining('relay-control:1') });
		await relay.receive({ paired: true, rtt_gap_ms });
		await vi.advanceTimersByTimeAsync(20_000);
		expect(relay.frames).toEqual([]);
		return { ws, relay };
	}
	const laneOffers = (ws: FakeSocket) => ws.sent.filter((m) => m.type === 'rtc_offer' && m.lane_id);

	it.each([86, 33])('starts with the click when the two are %s ms apart or more', async (gap) => {
		const { ws, relay } = await waitingReceiver(gap);
		await click('Send files');
		expect(ws.last('rtc_offer')).toMatchObject({ attempt_id: 1, lane_id: 0 });
		expect(relay.frames).toEqual(['resume_ticket', 'manifest', 'data', 'data']);
		expect(relaySocket()).toBe(relay);
	});

	it('takes the relay for the control and the data of a mid-sized transfer', async () => {
		const { ws, relay } = await waitingReceiver(86, 64 * 1024 * 1024);
		await click('Send files');
		expect(relay.frames).toEqual(expect.arrayContaining(['manifest', 'relay_offer']));
		expect(laneOffers(ws)).toEqual([]);
	});

	const documents = (count: number, size: number) =>
		Array.from({ length: count }, (_, i) => ({ ...HOST.files[0], fileId: i + 1, relativePath: `d${i}`, size }));

	it.each([[33, 40, 200 * 1024], [86, 100, 2 * 1024 * 1024]])('takes the relay for documents that would wait for each other: gap %i ms, %i files', async (gap, count, size) => {
		const { relay } = await waitingReceiver(gap, documents(count, size));
		await click('Send files');
		expect(relay.frames).toContain('manifest');
	});

	it('leaves a long direct route for many documents, but only once it is known to be long', async () => {
		const { ws, relay } = await waitingReceiver(33, documents(100, 2 * 1024 * 1024));
		await click('Send files');
		const pc = lastRoom();
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0' });
		pc.dispatchEvent(new Event('signalingstatechange'));
		await vi.advanceTimersByTimeAsync(1_000);
		expect(relay.frames).toEqual([]);
		Object.assign(pc, { getStats: route(0.24) });
		await connected(pc);
		expect(relay.frames).toContain('manifest');
	});

	it.each([[20, 4], [undefined, 4], [33, 32 * 1024 * 1024], [86, 65 * 1024 * 1024]])('lets ICE decide with a gap of %s ms and %i bytes', async (gap, size) => {
		const { relay } = await waitingReceiver(gap, size);
		await click('Send files');
		expect(lastRoom().main).toBeDefined();
		expect(relay.frames).toEqual([]);
	});

	it('pairs again when the host took longer than a pair may wait', async () => {
		const { relay } = await waitingReceiver(86);
		await vi.advanceTimersByTimeAsync(220_000);
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
		await click('Send files');
		const next = FakeSocket.relays.at(-1)!;
		expect(next).not.toBe(relay);
		next.open();
		await next.receive({ paired: true, rtt_gap_ms: 86 });
		expect(next.frames).toContain('manifest');
	});

	it.each([false, true])('gives up the channel of a receiver that left, sent to: %s', async (sent) => {
		const { ws, relay } = await waitingReceiver(20);
		if (sent) await click('Send files');
		expect(relay.readyState).toBe(FakeSocket.OPEN);
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
	});

	it('replaces the TURN attempt when there is no UDP route', async () => {
		const { ws, pc, relay } = await approved(0.2);
		await relay.receive({ paired: true });
		await lose(pc);
		expect(relay.frames).toContain('manifest');
		expect(ws.sent.filter((m) => m.type === 'rtc_offer')).toHaveLength(1);
	});

	it('does not wait for blocked UDP with a small file', async () => {
		const { ws, pc, relay } = await approved(0.2);
		await relay.receive({ paired: true });
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0' });
		pc.dispatchEvent(new Event('signalingstatechange'));
		await vi.advanceTimersByTimeAsync(349);
		expect(relay.frames).toEqual([]);
		await vi.advanceTimersByTimeAsync(1);
		expect(relay.frames).toContain('manifest');
	});

	it.each([[true, 1], [false, 0], [undefined, 0]])('pairs while the host decides if the room says so without TURN: %s', async (hosted_relay, sockets) => {
		fetchMock.mockImplementationOnce(async () => json({ ...ADMISSION, ice_servers: [{ urls: 'stun:stun.example' }], hosted_relay }));
		await open();
		await submitPin();
		await handshake();
		expect(FakeSocket.relays).toHaveLength(sockets);
	});

	it('resumes over the relay at once when the two are far apart', async () => {
		const send = vi.spyOn(HostFileSender.prototype, 'sendFiles');
		const { ws, relay } = await waitingReceiver(86);
		await click('Send files');
		const { resumeTicket } = send.mock.calls[0][5]!;
		relay.close();
		await settle();
		await authenticate(ws, 'p2');
		const again = FakeSocket.relays.at(-1)!;
		again.open();
		await again.receive({ paired: true, rtt_gap_ms: 86 });
		await ws.receive({ type: 'crypto_resume_proof', from_peer_id: 'p2', proof: `${resumeTicket}/x` });
		await settle();
		expect(again.frames).toEqual(['resume_ticket']);
	});

	it('resumes over the relay where only the relay gets through', async () => {
		const send = vi.spyOn(HostFileSender.prototype, 'sendFiles');
		const first = await approved(0.2);
		await first.relay.receive({ paired: true });
		await lose(first.pc);
		const { resumeTicket } = send.mock.calls[0][5]!;
		first.relay.close();
		await settle();
		await authenticate(first.ws, 'p2');
		await first.ws.receive({ type: 'crypto_resume_proof', from_peer_id: 'p2', proof: `${resumeTicket}/x` });
		await settle();
		const again = FakeSocket.relays.at(-1)!;
		expect(again).not.toBe(first.relay);
		again.open();
		await again.receive({ paired: true });
		await lose(lastRoom());
		expect(again.frames).toEqual(['resume_ticket']);
		again.dispatchEvent(new MessageEvent('message', { data: control({
			type: 'resume_request', completed_file_ids: [], current_file_id: 0, byte_offset: 0, expected_chunk_index: 0, prefix_sha256_hex: ''
		}).slice().buffer }));
		await vi.advanceTimersByTimeAsync(10);
		expect(again.frames).toContain('resume_accepted');
	});

	it('waits for the pairing once when ICE and the connection both report the failure', async () => {
		const { ws, pc, relay } = await approved(0.2);
		pc.iceConnectionState = 'failed';
		pc.oniceconnectionstatechange!();
		await lose(pc);
		await vi.advanceTimersByTimeAsync(500);
		expect(ws.sent.filter((m) => m.type === 'rtc_offer')).toHaveLength(1);
		await relay.receive({ paired: true });
		await settle();
		expect(relay.frames).toContain('manifest');
	});

	it('leaves blocked UDP after 1.2 s with a large file, without any TURN server', async () => {
		const ws = await openHost({ files: [{ ...HOST.files[0], size: 64 * 1024 * 1024 }] });
		await authenticate(ws);
		await click('Send files');
		const pc = lastRoom(), relay = FakeSocket.relays[0];
		relay.open();
		await relay.receive({ paired: true });
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0' });
		pc.iceConnectionState = 'checking';
		pc.dispatchEvent(new Event('signalingstatechange'));
		await ws.receive({
			type: 'rtc_ice_candidate', from_peer_id: 'p1',
			candidate: { candidate: 'candidate:1 1 udp 1 receiver.local 5000 typ host' }
		});
		await vi.advanceTimersByTimeAsync(1_100);
		expect(relay.frames).toEqual([]);
		await vi.advanceTimersByTimeAsync(200);
		expect(relay.frames).toContain('manifest');
	});

	it('restarts a partial transfer that this page cannot verify over the relay as well', async () => {
		const ws = await openHost();
		await authenticate(ws);
		await ws.receive({ type: 'crypto_resume_proof', from_peer_id: 'p1', proof: 'unknown/x' });
		await click('Send files');
		const pc = lastRoom(), relay = relaySocket();
		Object.assign(pc, { getStats: route(0.2) });
		relay.open();
		await relay.receive({ paired: true });
		await connected(pc);
		expect(relay.frames.slice(0, 3)).toEqual(['resume_ticket', 'resume_rejected', 'manifest']);
	});

	it.each([undefined, 86])('does not send over the relay when the offer could not leave, gap %s', async (rtt_gap_ms) => {
		const ws = await openHost();
		await authenticate(ws);
		if (rtt_gap_ms) {
			relaySocket().open();
			await relaySocket().receive({ paired: true, rtt_gap_ms });
		}
		vi.spyOn(FakePeerConnection.prototype, 'createOffer').mockImplementation(async function (this: FakePeerConnection) {
			if (this.main) ws.readyState = FakeSocket.CLOSING;
			return { type: 'offer', sdp: 'v=0' };
		});
		await click('Send files');
		const pc = lastRoom(), relay = relaySocket();
		if (!rtt_gap_ms) {
			relay.open();
			await relay.receive({ paired: true });
		}
		await lose(pc);
		expect(relay.frames).toEqual([]);
	});

	it('gives ICE its full time when the prepared channel has ended meanwhile', async () => {
		const { ws, relay } = await waitingReceiver(20, 65 * 1024 * 1024);
		await click('Send files');
		const pc = lastRoom();
		relay.close();
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0' });
		pc.iceConnectionState = 'checking';
		pc.dispatchEvent(new Event('signalingstatechange'));
		await ws.receive({
			type: 'rtc_ice_candidate', from_peer_id: 'p1',
			candidate: { candidate: 'candidate:1 1 udp 1 receiver.local 5000 typ host' }
		});
		await vi.advanceTimersByTimeAsync(5_000);
		expect(pc.connectionState).not.toBe('closed');
		expect(text()).not.toContain('blocked by NAT');
	});

	it('does not start on a prepared channel that a network change of the host has killed', async () => {
		const { ws, relay } = await waitingReceiver(86);
		ws.close();
		await settle();
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
		await vi.advanceTimersByTimeAsync(1_500);
		const next = lastSocket();
		next.open();
		await next.receive({ type: 'authenticated', role: 'host' }, joined('p1', 'awaiting_host_approval'));
		await click('Send files');
		const fresh = FakeSocket.relays.at(-1)!;
		expect(fresh).not.toBe(relay);
		fresh.open();
		await fresh.receive({ paired: true, rtt_gap_ms: 86 });
		expect(fresh.frames).toContain('manifest');
	});

	it('goes on to TURN when an older receiver does not pair', async () => {
		const { ws, pc, relay } = await approved(0.2);
		await lose(pc);
		await vi.advanceTimersByTimeAsync(2_000);
		expect(ws.last('rtc_offer')).toMatchObject({ stage: 'turn_tls', attempt_id: 2 });
		// Nobody needs this channel any more.
		await relay.receive({ paired: true });
		await settle();
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
	});

	async function receivingOverRelay() {
		fetchMock.mockImplementationOnce(async () => json({
			room_id: HOST.roomId, admission_token: 'token', peer_id: 'me', peer_name: 'Me', host_peer_id: HOST.hostPeerId,
			ice_servers: [{ urls: 'turn:turn.example', username: 'u', credential: 'c' }]
		}));
		await open();
		await submitPin();
		const dc = await connect(await handshake());
		const relay = relaySocket();
		relay.open();
		expect(relay.sent[0]).toMatchObject({ role: 'peer', ticket: expect.stringContaining('relay-control:1') });
		await relay.receive({ paired: true });
		for (const frame of [control({ type: 'resume_ticket', ticket: TICKET }), manifestFrame(), chunkFrame(0)]) {
			relay.dispatchEvent(new MessageEvent('message', { data: frame.slice().buffer }));
		}
		await settle();
		expect(relay.frames).toContain('manifest_ready');
		expect(dc.log()).not.toContain('manifest_ready');
		dc.close();
		await lose(lastRoom());
		expect(text()).not.toContain('Connection interrupted');
		return relay;
	}

	it('receives on the channel that the host chose', async () => {
		const relay = await receivingOverRelay();
		relay.close();
		await settle();
		expect(text()).toContain('Connection interrupted');
	});

	async function waitingWithRelay() {
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, hosted_relay: true }));
		await open();
		await submitPin();
		const ws = await handshake();
		const relay = relaySocket();
		relay.open();
		await relay.receive({ paired: true });
		return { ws, relay };
	}
	const overRelay = (relay: FakeSocket, ...frames: Uint8Array[]) => {
		for (const frame of frames) relay.dispatchEvent(new MessageEvent('message', { data: frame.slice().buffer }));
	};

	const offer = { type: 'rtc_offer', from_peer_id: HOST.hostPeerId, sdp: 'v=0', stage: 'auto', attempt_id: 1, lane_id: 0 };

	it('notices that the early channel closed before the offer came', async () => {
		const { ws, relay } = await waitingWithRelay();
		overRelay(relay, control({ type: 'resume_ticket', ticket: TICKET }));
		relay.close();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer);
		await vi.advanceTimersByTimeAsync(5_000);
		expect(atForm()).toBe(true);
		expect(alertText()).toContain('Connection lost');
	});

	it('opens another channel when the early one ended unused', async () => {
		const { ws, relay } = await waitingWithRelay();
		relay.close();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer);
		const next = FakeSocket.relays.at(-1)!;
		expect(next).not.toBe(relay);
		next.open();
		await next.receive({ paired: true });
		overRelay(next, control({ type: 'resume_ticket', ticket: TICKET }), manifestFrame(), chunkFrame(0));
		await settle();
		expect(next.frames).toContain('manifest_ready');
	});

	it('stands at the relay again when its channel ends unused right after the click', async () => {
		const { ws, relay } = await waitingWithRelay();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer);
		relay.close();
		await settle();
		const next = FakeSocket.relays.at(-1)!;
		expect(next).not.toBe(relay);
		next.open();
		await next.receive({ paired: true });
		overRelay(next, control({ type: 'resume_ticket', ticket: TICKET }), manifestFrame(), chunkFrame(0));
		await settle();
		expect(next.frames).toContain('manifest_ready');
	});

	it('gives the host a moment to turn to the relay when ICE fails for both', async () => {
		const { ws, relay } = await waitingWithRelay();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer);
		await vi.advanceTimersByTimeAsync(14_000);
		const pc = lastRoom();
		pc.iceConnectionState = pc.connectionState = 'failed';
		pc.oniceconnectionstatechange?.();
		pc.onconnectionstatechange?.();
		await vi.advanceTimersByTimeAsync(1_500);
		expect(atForm()).toBe(false);
		overRelay(relay, control({ type: 'resume_ticket', ticket: TICKET }), manifestFrame(), chunkFrame(0));
		await vi.advanceTimersByTimeAsync(5_000);
		expect(relay.frames).toContain('manifest_ready');
		expect(atForm()).toBe(false);
	});

	it('returns to the form when the host does not turn to the relay either', async () => {
		const { ws } = await waitingWithRelay();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer);
		const pc = lastRoom();
		pc.iceConnectionState = 'failed';
		await vi.advanceTimersByTimeAsync(16_000);
		expect(atForm()).toBe(true);
		expect(alertText()).toContain('could not traverse NAT');
	});

	/** The receiver of a broken transfer is back and has the offer. The host has chosen no channel yet. */
	async function returning() {
		const { dc } = await receiving();
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, hosted_relay: true }));
		dc.close();
		await vi.advanceTimersByTimeAsync(1_200);
		const ws = await handshake();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer);
		const relay = FakeSocket.relays.at(-1)!;
		relay.open();
		await relay.receive({ paired: true });
		return { ws, relay };
	}

	it.each(['before', 'after'])('names its checkpoint once when the relay takes over %s WebRTC is ready', async (moment) => {
		const { relay } = await returning();
		let measured!: (stats: Map<string, object>) => void;
		const pc = lastRoom(), dc = new FakeChannel('iced-pq-transfer');
		Object.assign(pc, { connectionState: 'connected', getStats: () => new Promise((resolve) => { measured = resolve; }) });
		pc.ondatachannel!({ channel: dc });
		dc.open();
		const ready = async () => {
			measured(await route(0.004)());
			await settle();
		};
		if (moment === 'after') await ready();
		overRelay(relay, control({ type: 'resume_ticket', ticket: TICKET }));
		await settle();
		if (moment === 'before') await ready();
		expect(relay.frames).toEqual(['resume_request']);
		expect(dc.log()).toEqual([]);
	});

	it('notices a dead network also while the host checks a partial file', async () => {
		const { ws, relay } = await returning();
		overRelay(relay, control({ type: 'resume_ticket', ticket: TICKET }));
		await settle();
		expect(relay.frames).toEqual(['resume_request']);
		await vi.advanceTimersByTimeAsync(50_000);
		overRelay(relay, control({ type: 'keepalive' }));
		await vi.advanceTimersByTimeAsync(50_000);
		expect(relay.readyState).toBe(FakeSocket.OPEN);
		await vi.advanceTimersByTimeAsync(25_000);
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
		expect(lastSocket()).not.toBe(ws);
	});

	it('resumes on a new connection when the old one hangs after an outage', async () => {
		const relay = await receivingOverRelay();
		const joinedOver = lastSocket();
		await vi.advanceTimersByTimeAsync(6_500);
		expect(relay.frames).toContain('ping');
		await vi.advanceTimersByTimeAsync(1_500);
		// Still no network: the new connection does not come up, and nothing changes.
		const first = lastSocket();
		expect(first).not.toBe(joinedOver);
		await vi.advanceTimersByTimeAsync(4_500);
		expect(relay.readyState).toBe(FakeSocket.OPEN);
		const second = lastSocket();
		expect(second).not.toBe(first);
		second.open();
		await vi.advanceTimersByTimeAsync(1_500);
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
		expect(text()).toContain('Connection interrupted');
		// The return goes over the connection that has just come up.
		await settle();
		expect(lastSocket()).toBe(second);
		expect(second.types()).toContain('auth_peer');
	});

	it('stays when the host only had nothing to say', async () => {
		const relay = await receivingOverRelay();
		const socket = lastSocket();
		for (let i = 0; i < 10; i++) {
			await vi.advanceTimersByTimeAsync(6_500);
			overRelay(relay, control({ type: 'keepalive' }));
			await settle();
		}
		expect(lastSocket()).toBe(socket);
		expect(relay.readyState).toBe(FakeSocket.OPEN);
	});

	it('notices a dead network although the socket still looks open', async () => {
		const relay = await receivingOverRelay();
		await vi.advanceTimersByTimeAsync(50_000);
		relay.dispatchEvent(new MessageEvent('message', { data: control({ type: 'keepalive' }).slice().buffer }));
		await vi.advanceTimersByTimeAsync(50_000);
		expect(text()).not.toContain('Connection interrupted');
		await vi.advanceTimersByTimeAsync(20_000);
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
		expect(text()).toContain('Connection interrupted');
	});
});

describe('receiver lanes', () => {
	const laneOffer = (lane_incarnation: number) => ({
		type: 'rtc_offer', from_peer_id: HOST.hostPeerId, sdp: 'v=0', stage: 'auto',
		attempt_id: 1, lane_id: 1, lane_incarnation
	});

	it('drops late frames of a relay lane that a WebRTC lane replaced', async () => {
		const { ws, dc } = await receiving();
		await dc.receive(control({ type: 'relay_offer', lane: 1, incarnation: 1, ticket: 'ab'.repeat(32) }));
		const relay = FakeSocket.relays.at(-1)!;
		expect(relay.url).toContain('/relay');
		relay.open();
		relay.dispatchEvent(new MessageEvent('message', { data: '{"paired":true}' }));
		await settle();
		const late = () => new MessageEvent('message', { data: chunkFrame(1).slice().buffer });
		relay.dispatchEvent(late());
		await settle();
		await ws.receive(laneOffer(2));
		expect(ws.last('rtc_answer')).toMatchObject({ lane_id: 1, lane_incarnation: 2 });
		relay.dispatchEvent(late());
		await settle();
		expect(alertText()).toBe('');
		expect(dc.readyState).toBe('open');
		expect(relay.readyState).toBe(FakeSocket.CLOSED);
	});
});

describe('receiver after a failed transfer', () => {
	it('keeps the reason and the next attempt when a frame of an old lane fails later', async () => {
		const { ws, dc } = await receiving();
		await ws.receive({
			type: 'rtc_offer', from_peer_id: HOST.hostPeerId, sdp: 'v=0', stage: 'auto',
			attempt_id: 1, lane_id: 1, lane_incarnation: 1
		});
		const lane = new FakeChannel('iced-lane-1');
		lastRoom().ondatachannel!({ channel: lane });
		lane.open();
		let fail = (_err: unknown) => {};
		openLaneFrame = () => new Promise((_, reject) => (fail = reject));
		await lane.receive(chunkFrame(1));
		await dc.receive(encodeFrame(FRAME_FILE_CHUNK, new Uint8Array(4), 9, 0));
		expect(alertText()).toContain('Unknown file_id 9');
		await submitPin();
		expect(atForm()).toBe(false);

		fail(undefined);
		await settle();
		expect(atForm()).toBe(false);
		expect(text()).not.toContain('tag verification failed');
	});
});

describe('receiver resume', () => {
	it('waits out a 429 on resume even when the network returns or the user retries', async () => {
		const { dc } = await receiving();
		fetchMock.mockResolvedValueOnce(json({
			error: { code: 'RATE_LIMITED', message: 'Please wait.', details: { retry_after_seconds: 30 } }
		}, 429));
		dc.close();
		await vi.advanceTimersByTimeAsync(1_200);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		window.dispatchEvent(new Event('online'));
		await click('Retry now');
		await vi.advanceTimersByTimeAsync(29_999);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		await vi.advanceTimersByTimeAsync(1);
		expect(fetchMock).toHaveBeenCalledTimes(3);
		await finish(await connect(await handshake()));
	});

	it('retries while the host is offline', async () => {
		await interrupted();
		for (let i = 0; i < 3; i++) {
			const ws = lastSocket();
			ws.open();
			await ws.receive({ type: 'error', code: 'ROOM_UNAVAILABLE', message: 'Host is not currently online in this room.' });
			ws.close();
			await settle();
			expect(text()).toContain('Connection interrupted');
			await vi.advanceTimersByTimeAsync(8_000);
			expect(lastSocket()).not.toBe(ws);
		}
		const dc = await connect(await handshake());
		expect(dc.log()).toContain('resume_request');
	});

	it('returns to the room under its new ID after the invitation was rotated', async () => {
		const { dc } = await receiving();
		await dc.receive(control({ type: 'resume_ticket', ticket: TICKET, room_id: 'hijkmnp' }));
		dc.close();
		await vi.advanceTimersByTimeAsync(1200);
		expect(JSON.parse(String(fetchMock.mock.calls.at(-1)![1]!.body))).toEqual({ room_id: 'hijkmnp' });
		expect(window.location.hash).toBe('#hijkmnp');
	});

	it.each([undefined, 'not a room', 7])('keeps the known room ID when the host sends %s', async (room_id) => {
		const { dc } = await receiving();
		await dc.receive(control({ type: 'resume_ticket', ticket: TICKET, room_id }));
		dc.close();
		await vi.advanceTimersByTimeAsync(1200);
		expect(JSON.parse(String(fetchMock.mock.calls.at(-1)![1]!.body))).toEqual({ room_id: HOST.roomId });
	});

	it('retries a failed final ICE attempt before the channel opens but lets DTLS finish', async () => {
		await interrupted();
		const offer = { type: 'rtc_offer', from_peer_id: HOST.hostPeerId, sdp: 'v=0', stage: 'auto', attempt_id: 1 };
		const ws = await handshake();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer);
		lastRoom().connectionState = 'failed';
		lastRoom().onconnectionstatechange!();
		await vi.advanceTimersByTimeAsync(12_000);
		expect(ws.readyState).toBe(FakeSocket.OPEN);
		// The host can have custom TURN even when admission only returned STUN.
		await ws.receive({ ...offer, stage: 'turn_tls', attempt_id: 2 });
		expect(ws.last('rtc_answer')).toMatchObject({ attempt_id: 2 });
		lastRoom().iceConnectionState = 'connected';
		await vi.advanceTimersByTimeAsync(16_000);
		expect(ws.readyState).toBe(FakeSocket.OPEN);
		lastRoom().connectionState = 'failed';
		lastRoom().onconnectionstatechange!();
		await vi.advanceTimersByTimeAsync(3_000);
		expect(ws.readyState).toBe(FakeSocket.CLOSED);
		expect(lastSocket().url).toBe(ws.url);

		const stalled = await handshake();
		await stalled.receive({ type: 'peer_approved', peer_id: 'me' }, offer);
		await vi.advanceTimersByTimeAsync(18_000);
		expect(lastSocket()).not.toBe(stalled);
		await finish(await connect(await handshake()));
	});

	it('gets a fresh admission when a resume proof goes unanswered on a healthy socket', async () => {
		await interrupted();
		const silent = await handshake();
		expect(silent.last('crypto_resume_proof')).toBeDefined();
		await vi.advanceTimersByTimeAsync(65_000);
		expect(silent.readyState).toBe(FakeSocket.CLOSED);
		expect(fetchMock).toHaveBeenCalledTimes(3);
		await finish(await connect(await handshake()));
	});

	it('starts a new attempt when nobody answers', async () => {
		await interrupted();
		const silent = lastSocket();
		silent.open();
		await silent.receive({ type: 'authenticated', role: 'peer', room_id: HOST.roomId, peer_id: 'me' });
		await vi.advanceTimersByTimeAsync(25_000);
		expect(silent.readyState).toBe(FakeSocket.CLOSED);
		expect(lastSocket()).not.toBe(silent);
	});

	it('starts a new attempt when the new channel dies before the checkpoint is accepted', async () => {
		await interrupted();
		const ws = await handshake();
		const dc = await connect(ws);
		dc.close();
		await vi.advanceTimersByTimeAsync(8_000);
		expect(text()).toContain('Connection interrupted');
		expect(lastSocket()).not.toBe(ws);
	});

	const accepted = () => control({ type: 'resume_accepted' });
	/** The rest of the file only completes a partial file that is still there. */
	async function finish(dc: FakeChannel) {
		expect(dc.log()).toEqual(['resume_request']);
		await dc.receive(accepted(), chunkFrame(1, true), encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1));
		// The module's download burst limit spans tests with separate fake clocks.
		await vi.advanceTimersByTimeAsync(1_100);
		expect(alertText()).toBe('');
		expect(dc.log()).toContain('transfer_complete_ack');
	}

	it.each<[string, (ws: FakeSocket) => void]>([
		['the network reports a change', () => window.dispatchEvent(new Event('online'))],
		['the page becomes visible', () => document.dispatchEvent(new Event('visibilitychange'))],
		['the server connection ends', (ws) => ws.close()],
		['the server reports an error', (ws) => void ws.receive({ type: 'error', code: 'INTERNAL_ERROR', message: 'Oops.' })]
	])('keeps an open channel while the host checks the partial file and %s', async (_name, disturb) => {
		await interrupted();
		const ws = await handshake();
		const dc = await connect(ws);
		disturb(ws);
		await vi.advanceTimersByTimeAsync(20_000);
		expect(lastSocket()).toBe(ws);
		await finish(dc);
	});

	/** Reconnect after `ms` without a connection. */
	async function connectAfter(ms: number) {
		await vi.advanceTimersByTimeAsync(ms);
		while (lastSocket().readyState !== FakeSocket.CONNECTING) await vi.advanceTimersByTimeAsync(100);
		return connect(await handshake());
	}

	it('retries in a hidden desktop tab and saves the checkpoint while offline or hidden on a phone', async () => {
		const { dc } = await receiving();
		const visibility = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
		dc.close();
		await settle();
		await vi.advanceTimersByTimeAsync(1200);
		expect(FakeSocket.all).toHaveLength(2);

		vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue('Android');
		lastSocket().close();
		await vi.advanceTimersByTimeAsync(650_000);
		expect(text()).toContain('Connection interrupted');
		const online = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
		visibility.mockReturnValue('visible');
		document.dispatchEvent(new Event('visibilitychange'));
		await vi.advanceTimersByTimeAsync(650_000);
		expect(FakeSocket.all).toHaveLength(2);
		online.mockReturnValue(true);
		window.dispatchEvent(new Event('online'));
		await settle();
		await finish(await connect(await handshake()));
	});

	it('saves the last seconds of backoff on offline and during a hidden mobile attempt', async () => {
		await interrupted();
		await vi.advanceTimersByTimeAsync(592_800);
		await click('Retry now');
		await vi.advanceTimersByTimeAsync(0);
		lastSocket().close();
		await settle();
		await vi.advanceTimersByTimeAsync(1_000);
		const online = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
		window.dispatchEvent(new Event('offline'));
		await vi.advanceTimersByTimeAsync(10_000);
		expect(atForm()).toBe(false);
		online.mockReturnValue(true);
		window.dispatchEvent(new Event('online'));
		await settle();
		vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue('Android');
		const visibility = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
		document.dispatchEvent(new Event('visibilitychange'));
		await vi.advanceTimersByTimeAsync(10_000);
		expect(atForm()).toBe(false);
		visibility.mockReturnValue('visible');
		document.dispatchEvent(new Event('visibilitychange'));
		await finish(await connect(await handshake()));
	});

	it('resumes after four minutes without a connection', async () => {
		await interrupted();
		await vi.advanceTimersByTimeAsync(240_000);
		expect(text()).toContain('Connection interrupted');
		await finish(await connectAfter(0));
	});

	it('waits while the host checks a large partial file', async () => {
		await interrupted();
		const dc = await connectAfter(0);
		expect(text()).toContain('the host is checking');
		await vi.advanceTimersByTimeAsync(400_000);
		await finish(dc);
	});

	it('goes on with the rest of the ten minutes when that connection fails too', async () => {
		await interrupted();
		const dc = await connectAfter(520_000);
		await vi.advanceTimersByTimeAsync(300_000);
		dc.close();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(text()).toContain('Connection interrupted');
		await vi.advanceTimersByTimeAsync(20_000);
		expect(atForm()).toBe(true);
		expect(alertText()).toContain('Reconnect window expired');
	});

	it('keeps the rest of the ten minutes when the host changes the route during its check', async () => {
		await interrupted();
		await connectAfter(520_000);
		await vi.advanceTimersByTimeAsync(300_000);
		const dc = await connect(lastSocket(), 2);
		await vi.advanceTimersByTimeAsync(300_000);
		dc.close();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(text()).toContain('Connection interrupted');
	});

	it('ends when the host never answers on the open channel', async () => {
		await interrupted();
		const dc = await connectAfter(0);
		await vi.advanceTimersByTimeAsync(700_000);
		expect(atForm()).toBe(true);
		expect(alertText()).toContain('The host did not finish checking');
		expect(dc.readyState).toBe('closed');
		await vi.advanceTimersByTimeAsync(60_000);
		expect(FakeSocket.all.every((ws) => ws.readyState === FakeSocket.CLOSED)).toBe(true);
	});

	it('gives the host more time for more data', async () => {
		const suspend = ReceiverFileSaver.prototype.suspendForReconnect;
		vi.spyOn(ReceiverFileSaver.prototype, 'suspendForReconnect').mockImplementation(async function (this: ReceiverFileSaver) {
			return { ...(await suspend.call(this))!, byteOffset: 30e9 };
		});
		await interrupted();
		await connectAfter(0);
		await vi.advanceTimersByTimeAsync(3_000_000);
		expect(text()).toContain('the host is checking');
	});

	it('keeps a cancelled transfer discarded when resume acceptance finishes late', async () => {
		await interrupted();
		const dc = await connectAfter(0);
		let finishCheck!: () => void;
		vi.spyOn(ReceiverFileSaver.prototype, 'getResumeCheckpoint').mockImplementationOnce(
			() => new Promise((resolve) => { finishCheck = () => resolve(null); })
		);
		await dc.receive(accepted());
		await click('Cancel & discard');
		finishCheck();
		await settle();
		expect(atForm()).toBe(true);
	});

	it('lets the user cancel while the host checks', async () => {
		await interrupted();
		const dc = await connectAfter(0);
		await vi.advanceTimersByTimeAsync(300_000);
		await click('Cancel & discard');
		expect(atForm()).toBe(true);
		expect(dc.readyState).toBe('closed');
		expect(alertText()).toContain('cancelled');
	});

	it('leaves the old connection when the user retries, and keeps the partial file', async () => {
		await interrupted();
		const old = await connect(await handshake());
		await click('Retry now');
		await handshake();
		await old.receive(accepted());
		expect(old.readyState).toBe('closed');
		expect(text()).toContain('Connection interrupted');
		await finish(await connect(lastSocket(), 2));
	});

	it('runs one attempt at a time', async () => {
		await interrupted();
		const first = lastSocket();
		first.open();
		window.dispatchEvent(new Event('online'));
		await settle();
		expect(lastSocket()).toBe(first);
		await click('Retry now');
		expect(first.readyState).toBe(FakeSocket.CLOSED);
		await vi.advanceTimersByTimeAsync(9_999);
		expect(FakeSocket.all.filter((ws) => ws.readyState !== FakeSocket.CLOSED)).toEqual([lastSocket()]);
		await finish(await connect(await handshake()));
	});

	it('starts a new attempt when the connection fails while its channel still looks open', async () => {
		await interrupted();
		const ws = await handshake();
		await connect(ws);
		lastRoom().connectionState = 'failed';
		lastRoom().onconnectionstatechange!();
		await vi.advanceTimersByTimeAsync(8_000);
		expect(lastSocket()).not.toBe(ws);
		await finish(await connect(await handshake()));
	});

	it('recovers when the connection fails just before resume acceptance', async () => {
		await interrupted();
		const ws = await handshake();
		const dc = await connect(ws);
		lastRoom().connectionState = 'failed';
		lastRoom().onconnectionstatechange!();
		await dc.receive(accepted());
		await vi.advanceTimersByTimeAsync(8_000);
		expect(lastSocket()).not.toBe(ws);
		await finish(await connect(await handshake()));
	});

	it('starts a new attempt when the channel closes right behind the answer of the host', async () => {
		await interrupted();
		const ws = await handshake();
		const dc = await connect(ws);
		const answered = dc.receive(accepted());
		dc.close();
		await answered;
		await vi.advanceTimersByTimeAsync(8_000);
		expect(lastSocket()).not.toBe(ws);
		await finish(await connect(await handshake()));
	});

	it('waits for the host to unlock a frozen room', async () => {
		await interrupted();
		const frozen = { code: 'ROOM_FROZEN', message: 'Room frozen.' };
		lastSocket().open();
		await lastSocket().receive({ type: 'error', ...frozen });
		expect(text()).toContain('Connection interrupted');
		expect(document.querySelector('.alert-warning')?.textContent).toMatch(/frozen/i);
		fetchMock.mockImplementation(async () => json({ error: frozen }, 423));
		await vi.advanceTimersByTimeAsync(20_000);
		expect(text()).toContain('Connection interrupted');
		fetchMock.mockImplementation(async () => json(ADMISSION));
		await vi.advanceTimersByTimeAsync(10_000);
		await finish(await connect(await handshake()));
		expect(text()).not.toMatch(/frozen/i);
	});

	it('tries again when only the admission was refused, for example after a network change', async () => {
		await interrupted();
		const ws = lastSocket();
		ws.open();
		await ws.receive({ type: 'error', code: 'AUTHENTICATION_FAILED', message: 'Admission token does not match connecting client.' });
		ws.close();
		await vi.advanceTimersByTimeAsync(8_000);
		expect(lastSocket()).not.toBe(ws);
		await finish(await connect(await handshake()));
	});

	it('gives up when the host refuses the PIN, so that retries do not block this network', async () => {
		await interrupted();
		const ws = await handshake();
		await ws.receive({ type: 'error', code: 'AUTHENTICATION_FAILED', message: 'PIN or password verification failed.' });
		ws.close();
		await vi.advanceTimersByTimeAsync(30_000);
		expect(lastSocket()).toBe(ws);
		expect(atForm()).toBe(true);
	});

	it('starts cleanly when the user joins again instead', async () => {
		await interrupted();
		await click('Cancel & discard');
		await submitPin();
		const dc = await connect(await handshake());
		expect(dc.log()).not.toContain('resume_request');
		await dc.receive(manifestFrame(), chunkFrame(0));
		expect(dc.log()).toContain('manifest_ready');
		expect(alertText()).toBe('');
	});

	it('discards the old partial file when a wrong PIN ended the resume', async () => {
		await interrupted();
		engine.receiverHandshakeStart.mockResolvedValueOnce({
			clientHelloJson: 'client-hello',
			finish: async () => { throw new Error('key confirmation failed'); },
			free: async () => {}
		});
		const ws = lastSocket();
		ws.open();
		await ws.receive({ type: 'authenticated', role: 'peer', room_id: HOST.roomId, peer_id: 'me' });
		await ws.receive({ type: 'crypto_server_hello', from_peer_id: HOST.hostPeerId, payload: '{}' });
		expect(atForm()).toBe(true);
		await submitPin();
		const dc = await connect(await handshake());
		await dc.receive(manifestFrame());
		expect(dc.log()).toEqual(['manifest_ready']);
	});
});

describe('receiver that joins', () => {
	it.each(['focus', 'input'])('connects on %s of the PIN field and sends its first two messages together', async (event) => {
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, hosted_relay: true }));
		await open();
		const field = document.querySelector<HTMLInputElement>('input[type=password]')!;
		field.value = '4';
		field.dispatchEvent(new Event(event, { bubbles: true }));
		await tick();
		expect(FakeSocket.all).toHaveLength(1);
		expect(fetchMock).not.toHaveBeenCalled();
		const ws = lastSocket();
		ws.open();
		expect(ws.sent).toEqual([]);
		await submitPin();
		expect(FakeSocket.all).toHaveLength(1);
		expect(ws.types()).toEqual(['auth_peer', 'crypto_client_hello']);
		// The relay socket stands ready before the PIN is proven, but says nothing yet.
		expect(FakeSocket.relays).toHaveLength(1);
		FakeSocket.relays[0].open();
		expect(FakeSocket.relays[0].sent).toEqual([]);
	});
});

describe('receiver whose attempt ends', () => {
	it('returns to the form when the server is lost between the approval and the offer', async () => {
		const ws = await join();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' });
		ws.close();
		await vi.advanceTimersByTimeAsync(19_000);
		expect(atForm()).toBe(false);
		await vi.advanceTimersByTimeAsync(1_000);
		expect(atForm()).toBe(true);
	});

	it('resumes the next transfer although a cancelled one is still being saved', async () => {
		const { dc } = await receiving();
		let saved!: () => void;
		vi.spyOn(ReceiverFileSaver.prototype, 'suspendForReconnect').mockImplementationOnce(() => new Promise((resolve) => { saved = () => resolve(null); }));
		dc.close();
		await settle();
		await click('Cancel & discard');
		await submitPin();
		const next = await connect(await handshake());
		await next.receive(manifestFrame(), chunkFrame(0));
		next.close();
		await settle();
		expect(text()).toContain('Connection interrupted');
		saved();
		await settle();
		expect(text()).toContain('Connection interrupted');
	});
});

describe('receiver that hears nothing', () => {
	it('repeats a refused first admission only once with a fresh token', async () => {
		fetchMock.mockImplementation(async () => json(ADMISSION));
		await open();
		await submitPin();
		const refused = { type: 'error', code: 'AUTHENTICATION_FAILED', message: 'Admission token does not match connecting client.' };
		const first = lastSocket();
		first.open();
		fetchMock.mockResolvedValueOnce(json({ ...ADMISSION, admission_token: 'fresh' }));
		const error = first.receive(refused);
		first.close();
		await error;
		expect(lastSocket()).not.toBe(first);
		lastSocket().open();
		expect(lastSocket().last('auth_peer')?.admission_token).toBe('fresh');
		await lastSocket().receive(refused);
		expect(atForm()).toBe(true);
		expect(alertText()).toContain(refused.message);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('returns to the form and aborts a first admission that never finishes', async () => {
		fetchMock.mockImplementationOnce(() => new Promise<Response>(() => {}));
		await open();
		await submitPin();
		const signal = fetchMock.mock.calls[0][1]!.signal!;
		expect(atForm()).toBe(false);
		await vi.advanceTimersByTimeAsync(30_000);
		expect(atForm()).toBe(true);
		expect(alertText()).not.toBe('');
		expect(signal.aborted).toBe(true);
		expect(lastSocket().readyState).toBe(FakeSocket.CLOSED);
	});

	it('returns to the form when the handshake is never answered', async () => {
		fetchMock.mockImplementation(async () => json(ADMISSION));
		await open();
		await submitPin();
		lastSocket().open();
		await lastSocket().receive({ type: 'authenticated', role: 'peer', room_id: HOST.roomId, peer_id: 'me' });
		await vi.advanceTimersByTimeAsync(60_000);
		expect(atForm()).toBe(true);
		expect(alertText()).not.toBe('');
	});

	it('waits for the host to approve as long as it takes', async () => {
		await join();
		await vi.advanceTimersByTimeAsync(600_000);
		expect(text()).toContain('Ask the Host to approve');
	});

	it.each([['no offer arrives', false], ['the channel stays silent', true]])(
		'returns to the form after approval when %s', async (_name, channel) => {
			const ws = await join();
			if (channel) await connect(ws);
			else await ws.receive({ type: 'peer_approved', peer_id: 'me' });
			await vi.advanceTimersByTimeAsync(90_000);
			expect(atForm()).toBe(true);
			expect(alertText()).not.toBe('');
		}
	);

	it('waits for a long file list as long as parts of it arrive', async () => {
		const dc = await connect(await join());
		const list = manifestFrame().slice(4);
		const size = Math.ceil(list.byteLength / 4);
		for (let i = 0; i < 4; i++) {
			await vi.advanceTimersByTimeAsync(40_000);
			await dc.receive(encodeFrame(FRAME_MANIFEST, list.slice(i * size, (i + 1) * size), 0, i, i === 3 ? FLAG_FINAL_CHUNK : 0));
		}
		expect(alertText()).toBe('');
		expect(dc.log()).toContain('manifest_ready');
	});

	it('returns to the form when the host hangs up before sending the file list', async () => {
		const dc = await connect(await join());
		dc.close();
		await vi.advanceTimersByTimeAsync(5_000);
		expect(atForm()).toBe(true);
	});
});

describe('screen wake lock', () => {
	const release = vi.fn(async () => {});
	const request = vi.fn(async () => ({
		released: false, release, addEventListener: () => {}, removeEventListener: () => {}
	}));

	beforeEach(() => {
		release.mockClear();
		request.mockClear();
		Object.defineProperty(navigator, 'wakeLock', { value: { request }, configurable: true });
	});
	afterEach(() => {
		Reflect.deleteProperty(navigator, 'wakeLock');
		Reflect.deleteProperty(window, 'showDirectoryPicker');
	});

	it('ends with the last transfer of the host', async () => {
		const ws = await openHost();
		await authenticate(ws);
		await click('Send files');
		expect(request).toHaveBeenCalled();
		const dc = FakePeerConnection.rooms[0].main;
		dc.open();
		await settle();
		await dc.receive(control({ type: 'manifest_ready' }));
		expect(release).not.toHaveBeenCalled();
		await dc.receive(
			control({ type: 'file_complete_ack', file_id: 1 }),
			control({ type: 'transfer_complete_ack', files: 1, bytes: 4 })
		);
		await vi.advanceTimersByTimeAsync(2_000);
		expect(text()).toContain('100.0%');
		expect(release).toHaveBeenCalled();
	});

	it('ends when the receiver does not choose a folder', async () => {
		Object.assign(window, {
			showDirectoryPicker: async () => { throw new DOMException('Cancelled', 'AbortError'); }
		});
		await open();
		await submitPin();
		expect(request).toHaveBeenCalled();
		expect(release).toHaveBeenCalled();
	});
});

describe('restoring a room', () => {
	const turn = { urls: ['turn:own.example:3478'], username: 'me', credential: 'secret' };

	it('checks the files before it opens the room again', async () => {
		fetchMock.mockResolvedValue(json({ ice_servers: [] }));
		engine.validateManifestJson.mockRejectedValueOnce(new Error('Duplicate path "a.txt".'));
		await reloadHost();
		await submitResume();
		expect(alertText()).toContain('Duplicate path');
		expect(FakeSocket.all).toEqual([]);
	});

	it('refuses a PIN that no room can have', async () => {
		await reloadHost();
		await submitResume('123456');
		expect(alertText()).toContain('too common');
		expect(FakeSocket.all).toEqual([]);
	});

	it('keeps the TURN server of the user and asks for its password again', async () => {
		fetchMock.mockResolvedValue(json({ ice_servers: [{ urls: ['stun:one.example'] }] }));
		await reloadHost({ hostedRelay: false, iceServers: [{ urls: 'stun:old.example' }, turn], customIce: [turn] });
		expect(text()).toContain('turn:own.example:3478');
		const [user, password] = ['Room TURN username', 'Room TURN credential'].map(
			(label) => document.querySelector<HTMLInputElement>(`input[aria-label="${label}"]`)!
		);
		user.value = 'me';
		password.value = 'secret';
		for (const field of [user, password]) field.dispatchEvent(new Event('input', { bubbles: true }));
		await submitResume();
		const ws = lastSocket();
		ws.open();
		await ws.receive({ type: 'authenticated', role: 'host', room_id: HOST.roomId, peer_id: HOST.hostPeerId });
		await authenticate(ws);
		await click('Send files');
		expect(FakePeerConnection.rooms[0].config.iceServers).toEqual([{ urls: ['stun:one.example'] }, turn]);
	});

	it('asks for the TURN password again after the room was resumed without it', async () => {
		fetchMock.mockResolvedValue(json({ ice_servers: [{ urls: ['stun:one.example'] }] }));
		await reloadHost({ iceServers: [turn], customIce: [turn] });
		await submitResume();
		await unmount(app!);
		clearPendingHostRoom();
		await open();
		expect(text()).toContain('turn:own.example:3478');
	});
});

describe('TURN login of the server', () => {
	const HOUR = 3_600_000;
	const stun = { urls: ['stun:hosted.example'] };
	const own = { urls: ['turn:own.example'], username: '1:me', credential: 'mine' };
	/** The user name starts with the time when the login ends. */
	const login = (credential: string, ms = HOUR) => ({
		urls: ['turn:hosted.example', 'turns:hosted.example?transport=tcp'],
		username: `${Math.floor((Date.now() + ms) / 1000)}:abc`, credential
	});
	const used = (pc = lastRoom()) => pc.config.iceServers!.filter((s) => s.credential).map((s) => s.credential);
	const asked = () => fetchMock.mock.calls.map(([url, init]) => [new URL(url, 'https://iced.example').pathname, JSON.parse(String(init!.body))]);

	async function hostAfter(ms: number) {
		const ws = await openHost({ iceServers: [stun, login('old'), own], customIce: [own] });
		await vi.advanceTimersByTimeAsync(ms);
		await authenticate(ws);
		return ws;
	}

	it('uses the admission for every lane even when the device clock is 50 minutes ahead', async () => {
		const fresh = login('fresh');
		vi.setSystemTime(Date.now() + 50 * 60_000);
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, ice_servers: [stun, fresh] }));
		await open();
		await submitPin();
		const ws = await handshake();
		await vi.advanceTimersByTimeAsync(1_000);
		await connect(ws);
		await ws.receive({
			type: 'rtc_offer', from_peer_id: HOST.hostPeerId, sdp: 'v=0', stage: 'auto',
			attempt_id: 1, lane_id: 1, lane_incarnation: 1
		});
		expect(used()).toEqual(['fresh']);
		expect(asked()).toHaveLength(1);
	});

	it('renews TURN during approval and uses the old login if that request failed', async () => {
		const ws = await hostAfter(HOUR);
		ws.confirmApprovals = false;
		fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
		await click('Send files');
		expect(asked()).toHaveLength(1);
		expect(FakePeerConnection.rooms).toHaveLength(0);
		await ws.receive({ type: 'peer_approved', peer_id: 'p1' });
		expect(asked()).toHaveLength(1);
		expect(used()).toEqual(['old', 'mine']);
	});

	it('is renewed before a connection when it ended, beside the own servers of the user', async () => {
		await hostAfter(2 * HOUR);
		fetchMock.mockImplementation(async () => json({ ice_servers: [stun, login('new')] }));
		await click('Send files');
		expect(asked()).toEqual([['/api/v1/rooms/ice', { room_id: HOST.roomId, host_token: 'host-token' }]]);
		expect(used()).toEqual(['new', 'mine']);
		await vi.advanceTimersByTimeAsync(20_000);
		expect(FakePeerConnection.rooms).toHaveLength(2);
		expect(asked()).toHaveLength(1);
	});

	it('is not requested again while it is valid', async () => {
		await hostAfter(HOUR / 2);
		await click('Send files');
		expect(used()).toEqual(['old', 'mine']);
		expect(asked()).toEqual([]);
	});

	it.each([
		['cannot be reached', async () => { throw new TypeError('Failed to fetch'); }],
		['is busy', async () => json({ error: { code: 'RATE_LIMITED', message: 'Too many requests.' } }, 429)]
	])('does not stop a connection when the server %s', async (_name, answer) => {
		await hostAfter(2 * HOUR);
		fetchMock.mockImplementation(answer);
		await click('Send files');
		expect(used()).toEqual(['old', 'mine']);
	});

	it('is renewed for more lanes of a long transfer, which goes on undisturbed', async () => {
		const files = [{ ...HOST.files[0], size: 64 * 1024 * 1024 }];
		const ws = await openHost({ files, iceServers: [stun, login('old')] });
		await authenticate(ws);
		await click('Send files');
		const main = FakePeerConnection.rooms[0];
		main.main.open();
		await settle();
		const lanes = () => FakePeerConnection.all.filter((pc) => pc.channels.some((c) => c.label !== 'iced-pq-transfer'
			&& /lane/.test(c.label)));
		expect(lanes().length).toBeGreaterThan(0);
		vi.setSystemTime(Date.now() + 2 * HOUR);
		fetchMock.mockImplementation(async () => json({ ice_servers: [stun, login('new')] }));
		const before = lanes().length;
		for (const lane of lanes()) for (const channel of lane.channels) channel.close();
		await vi.advanceTimersByTimeAsync(5_000);
		expect(lanes().length).toBeGreaterThan(before);
		expect(used(lanes().at(-1))).toEqual(['new']);
		expect(asked()).toHaveLength(1);
		expect(main.connectionState).toBe('new');
	});

	it('is renewed after a long approval wait even if a fast clock was corrected', async () => {
		const now = Date.now();
		let credential = login('old');
		vi.setSystemTime(now + 50 * 60_000);
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, ice_servers: [stun, credential] }));
		await open();
		await submitPin();
		const ws = await handshake();
		vi.setSystemTime(now);
		await vi.advanceTimersByTimeAsync(65 * 60_000);
		credential = login('new');
		await connect(ws);
		expect(used()).toEqual(['new']);
		expect(asked()).toEqual(Array(2).fill(['/api/v1/rooms/admission', { room_id: HOST.roomId }]));
	});

	it('does not stop a receiver when the room gives out no new one', async () => {
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, ice_servers: [stun, login('old')] }));
		await open();
		await submitPin();
		const ws = await handshake();
		await vi.advanceTimersByTimeAsync(2 * HOUR);
		fetchMock.mockImplementation(async () => json({ error: { code: 'ROOM_FROZEN', message: 'Room frozen.' } }, 423));
		await connect(ws);
		expect(used()).toEqual(['old']);
	});
});

describe('resume ticket of the host', () => {
	const proof = (from_peer_id: string, ticket: unknown) =>
		({ type: 'crypto_resume_proof', from_peer_id, proof: `${ticket}/session` });
	const connections = () => FakePeerConnection.rooms.map((pc) => pc.main);

	/** The receiver of a broken transfer comes back as `p2` and proves its ticket. */
	async function resuming() {
		const { ws, dc } = await sending();
		const { ticket } = dc.frames.find((f) => f.body?.type === 'resume_ticket')!.body!;
		dc.close();
		await authenticate(ws, 'p2');
		await ws.receive(proof('p2', ticket));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p2' });
		return { ws, ticket };
	}

	it('keeps the ticket when signaling reports a disconnect before the channel closes', async () => {
		const file = source('data');
		vi.spyOn(file, 'stream').mockReturnValue(new ReadableStream());
		const ws = await openHost({ files: [{ ...HOST.files[0], file }] });
		await authenticate(ws);
		await click('Send files');
		const dc = lastRoom().main;
		dc.open();
		await settle();
		await dc.receive(control({ type: 'manifest_ready' }));
		await click('Pause');
		dc.readyState = 'closing';
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		await authenticate(ws, 'p2');
		await ws.receive(proof('p2', dc.frames[0].body!.ticket));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p2' });
	});

	it('still works when the connection it was used for never came up', async () => {
		const { ws, ticket } = await resuming();
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p2' });
		await authenticate(ws, 'p3');
		await ws.receive(proof('p3', ticket));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p3' });
		const dc = connections().at(-1)!;
		dc.open();
		await settle();
		// Only a fresh start sends the file list before the receiver names its checkpoint.
		expect(dc.log()).toEqual(['resume_ticket']);
	});

	it('keeps a transfer paused across a verified reconnect until the host resumes', async () => {
		const { ws, dc } = await sending();
		await click('Pause');
		dc.close();
		await settle();
		await vi.advanceTimersByTimeAsync(599_000);
		await authenticate(ws, 'p2');
		await ws.receive(proof('p2', dc.frames[0].body!.ticket));
		const next = connections().at(-1)!;
		await vi.advanceTimersByTimeAsync(2_000);
		next.open();
		await settle();
		await next.receive(control({
			type: 'resume_request', completed_file_ids: [], current_file_id: 1,
			byte_offset: 0, expected_chunk_index: 0, prefix_sha256_hex: ''
		}));
		expect(next.log()).toEqual(['resume_ticket', 'resume_accepted']);
		await click(/^Resume$/);
		expect(next.log()).toContain('data');
	});

	it('is approved after the reconnect when the server was gone during the check', async () => {
		const { ws, dc } = await sending();
		const { ticket } = dc.frames.find((f) => f.body?.type === 'resume_ticket')!.body!;
		dc.close();
		await authenticate(ws, 'p2');
		vi.spyOn(engine, 'verifyResumeProof').mockImplementationOnce(async () => { ws.close(); return true; });
		await ws.receive(proof('p2', ticket));
		await vi.advanceTimersByTimeAsync(1_500);
		const next = lastSocket();
		expect(next).not.toBe(ws);
		next.open();
		await next.receive({ type: 'authenticated', role: 'host' }, joined('p2', 'awaiting_host_approval'));
		expect(next.last('host_approve_peer')).toMatchObject({ peer_id: 'p2' });
	});

	it('serves one connection at a time', async () => {
		const { ws, ticket } = await resuming();
		connections().at(-1)!.open();
		await settle();
		// The server can deliver the proof even if the host missed its own auth notice.
		await ws.receive(joined('p3'), hello('p3'), confirmed('p3'));
		await ws.receive(proof('p3', ticket));
		expect(connections().map((dc) => dc.readyState)).toEqual(['closed', 'closed', 'connecting']);
		connections().at(-1)!.open();
		await settle();
		expect(connections().at(-1)!.log()).toEqual(['resume_ticket']);
	});

	it('lasts ten minutes from the loss of its connection, not from the start of a long check', async () => {
		const { ws } = await resuming();
		let checked = () => {};
		vi.spyOn(engine, 'createSha256').mockImplementation(async () => {
			await new Promise<void>((resolve) => (checked = resolve));
			throw new Error('The file cannot be read.');
		});
		const dc = connections().at(-1)!;
		dc.open();
		await settle();
		await dc.receive(control({
			type: 'resume_request', completed_file_ids: [], current_file_id: 1,
			byte_offset: 4, expected_chunk_index: 1, prefix_sha256_hex: 'a'.repeat(64)
		}));
		await vi.advanceTimersByTimeAsync(700_000);
		dc.close();
		checked();
		await vi.advanceTimersByTimeAsync(500_000);
		await authenticate(ws, 'p3');
		await ws.receive(proof('p3', dc.frames[0].body!.ticket));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p3' });

		connections().at(-1)!.close();
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p3' });
		await vi.advanceTimersByTimeAsync(700_000);
		await authenticate(ws, 'p4');
		await ws.receive(proof('p4', dc.frames[0].body!.ticket));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p3' });
	});

	it('can be ended by the host after the connection broke', async () => {
		const { ws, dc } = await sending();
		const { ticket } = dc.frames.find((f) => f.body?.type === 'resume_ticket')!.body!;
		expect(button('End Transfer')).toBeUndefined();
		dc.close();
		await settle();
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		await click('End Transfer');
		expect(button('End Transfer')).toBeUndefined();
		await authenticate(ws, 'p2');
		await ws.receive(proof('p2', ticket));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p1' });
		expect(button('Send files to Name p2')).toBeDefined();
	});

	it('can be ended by the host as long as it is valid, also when the new connection never came up', async () => {
		const { ws, ticket } = await resuming();
		await settle();
		expect(button('End Transfer')).toBeUndefined();
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p2' });
		await click('End Transfer');
		await authenticate(ws, 'p3');
		await ws.receive(proof('p3', ticket));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p2' });
		expect(button('Send files to Name p3')).toBeDefined();
	});

	it('offers no end once it has run out', async () => {
		const { dc } = await sending();
		dc.close();
		await settle();
		expect(button('End Transfer')).toBeDefined();
		await vi.advanceTimersByTimeAsync(600_001);
		expect(button('End Transfer')).toBeUndefined();
	});

	it('can still be ended when only an older ticket of the receiver has run out', async () => {
		const { ws } = await resuming();
		const dc = connections().at(-1)!;
		dc.open();
		await settle();
		await vi.advanceTimersByTimeAsync(180_000);
		dc.close();
		await settle();
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p2' });
		await vi.advanceTimersByTimeAsync(421_000);
		await click('End Transfer');
		await authenticate(ws, 'p3');
		await ws.receive(proof('p3', dc.frames[0].body!.ticket));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p2' });
	});

	it('is worthless after the host declined the receiver', async () => {
		const { ws, ticket } = await resuming();
		const dc = connections().at(-1)!;
		dc.open();
		await settle();
		await dc.receive(control({
			type: 'resume_request', completed_file_ids: [], current_file_id: 1,
			byte_offset: 0, expected_chunk_index: 0, prefix_sha256_hex: ''
		}));
		expect(dc.log()).toContain('resume_accepted');
		await click('Cancel & Disconnect');
		await authenticate(ws, 'p3');
		for (const known of [ticket, dc.frames[0].body!.ticket]) await ws.receive(proof('p3', known));
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p2' });
		expect(button('Send files to Name p3')).toBeDefined();
	});
});

describe('connection deadline of the host', () => {
	it('says so when no other route can be tried because the server is unreachable', async () => {
		const ws = await openHost({
			iceServers: [{ urls: 'turns:turn.example?transport=tcp', username: 'u', credential: 'c' }]
		});
		await authenticate(ws);
		await click('Send files');
		const pc = lastRoom();
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0' });
		pc.dispatchEvent(new Event('signalingstatechange'));
		await vi.advanceTimersByTimeAsync(4_200);
		ws.close();
		await vi.advanceTimersByTimeAsync(800);
		expect(pc.connectionState).not.toBe('closed');
		await vi.advanceTimersByTimeAsync(15_000);
		expect(FakePeerConnection.rooms).toHaveLength(1);
		expect(alertText()).toContain('has to join again');
	});

	it('tries TCP after 4.5 seconds when only mDNS candidates arrive from the receiver', async () => {
		const ws = await openHost({
			iceServers: [{ urls: ['turn:turn.example', 'turns:turn.example'], username: 'u', credential: 'c' }]
		});
		await authenticate(ws);
		await click('Send files');
		const pc = lastRoom();
		for (const type of ['srflx', 'relay']) {
			const candidate = 'candidate:1 1 udp 1 203.0.113.5 5000 typ ' + type;
			pc.onicecandidate!({ candidate: { candidate, toJSON: () => ({ candidate }) } });
		}
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0' });
		pc.iceConnectionState = 'checking';
		pc.dispatchEvent(new Event('signalingstatechange'));
		await ws.receive({
			type: 'rtc_ice_candidate', from_peer_id: 'p1',
			candidate: { candidate: 'candidate:1 1 udp 1 receiver.local 5000 typ host' }
		});
		await vi.advanceTimersByTimeAsync(4_499);
		expect(ws.last('rtc_offer')?.stage).toBe('auto');
		await vi.advanceTimersByTimeAsync(1);
		expect(ws.last('rtc_offer')?.stage).toBe('turn_tls');
	});

	it('still falls back in time when late UDP candidates cancel the early fallback', async () => {
		const servers = [
			{ urls: 'stun:stun.example' },
			{ urls: ['turn:turn.example?transport=udp', 'turns:turn.example?transport=tcp'], username: 'u', credential: 'c' }
		];
		const ws = await openHost({ iceServers: servers });
		await authenticate(ws);
		await click('Send files');
		const [first] = FakePeerConnection.rooms;
		for (let i = 0; i < 2; i++) {
			first.dispatchEvent(Object.assign(new Event('icecandidateerror'), { errorCode: 701 }));
		}
		await vi.advanceTimersByTimeAsync(4_000);
		await ws.receive({
			type: 'rtc_ice_candidate', from_peer_id: 'p1', attempt_id: 1, lane_id: 0,
			candidate: { candidate: 'candidate:1 1 udp 1 203.0.113.5 5000 typ srflx', sdpMid: '0' }
		});
		await vi.advanceTimersByTimeAsync(7_000);
		expect(FakePeerConnection.rooms).toHaveLength(1);
		await vi.advanceTimersByTimeAsync(1_500);
		expect(FakePeerConnection.rooms).toHaveLength(2);
		expect(FakePeerConnection.rooms[1].config.iceTransportPolicy).toBe('relay');
	});
});
