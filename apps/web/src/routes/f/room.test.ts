import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { resetApiBaseUrl, setApiBaseUrl } from '@lib/api';
import {
	clearPendingHostRoom,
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
	static all: FakeSocket[] = [];
	readyState = 0;
	bufferedAmount = 0;
	sent: Array<Record<string, unknown>> = [];
	onopen: (() => void) | null = null;
	onclose: (() => void) | null = null;
	onmessage: ((ev: { data: string }) => void) | null = null;

	constructor(readonly url: string) {
		super();
		FakeSocket.all.push(this);
	}
	send(data: string) {
		if (this.readyState !== 1) throw new Error('Socket is not open.');
		this.sent.push(JSON.parse(data));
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
		for (const message of messages) this.onmessage?.({ data: JSON.stringify(message) });
		await settle();
	}
	types() {
		return this.sent.map((m) => m.type).filter((type) => type !== 'ping');
	}
	last(type: string) {
		return this.sent.filter((m) => m.type === type).at(-1);
	}
}

async function settle() {
	for (let i = 0; i < 20; i++) await Promise.resolve();
	await vi.advanceTimersByTimeAsync(0);
	await tick();
}

const text = () => document.body.textContent!.replace(/\s+/g, ' ');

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
	files: []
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
	resetApiBaseUrl();
	window.sessionStorage.clear();
	vi.stubGlobal('WebSocket', FakeSocket);
	vi.stubGlobal('RTCPeerConnection', class {});
	crypto.load.mockResolvedValue({ isWorkerBacked: true });
});

afterEach(async () => {
	if (app) await unmount(app);
	app = null;
	document.body.innerHTML = '';
	vi.useRealTimers();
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
