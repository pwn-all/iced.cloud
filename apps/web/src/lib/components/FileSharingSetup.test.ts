import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import FileSharingSetup from './FileSharingSetup.svelte';

import { clearPendingHostRoom, getPendingHostRoom } from '@lib/webrtc/protocolFrames';

const { goto, validateManifestJson } = vi.hoisted(() => ({ goto: vi.fn(), validateManifestJson: vi.fn() }));
vi.mock('$app/navigation', () => ({ goto, preloadCode: async () => {} }));
vi.mock('@lib/crypto/cryptoWorkerClient', () => ({
	loadAsyncCryptoEngine: async () => ({ validateManifestJson })
}));

let app: Record<string, unknown>;
const createRoom = vi.fn(async (_url: string, _init: RequestInit) => new Response('{}', { status: 503 }));

async function settle() {
	for (let i = 0; i < 3; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}
async function click(label: string) {
	[...document.querySelectorAll('button')]
		.find((b) => (b.ariaLabel ?? b.textContent)!.includes(label))!.click();
	await settle();
}
async function fill(label: RegExp, value: string) {
	const field = [...document.querySelectorAll('input')].find((i) => label.test(`${i.ariaLabel} ${i.placeholder}`))!;
	field.value = value;
	field.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
}

beforeEach(async () => {
	createRoom.mockClear();
	goto.mockClear();
	validateManifestJson.mockReset();
	vi.stubGlobal('matchMedia', () => ({ matches: true }));
	vi.stubGlobal('fetch', createRoom);
	Element.prototype.animate ??= vi.fn(() => ({ cancel() {}, finished: Promise.resolve() })) as never;
	HTMLDialogElement.prototype.showModal ??= () => {};
	const file = new File(['data'], 'a.txt');
	app = mount(FileSharingSetup, {
		target: document.body,
		props: { onBack: () => {}, initialFiles: [{ fileId: 1, relativePath: 'a.txt', file, size: 4, mimeType: '' }] }
	});
	await fill(/Room PIN/, '48205917');
	await click('File sharing settings');
	await click('Custom STUN / TURN');
});

afterEach(async () => {
	await unmount(app);
	clearPendingHostRoom(ROOM.room_id);
	vi.unstubAllGlobals();
});

it('creates no room with a TURN server that every browser would refuse', async () => {
	await fill(/TURN URLs/, 'stun:own.example, turn:own.example:3478');
	for (const [label, value] of [[/TURN username/, 'me'], [/TURN credential/, 'secret']] as const) {
		await click('Freeze Room');
		expect(document.querySelector('.alert-error')?.textContent).toMatch(/TURN.*username.*credential/);
		expect(createRoom).not.toHaveBeenCalled();
		await fill(label, value);
	}
	await click('Freeze Room');
	expect(createRoom).toHaveBeenCalledOnce();
});

it('needs no login for a STUN server', async () => {
	await fill(/TURN URLs/, 'stun:own.example');
	await click('Freeze Room');
	expect(createRoom).toHaveBeenCalledOnce();
});

const ROOM = {
	room_id: 'abcdefg', host_token: 'host-token', host_peer_id: 'host', share_url: '/f#abcdefg',
	ice_servers: [{ urls: 'stun:server.example' }]
};

it('merges custom ICE locally while sending neither credentials nor file details to the backend', async () => {
	await fill(/TURN URLs/, ' stun:local.example, turns:own.example:5349 ');
	await fill(/TURN username/, ' alice ');
	await fill(/TURN credential/, ' secret ');
	await click('Close settings');
	createRoom.mockResolvedValueOnce(Response.json(ROOM));
	await click('Freeze Room');
	const [url, init] = createRoom.mock.calls[0];
	expect(url).toBe('/api/v1/rooms');
	expect(init.method).toBe('POST');
	expect(JSON.parse(String(init.body))).toEqual({ connection_mode: 'automatic_direct', explicit_relay_consent: false });
	const customIce = [
		{ urls: ['stun:local.example'] },
		{ urls: ['turns:own.example:5349'], username: 'alice', credential: 'secret' }
	];
	expect(getPendingHostRoom(ROOM.room_id)).toMatchObject({
		hostToken: 'host-token', pinOrPassword: '48205917', hostedRelay: false,
		files: [{ relativePath: 'a.txt' }], customIce, iceServers: [...ROOM.ice_servers, ...customIce]
	});
	expect(goto).toHaveBeenCalledWith('/f#abcdefg');
});

it('blocks invalid server schemes and rejects a bad manifest before room creation', async () => {
	await fill(/TURN URLs/, 'https://example.org');
	await click('Close settings');
	await click('Freeze Room');
	expect(document.body.textContent).toContain('Enter a valid STUN/TURN URL');
	expect(createRoom).not.toHaveBeenCalled();
	await click('File sharing settings');
	await click('iced.cloud (Ours)');
	await click('Close settings');
	validateManifestJson.mockRejectedValueOnce(new Error('Duplicate path'));
	await click('Freeze Room');
	expect(document.body.textContent).toContain('Invalid file selection: Duplicate path');
	expect(createRoom).not.toHaveBeenCalled();
	createRoom.mockResolvedValueOnce(Response.json({ error: { code: 'LIMIT', message: 'Room limit reached' } }, { status: 429 }));
	await click('Freeze Room');
	expect(JSON.parse(String(createRoom.mock.calls[0][1].body)).explicit_relay_consent).toBe(true);
	expect(document.body.textContent).toContain('Room limit reached');
	expect(goto).not.toHaveBeenCalled();
});

it('combines drops and picks, reindexes after removal and honors direct-only mode', async () => {
	document.querySelector<HTMLInputElement>('[role=switch]')!.click();
	await click('Close settings');
	await click('Change files');
	const input = document.querySelector<HTMLInputElement>('input[type=file]')!;
	Object.defineProperty(input, 'files', { value: [new File(['bb'], 'b.txt')] });
	input.dispatchEvent(new Event('change'));
	document.querySelector('[role=region]')!.dispatchEvent(Object.assign(new Event('drop'), {
		dataTransfer: { files: [new File(['ccc'], 'c.txt')] }
	}));
	await settle();
	expect(document.body.textContent).toContain('3 files selected');
	await click('Remove b.txt');
	expect(document.body.textContent).not.toContain('b.txt');
	expect(document.body.textContent).toContain('2 files selected');
	await click('Set PIN / Password');
	await click('Passphrase / Password');
	const freeze = () => [...document.querySelectorAll('button')].find(b => b.textContent!.includes('Freeze Room'))!;
	expect(freeze().disabled).toBe(true);
	await fill(/Room Password/, 'short');
	expect(document.body.textContent).toContain('at least 6 characters');
	expect(freeze().disabled).toBe(true);
	await click('Numeric PIN');
	await click('Generate');
	const pin = document.querySelector<HTMLInputElement>('[aria-label="Room PIN"]')!.value;
	expect(pin).toMatch(/^\d{8}$/);
	expect(freeze().disabled).toBe(false);
	createRoom.mockResolvedValueOnce(Response.json(ROOM));
	await click('Freeze Room');
	expect(JSON.parse(validateManifestJson.mock.calls[0][0])).toMatchObject({
		total_files: 2, total_bytes: 7,
		entries: [{ file_id: 1, relative_path: 'a.txt' }, { file_id: 2, relative_path: 'c.txt' }]
	});
	expect(JSON.parse(String(createRoom.mock.calls[0][1].body)).explicit_relay_consent).toBe(false);
	expect(getPendingHostRoom(ROOM.room_id)).toMatchObject({ fallbackEnabled: false, hostedRelay: false, pinOrPassword: pin });
});
