import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setApiBaseUrl } from '@lib/api';
import {
	clearPendingHostRoom,
	FLAG_FINAL_CHUNK,
	FRAME_FILE_CHUNK,
	FRAME_FILE_COMPLETE,
	FRAME_MANIFEST,
	HostFileSender,
	ReceiverFileSaver,
	setPendingHostRoom
} from '@lib/webrtc/transferEngine';
import {
	crypto, FakeSocket, FakeChannel, FakePeerConnection, encodeFrame, control, openLaneFrame, engine,
	settle, text, source, HOST, open, openHost, joined, hello, confirmed, authenticate, button, click,
	reloadHost, submitResume, json, fetchMock, leaveRoom, sending, ADMISSION, FILE_SIZE, manifestFrame,
	chunkFrame, TICKET, lastSocket, lastRoom, alertText, atForm, submitPin, handshake, connect, join,
	receiving, interrupted, manifestBytes, pair, relayHost, relayReceiver, overRelay, streamFrame, streamBytes
} from './roomHelpers';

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
		expect(ws.last('host_auth_outcome')).toEqual({ type: 'host_auth_outcome', peer_id: 'p1', authenticated: true });

		await ws.receive(joined('p2'));
		await ws.receive({
			type: 'peer_auth_updated', peer_id: 'p2', stage: 'awaiting_host_approval', sas_code: 'FORGED'
		});
		expect(text()).not.toContain('FORGED');
		expect(button('Send files to Name p2')).toBeUndefined();
	});

	it('answers a receiver whose first message overtook the list of receivers', async () => {
		const ws = await openHost();
		await ws.receive(hello('p1'));
		expect(ws.types()).not.toContain('crypto_server_hello');
		await ws.receive(joined('p1'));
		expect(ws.last('crypto_server_hello')).toMatchObject({ to_peer_id: 'p1' });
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
		// The offer does not wait for the server's echo.
		expect(ws.types().slice(-2)).toEqual(['host_approve_peer', 'rtc_offer']);
		expect(button('Send files')).toBeUndefined();

		await vi.advanceTimersByTimeAsync(52_000);
		const next = lastSocket();
		next.confirmApprovals = false;
		next.open();
		await next.receive(
			{ type: 'authenticated', role: 'host' }, joined('p1', 'approved'),
			{ type: 'peer_auth_updated', peer_id: 'p1', stage: 'approved' }
		);
		// The first offer may have been lost with the connection.
		expect(next.types().slice(-2)).toEqual(['host_approve_peer', 'rtc_offer']);
		const asked = () => next.types().filter((type) => type === 'host_approve_peer').length;
		expect(asked()).toBe(1);
		await next.receive({ type: 'error', code: 'SERVICE_UNAVAILABLE', message: 'Room store unavailable.' });
		await vi.advanceTimersByTimeAsync(2_500);
		expect(asked()).toBe(2);
		await vi.advanceTimersByTimeAsync(60_000);
		await click('Send files');
		const sent = next.types().length;
		await vi.advanceTimersByTimeAsync(10_000);
		expect(next.types().slice(sent)).toEqual(['host_approve_peer', 'rtc_offer']);
		const approval = { type: 'peer_approved', peer_id: 'p1' };
		await next.receive(approval, approval);
		await vi.advanceTimersByTimeAsync(11_000);
		expect(next.types().slice(sent)).toEqual(['host_approve_peer', 'rtc_offer']);
	});

	it('takes the answer of the receiver for a confirmation, too', async () => {
		const ws = await openHost();
		await authenticate(ws);
		ws.confirmApprovals = false;
		await click('Send files');
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0', attempt_id: 1, lane_id: 0 });
		await vi.advanceTimersByTimeAsync(11_000);
		expect(ws.types().filter((type) => type === 'host_approve_peer')).toHaveLength(1);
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

	it('notices within seconds after a change of network that the connection is dead', async () => {
		const ws = await openHost();
		window.dispatchEvent(new Event('online'));
		await vi.advanceTimersByTimeAsync(5_000);
		expect(ws.readyState).toBe(FakeSocket.OPEN);
		ws.dead = true;
		window.dispatchEvent(new Event('online'));
		await vi.advanceTimersByTimeAsync(5_000);
		expect(ws.readyState).toBe(FakeSocket.CLOSED);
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

	it('repeats a rejection that the server could not store', async () => {
		const ws = await openHost();
		await authenticate(ws);
		await click('Reject');
		await ws.receive({ type: 'error', code: 'SERVICE_UNAVAILABLE', message: 'Room store unavailable.' });
		await vi.advanceTimersByTimeAsync(2500);
		expect(ws.types().filter((t) => t === 'host_reject_peer')).toHaveLength(2);
		await vi.advanceTimersByTimeAsync(10_000);
		expect(ws.types().filter((t) => t === 'host_reject_peer')).toHaveLength(2);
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

	it('leaves a replacement host in charge after a takeover', async () => {
		await openHost();
		await vi.advanceTimersByTimeAsync(1000);
		await refused('UNAUTHORIZED', 'Superseded by a newer Host connection.');
		await vi.advanceTimersByTimeAsync(120000);
		expect(FakeSocket.all).toHaveLength(1);
		expect(text()).toContain('Superseded');
	});

	it('closes the unused relay handshake on leaving during PIN verification', async () => {
		const ws = await openHost();
		await ws.receive(joined('p1'), hello('p1'));
		expect(FakeSocket.relays[0].readyState).toBe(0);
		await leaveRoom();
		expect(FakeSocket.relays[0].readyState).toBe(3);
	});

	it('does not start dialing when a pending host confirmation finishes after leaving', async () => {
		const ws = await openHost();
		await ws.receive(joined('p1'), hello('p1'));
		const hs = await engine.hostHandshakeRespond.mock.results.at(-1)!.value;
		const session = await hs.finish();
		const free = vi.spyOn(session, 'free');
		let finish!: () => void;
		hs.finish = () => new Promise((resolve) => finish = () => resolve(session));
		await ws.receive(confirmed('p1'));
		await leaveRoom();
		finish();
		await settle();
		expect(free).toHaveBeenCalledOnce();
		await expectReleased();
	});

	it('opens no connection after the page was left during startup', async () => {
		let ready!: (value: unknown) => void;
		crypto.load.mockReturnValue(new Promise((resolve) => { ready = resolve; }));
		setPendingHostRoom(HOST);
		await open();
		await leaveRoom();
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

	it('releases waiting lanes before reloading a different invitation', async () => {
		const { ws } = await relayReceiver();
		window.location.hash = '#hijkmnp';
		await vi.advanceTimersByTimeAsync(10);
		expect(ws.readyState).toBe(FakeSocket.CLOSED);
		await expectReleased();
	});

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

	it('loads the crypto engine while the user picks the files again', async () => {
		crypto.load.mockClear();
		await reloadHost();
		expect(crypto.load).toHaveBeenCalled();
	});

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

function saveFolder(close: () => Promise<void>) {
	const file = { createWritable: async () => ({ write: async () => {}, close }) };
	vi.stubGlobal('showDirectoryPicker', async () => ({
		getFileHandle: async (_name: string, opts: { create: boolean }) => {
			if (opts.create) return file;
			throw new DOMException('No such file', 'NotFoundError');
		}
	}));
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
		saveFolder(async () => {});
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

	it('ends an open direct channel on host rejection', async () => {
		const { ws, dc } = await receiving();
		await ws.receive({ type: 'peer_rejected', peer_id: 'me' });
		expect(dc.readyState).toBe('closed');
		expect(text()).toContain('declined by the Host');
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
});

describe('host choosing the relay', () => {
	const MiB = 1024 * 1024;
	const near = [100, 110];

	async function offer(size = 1024, count = 1) {
		const host = await relayHost(count, near, size);
		await click('Send files');
		expect(host.ws.last('rtc_offer')).toBeDefined();
		expect(host.lane.data).toHaveLength(0);
		return { ...host, pc: FakePeerConnection.rooms[0] };
	}

	async function connected(pc: FakePeerConnection, ms: number[], candidateType = 'srflx') {
		pc.getStats = async () => new Map<string, object>([
			['t', { type: 'transport', selectedCandidatePairId: 'p' }],
			['p', { id: 'p', type: 'candidate-pair', state: 'succeeded', currentRoundTripTime: (ms.length > 1 ? ms.shift()! : ms[0]) / 1000, localCandidateId: 'l', remoteCandidateId: 'r' }],
			['l', { candidateType, protocol: 'udp', relayProtocol: 'udp' }], ['r', { candidateType: 'srflx' }]
		]);
		pc.iceConnectionState = 'connected';
		pc.oniceconnectionstatechange!();
		await settle();
	}

	it('approves distant peers and sends one stream across all three waiting lanes without an offer', async () => {
		const { ws, lanes } = await relayHost(3, [86, 119], MiB);
		for (const lane of lanes) {
			expect(lane.sent[0]).toMatchObject({ role: 'host', early: true });
			expect(lane.data).toHaveLength(0);
			expect(lane.controls).toHaveLength(0);
		}
		await click('Send files');
		expect(ws.types().at(-1)).toBe('host_approve_peer');
		expect(ws.types()).not.toContain('rtc_offer');
		// Not even the one that makes the browser ask for the local network
		expect(FakePeerConnection.all).toHaveLength(0);
		expect(lanes).toHaveLength(3);
		for (const lane of lanes) expect(lane.data.length).toBeGreaterThan(0);
		const frames = lanes.flatMap((l) => l.data).sort((a, b) => a.at - b.at);
		let at = 0;
		for (const frame of frames) {
			expect(frame.at).toBe(at);
			at += frame.bytes.length;
		}
		expect(at).toBe(4 + new DataView(frames[0].bytes.buffer).getUint32(0) + MiB);
	});

	it.each([0, 3])('keeps WebRTC warmup and the first relay dial independent with %i lanes already up', async (count) => {
		const { ws, pc, lane } = await offer(4 * MiB, count);
		expect(ws.last('rtc_offer')).toMatchObject({ lane_id: 1 });
		if (!count) await pair(lane, near);
		pc.iceConnectionState = 'failed';
		pc.oniceconnectionstatechange!();
		await settle();
		expect(lane.data[0].at).toBe(0);
	});

	it('keeps nearby peers on the direct channel and releases every lane', async () => {
		const { pc, lanes } = await offer(1024, 3);
		pc.main.open();
		await settle();
		expect(pc.main.log()).toContain('manifest');
		expect(lanes.every((l) => !l.data.length && !l.controls.length && l.readyState === 3)).toBe(true);
		await vi.advanceTimersByTimeAsync(15000);
		expect(lanes).toHaveLength(3);
	});

	it.each([0, 60])('switches on a long ICE check after %i ms before the direct channel opens', async (delay) => {
		const { pc, lane } = await offer();
		await connected(pc, delay ? [0, 150] : [150]);
		await vi.advanceTimersByTimeAsync(delay);
		expect(pc.connectionState).toBe('closed');
		expect(lane.data[0].at).toBe(0);
	});

	it.each([[1024, 0], [1024, 1], [4 * MiB, 0], [4 * MiB, 1]])(
		'chooses immediately between short TURN UDP and the relay for %i bytes with %i lanes', async (size, count) => {
			const { pc, lane } = await offer(size, count);
			await connected(pc, [20], 'relay');
			pc.main.open();
			await settle();
			if (count) {
				expect(lane.data[0]?.at).toBe(0);
				expect(pc.main.log()).toEqual([]);
			} else expect(pc.main.log()).toContain('manifest');
		}
	);

	it.each([1024, 4 * MiB])('checks an unknown round trip again when the channel opens for %i bytes', async (size) => {
		const { pc, lane } = await offer(size);
		const readings = [0];
		await connected(pc, readings);
		if (size === 4 * MiB) await vi.advanceTimersByTimeAsync(120);
		readings[0] = 100;
		pc.main.open();
		await settle();
		expect(lane.data[0]?.at).toBe(0);
		expect(pc.main.log()).toEqual([]);
	});

	it.each([20, 90])('uses the lowest of the first checks for a large file, last %i ms', async (last) => {
		const { pc, lane } = await offer(65 * MiB);
		await connected(pc, [130, 100, last]);
		await vi.advanceTimersByTimeAsync(119);
		expect(lane.controls).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(1);
		expect(pc.connectionState === 'closed').toBe(last === 90);
		expect(lane.data.length > 0).toBe(last === 90);
	});

	it.each([
		[1, 350, false], [64 * MiB, 1200, false], [65 * MiB, 4500, false], [65 * MiB, 1200, true]
	] as const)('leaves ICE for %i bytes after %i ms from the answer, blocked UDP %s', async (size, ms, blocked) => {
		const { pc, lane, ws } = await offer(size);
		await vi.advanceTimersByTimeAsync(200);
		const sdp = blocked ? 'v=0' : 'a=candidate:1 1 UDP 1 1.2.3.4 42 typ srflx';
		pc.localDescription = { sdp };
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', attempt_id: 1, lane_id: 0, sdp });
		await vi.advanceTimersByTimeAsync(ms - 1);
		expect(lane.controls).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(1);
		expect(lane.data[0].at).toBe(0);
		expect(pc.connectionState).toBe('closed');
	});

	it.each([[1, 350], [64 * MiB, 1200], [65 * MiB, 4500]])(
		'gives a missing answer for %i bytes two seconds beyond the %i ms ICE deadline', async (size, ms) => {
			const { pc, lane } = await offer(size);
			await vi.advanceTimersByTimeAsync(ms + 1999);
			expect(lane.controls).toHaveLength(0);
			await vi.advanceTimersByTimeAsync(2);
			expect(lane.data[0]?.at).toBe(0);
			expect(pc.connectionState).toBe('closed');
		}
	);

	it.each([0, 1])('handles both ICE and connection failure with %i paired lanes', async (count) => {
		const { pc, lane } = await offer(1024, count);
		pc.iceConnectionState = pc.connectionState = 'failed';
		pc.oniceconnectionstatechange!();
		pc.onconnectionstatechange?.();
		await settle();
		if (count) expect(lane.data[0].at).toBe(0);
		else {
			await vi.advanceTimersByTimeAsync(1999);
			expect(text()).not.toContain('blocked by NAT');
			await vi.advanceTimersByTimeAsync(1);
			expect(text()).toContain('blocked by NAT');
			await expectReleased();
		}
	});

	it.each([true, false])('waits up to two seconds on a long direct route, paired in time %s', async (paired) => {
		const { pc, lane } = await offer(4 * MiB, 0);
		await connected(pc, [100]);
		pc.main.open();
		await vi.advanceTimersByTimeAsync(1999);
		expect(pc.main.log()).toEqual([]);
		if (paired) {
			await pair(lane);
			expect(lane.data[0].at).toBe(0);
		} else {
			await vi.advanceTimersByTimeAsync(1);
			expect(pc.main.log()).toContain('manifest');
			expect(lane.readyState).toBe(3);
		}
	});

	it('waits for a new pair if the prepared lanes died before a long direct route opened', async () => {
		const { pc, lane, lanes } = await offer(4 * MiB);
		lane.close();
		await connected(pc, [100]);
		pc.main.open();
		await vi.advanceTimersByTimeAsync(300);
		expect(pc.main.log()).toEqual([]);
		await pair(lanes[3]);
		expect(lanes[3].data[0].at).toBe(0);
	});

	it('stops dialing when the host turns to TCP after waiting for a pair', async () => {
		const { ws } = await relayHost(0, near, 1024, [
			{ urls: 'turns:turn.example?transport=tcp', username: 'u', credential: 'c' }
		]);
		await click('Send files');
		const pc = lastRoom();
		pc.iceConnectionState = 'failed';
		pc.oniceconnectionstatechange!();
		await vi.advanceTimersByTimeAsync(2000);
		expect(ws.last('rtc_offer')).toMatchObject({ stage: 'turn_tls' });
		lastRoom().main.open();
		await settle();
		await expectReleased();
	});

	it.each([0, 1])('clears the answer deadline and any pairing grace timer when leaving with %i warm lanes', async (count) => {
		const { pc, ws, lane } = await offer(65 * MiB, count);
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', attempt_id: 1, lane_id: 0, sdp: 'v=0' });
		pc.iceConnectionState = 'failed';
		pc.oniceconnectionstatechange!();
		if (!count) await pair(lane);
		await vi.advanceTimersByTimeAsync(1500);
		expect(lane.data.length).toBeGreaterThan(0);
		await leaveRoom();
		await settle();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('asks for a running place on the next dial after approval', async () => {
		const { lane, lanes } = await relayHost(0);
		lane.open();
		expect(lane.sent[0].early).toBe(true);
		await lane.receive({ error: 'relay_busy' });
		await click('Send files');
		await vi.advanceTimersByTimeAsync(300);
		lanes[1].open();
		expect(lanes[1].sent[0]).toMatchObject({ ticket: lane.sent[0].ticket, early: false });
	});

	it('starts the stream if the receiver loses signaling during ICE', async () => {
		const { ws, pc, lane } = await offer();
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		expect(pc.connectionState).toBe('closed');
		expect(lane.data[0]?.at).toBe(0);
		expect(lane.controls).not.toContainEqual({ type: 'cancel' });
		expect(text()).toContain('Name p1');
		expect(button('Pause')).toBeDefined();
	});

	it('waits for a receiver that changes its network during ICE, whichever connection closes first', async () => {
		const { ws, lanes, lane } = await offer();
		lane.close();
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		expect(button('Pause')).toBeDefined();
		await vi.advanceTimersByTimeAsync(5000);
		const back = await pair(lanes.findLast((l) => !l.readyState)!, near);
		expect(back.controls[0].type).toBe('ticket');
		expect(back.data[0]?.at).toBe(0);
	});

	it('keeps the attempt when the host is offline at the 12 second deadline', async () => {
		const { ws, pc, lanes } = await offer(1024, 0);
		await vi.advanceTimersByTimeAsync(9000);
		ws.close();
		await vi.advanceTimersByTimeAsync(3500);
		expect(pc.connectionState).not.toBe('closed');
		lastSocket().open();
		await lastSocket().receive({ type: 'authenticated' }, joined('p1', 'approved'));
		const lane = await pair(lanes.at(-1)!, near);
		expect(lane.data[0]?.at).toBe(0);
		expect(pc.connectionState).toBe('closed');
	});

	it('gives the relay its time after a long absence of the host', async () => {
		const { ws, pc, lanes } = await offer(1024, 0);
		await vi.advanceTimersByTimeAsync(9000);
		ws.close();
		// The lanes fail as well, with longer and longer pauses.
		for (let s = 0; s < 21; s++) {
			lanes.at(-1)!.close();
			await vi.advanceTimersByTimeAsync(1000);
		}
		expect(text()).toContain('No connection to the server');
		for (let s = 0; s < 10 && lastSocket().readyState; s++) await vi.advanceTimersByTimeAsync(1000);
		lanes.at(-1)!.close();
		const dialled = lanes.length;
		lastSocket().open();
		await lastSocket().receive({ type: 'authenticated' }, joined('p1', 'approved'));
		await vi.advanceTimersByTimeAsync(2100);
		expect(lanes.length).toBeGreaterThan(dialled);
		// A distant phone needs a while for a connection from the start.
		await vi.advanceTimersByTimeAsync(5000);
		expect(pc.connectionState).not.toBe('closed');
		const lane = await pair(lanes.findLast((l) => !l.readyState)!, near);
		expect(lane.data[0]?.at).toBe(0);
	});

	it('gives new lanes their time if ICE fails right after a change of network', async () => {
		const { pc, lanes } = await offer(65 * MiB);
		await vi.advanceTimersByTimeAsync(3000);
		window.dispatchEvent(new Event('online'));
		pc.iceConnectionState = 'failed';
		pc.oniceconnectionstatechange!();
		await vi.advanceTimersByTimeAsync(5000);
		expect(pc.connectionState).not.toBe('closed');
		const lane = await pair(lanes.findLast((l) => !l.readyState)!, near);
		expect(lane.data[0]?.at).toBe(0);
	});

	it('knows that it is offline before its connection to the server does', async () => {
		const { pc, lanes } = await offer(1024, 0);
		const online = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
		window.dispatchEvent(new Event('offline'));
		await vi.advanceTimersByTimeAsync(16_000);
		expect(pc.connectionState).not.toBe('closed');
		online.mockReturnValue(true);
		window.dispatchEvent(new Event('online'));
		await vi.advanceTimersByTimeAsync(100);
		const lane = await pair(lanes.findLast((l) => !l.readyState)!, near);
		expect(lane.data[0]?.at).toBe(0);
	});

	it('takes a distant lane that pairs after the click', async () => {
		const { lane, pc } = await offer(1024, 0);
		await pair(lane);
		expect(pc.connectionState).toBe('closed');
		expect(lane.data[0].at).toBe(0);
	});

	it('restarts a silent stream only on showing the tab and only after Send', async () => {
		const { lane } = await relayHost();
		const visibility = vi.spyOn(document, 'visibilityState', 'get');
		function show(state: DocumentVisibilityState) {
			visibility.mockReturnValue(state);
			document.dispatchEvent(new Event('visibilitychange'));
		}
		await vi.advanceTimersByTimeAsync(3100);
		show('visible');
		expect(lane.readyState).toBe(1);
		await click('Send files');
		show('visible');
		expect(lane.readyState).toBe(1);
		await vi.advanceTimersByTimeAsync(3100);
		show('hidden');
		expect(lane.readyState).toBe(1);
		show('visible');
		expect(lane.readyState).toBe(3);
	});

	it.each(['online', 'visibilitychange'])('restarts unpaired lanes on %s after its grace period', async (event) => {
		const { lanes, lane } = await relayHost(0);
		if (event === 'visibilitychange') {
			await vi.advanceTimersByTimeAsync(3000);
			document.dispatchEvent(new Event(event));
			expect(lane.readyState).toBe(0);
		}
		await vi.advanceTimersByTimeAsync(1);
		(event === 'online' ? window : document).dispatchEvent(new Event(event));
		await settle();
		expect(lane.readyState).toBe(3);
		expect(lanes).toHaveLength(2);
	});

	it.each(['lanes', 'signaling'])('replaces lost %s while comparing the code', async (lost) => {
		const { ws, lanes } = await relayHost(3);
		if (lost === 'lanes') for (const lane of lanes) lane.close();
		else ws.close();
		await vi.advanceTimersByTimeAsync(1500);
		if (lost === 'signaling') {
			lastSocket().open();
			await lastSocket().receive({ type: 'authenticated' }, joined('p1', 'awaiting_host_approval'));
		}
		expect(lanes.slice(0, 3).every((l) => l.readyState === 3)).toBe(true);
		await pair(lanes[3]);
		await click('Send files');
		expect(lanes[3].data[0].at).toBe(0);
	});
});

async function expectReleased() {
	const count = FakeSocket.relays.length;
	await vi.advanceTimersByTimeAsync(15000);
	expect(FakeSocket.relays).toHaveLength(count);
	expect(FakeSocket.relays.every((l) => l.readyState === FakeSocket.CLOSED)).toBe(true);
}

describe('sending over the relay', () => {
	async function sendingStream() {
		const host = await relayHost(3);
		await click('Send files');
		return { ...host, ticket: host.lane.controls[0].ticket };
	}

	const proof = (ticket: unknown) => ({ type: 'crypto_resume_proof', from_peer_id: 'p2', proof: ticket + '/session' });

	it('shows a file read error and closes the route instead of leaving it connected', async () => {
		const { lane } = await relayHost();
		vi.spyOn(Blob.prototype, 'arrayBuffer').mockRejectedValueOnce(new Error('File disappeared'));
		await click('Send files');
		expect(text()).toContain('File disappeared');
		expect(lane.controls.at(-1)).toEqual({ type: 'cancel' });
		expect(button('Pause')).toBeUndefined();
		expect(document.querySelector('.stage-pill.is-connected')).toBeNull();
		await expectReleased();
	});

	it('pauses and resumes the stream', async () => {
		const { lane } = await sendingStream();
		await click('Pause');
		expect(lane.controls.at(-1)).toEqual({ type: 'keepalive', next: 20000 });
		await click('Resume');
		expect(button('Pause')).toBeDefined();
	});

	it.each(['complete', 'receiver cancel', 'host cancel'])('releases the places and revokes the ticket on %s', async (end) => {
		const { ws, lane, ticket } = await sendingStream();
		if (end === 'complete') {
			const at = lane.data[0].bytes.length;
			await overRelay(lane, { type: 'ack', at, win: at + 1024, rx: 1, saved: 1 });
			expect(text()).toContain('Files 1/1');
		} else if (end === 'receiver cancel') {
			await overRelay(lane, { type: 'cancel' });
			expect(text()).toContain('The receiver cancelled');
		} else {
			await click('Cancel & Disconnect');
			expect(ws.types()).toContain('host_reject_peer');
		}
		expect(button('Pause')).toBeUndefined();
		if (end !== 'receiver cancel') expect(lane.controls.at(-1)).toEqual({ type: 'cancel' });
		await expectReleased();
		await authenticate(ws, 'p2');
		await ws.receive(proof(ticket));
		expect(text()).toContain('cannot verify');
		expect(ws.types().filter((t) => t === 'host_approve_peer')).toHaveLength(1);
	});

	it('does not retry an approval after a receiver cancels before the echo', async () => {
		const { ws, lane } = await relayHost();
		ws.confirmApprovals = false;
		await click('Send files');
		await overRelay(lane, { type: 'cancel' });
		await vi.advanceTimersByTimeAsync(61000);
		expect(ws.types().filter((t) => t === 'host_approve_peer')).toHaveLength(1);
		expect(ws.types()).not.toContain('rtc_offer');
		expect(button('Send files')).toBeUndefined();
	});

	it('keeps sending when the checkpoint confirmed approval before the server echo', async () => {
		const { ws, lanes, ticket } = await sendingStream();
		await authenticate(ws, 'p2');
		const lane = await pair(lanes[3]);
		await overRelay(lane, { type: 'ack', at: 512, win: 4096, rx: 0, saved: 0 });
		await ws.receive(proof(ticket));
		expect(lane.data[0].at).toBe(512);
		await vi.advanceTimersByTimeAsync(61000);
		expect(ws.types().filter((t) => t === 'host_approve_peer')).toHaveLength(2);
		expect(button('Send files')).toBeUndefined();
	});

	it('repeats an unconfirmed approval without starting another stream', async () => {
		const { ws, lane } = await relayHost();
		ws.confirmApprovals = false;
		await click('Send files');
		await vi.advanceTimersByTimeAsync(10000);
		expect(ws.types().filter((t) => t === 'host_approve_peer')).toHaveLength(2);
		expect(ws.types()).not.toContain('rtc_offer');
		expect(lane.controls.filter((c) => c.type === 'ticket')).toHaveLength(1);
		await vi.advanceTimersByTimeAsync(51000);
		expect(button('Send files')).toBeUndefined();
	});

	it('ends an unanswered stream one minute after the last lane of a departed receiver closes', async () => {
		const { ws, lanes } = await sendingStream();
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		lanes[0].close();
		lanes[1].close();
		await vi.advanceTimersByTimeAsync(1000);
		lanes[2].close();
		await vi.advanceTimersByTimeAsync(59_999);
		expect(button('Pause')).toBeDefined();
		await vi.advanceTimersByTimeAsync(1);
		expect(button('Pause')).toBeUndefined();
		expect(text()).toContain('did not come back in time');
		await expectReleased();
	});

	it('clears an outage on recovery and gives an answering receiver ten minutes to return', async () => {
		const { ws, lanes } = await sendingStream();
		for (const l of lanes) l.close();
		await vi.advanceTimersByTimeAsync(2999);
		expect(text()).not.toContain('Connection lost');
		await vi.advanceTimersByTimeAsync(1);
		expect(text()).toContain('Connection lost');
		const back = await pair(lanes.find((l) => !l.readyState)!);
		expect(text()).not.toContain('Connection lost');
		expect(back.data[0].at).toBe(0);
		await overRelay(back, { type: 'ack', at: back.data[0].bytes.length, win: 4096, rx: 1, saved: 0 });
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		back.close();
		await vi.advanceTimersByTimeAsync(599000);
		expect(button('Pause')).toBeDefined();
		await vi.advanceTimersByTimeAsync(1000);
		expect(text()).toContain('did not come back in time');
		await expectReleased();
	});

	it.each([true, false])('waits for the position only with a verified proof, verified %s', async (valid) => {
		const { ws, lanes, ticket } = await sendingStream();
		await authenticate(ws, 'p2');
		const lane = await pair(lanes[3]);
		await ws.receive(proof(valid ? ticket : 'unknown'));
		if (valid) {
			expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p2' });
			expect(lane.data).toHaveLength(0);
			await overRelay(lane, { type: 'ack', at: 512, win: 4096, rx: 0, saved: 0 });
			expect(lane.data[0].at).toBe(512);
			expect(document.querySelectorAll('.peer-row [role=progressbar]')).toHaveLength(1);
		} else {
			expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p1' });
			await overRelay(lane, { type: 'ack', at: 512, win: 4096, rx: 0, saved: 0 });
			await click('Send files');
			expect(lane.data[0].at).toBe(0);
		}
	});

	it('expires a handed-over relay ticket if the next connection never opens', async () => {
		const { ws, lanes, ticket } = await sendingStream();
		let ready!: (ticket: string) => void;
		engine.computeResumeProof.mockReturnValueOnce(new Promise((resolve) => ready = resolve));
		await authenticate(ws, 'p2');
		await ws.receive(proof(ticket));
		ready('lane-ticket');
		await settle();
		lanes[3].open();
		expect(lanes[3].sent[0]).toMatchObject({ ticket: 'lane-ticket', early: false });
		await ws.receive({ type: 'peer_disconnected', peer_id: 'p2' });
		expect(button('End Transfer')).toBeDefined();
		await vi.advanceTimersByTimeAsync(600001);
		expect(button('End Transfer')).toBeUndefined();
		await authenticate(ws, 'p3');
		await ws.receive({ ...proof(ticket), from_peer_id: 'p3' });
		expect(ws.last('host_approve_peer')).toMatchObject({ peer_id: 'p2' });
	});

	it('does not select a relay by rotating while a returning peer is trying ICE', async () => {
		const { ws, lanes, ticket } = await sendingStream();
		await authenticate(ws, 'p2');
		const lane = await pair(lanes[3], [5, 6]);
		await ws.receive(proof(ticket));
		expect(ws.last('rtc_offer')).toMatchObject({ to_peer_id: 'p2' });
		fetchMock.mockResolvedValue(json({ new_room_id: 'hijkmnp', new_share_url: 'https://one.example/f#hijkmnp' }));
		await click(/^ ?Rotate/);
		expect(lane.controls).toEqual([]);
	});

	it('sends a rotation over every lane and uses the new ID for replacements', async () => {
		const { lanes, ticket } = await sendingStream();
		const room_id = 'hijkmnp';
		fetchMock.mockResolvedValue(json({ new_room_id: room_id, new_share_url: 'https://one.example/f#hijkmnp' }));
		await click(/^ ?Rotate/);
		for (const l of lanes) expect(l.controls.at(-1)).toEqual({ type: 'ticket', ticket, room_id, version: 2 });
		lanes[1].close();
		await vi.advanceTimersByTimeAsync(300);
		await pair(lanes[3]);
		expect(lanes[3].sent[0]).toMatchObject({ room_id, early: false });
		expect(lanes[3].controls[0]).toEqual({ type: 'ticket', ticket, room_id, version: 2 });
	});

	it('ends a running relay transfer with its room', async () => {
		const { ws } = await sendingStream();
		await ws.receive({ type: 'room_closed', reason: 'Expired' });
		expect(text()).toContain('Expired');
		expect(button('Pause')).toBeUndefined();
		await expectReleased();
	});

	it.each(['reject', 'leave', 'room closed', 'disconnect'])('gives back waiting lanes on %s', async (end) => {
		const { ws, lane } = await relayHost();
		if (end === 'reject') await click('Reject');
		else if (end === 'leave') await leaveRoom();
		else if (end === 'disconnect') await ws.receive({ type: 'peer_disconnected', peer_id: 'p1' });
		else await ws.receive({ type: 'room_closed' });
		await expectReleased();
		expect(lane.controls).toEqual(end === 'reject' || end === 'leave' ? [{ type: 'cancel' }] : []);
	});
});

describe('receiving over the relay', () => {
	const bytes = streamBytes();
	const first = streamFrame(0, bytes.slice(0, 512));
	const rest = streamFrame(512, bytes.slice(512));
	const ticket = { type: 'ticket', version: 1, ticket: TICKET, room_id: 'hijkmnp' };
	const approved = { type: 'peer_approved', peer_id: 'me' };
	const offer = { type: 'rtc_offer', lane_id: 0, attempt_id: 1, stage: 'auto', sdp: 'v=0' };

	async function receivingStream() {
		const r = await relayReceiver();
		await overRelay(r.lane, ticket, first);
		expect(text()).toContain('a.bin');
		return r;
	}

	it('tells the host when the receiver cancels', async () => {
		const { lane } = await receivingStream();
		await click('Cancel & discard');
		expect(lane.controls.at(-1)).toEqual({ type: 'cancel' });
		expect(atForm()).toBe(true);
		await expectReleased();
	});

	it('keeps receiving when the authentication notice arrives behind the first files', async () => {
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, hosted_relay: true }));
		await open();
		await submitPin();
		const ws = lastSocket();
		ws.open();
		await ws.receive({ type: 'authenticated' }, { type: 'crypto_server_hello', payload: '{}' });
		const lane = await pair(FakeSocket.relays[0]);
		await overRelay(lane, first);
		await ws.receive({ type: 'peer_auth_updated', stage: 'awaiting_host_approval' });
		expect(text()).toContain('a.bin');
	});

	it('accepts files before approval without an offer and ignores late signaling', async () => {
		const { ws, lane } = await receivingStream();
		expect(lane.controls.at(-1)).toMatchObject({ type: 'ack', at: 512 });
		await ws.receive(approved, offer);
		expect(ws.types()).not.toContain('rtc_answer');
		expect(text()).toContain('a.bin');
		await overRelay(lane, rest);
		expect(text()).toContain('Files 1/1');
		await vi.advanceTimersByTimeAsync(61000);
		expect(text()).toContain('Files 1/1');
	});

	it('waits through a pause before the first file arrives', async () => {
		const { lane } = await relayReceiver();
		await lastSocket().receive(approved);
		await overRelay(lane, ticket);
		expect(text()).toContain('Waiting for the file list');
		expect(button('Cancel & discard')).toBeDefined();
		lastSocket().close();
		for (let i = 0; i < 4; i++) {
			await overRelay(lane, { type: 'keepalive', next: 20000 });
			await vi.advanceTimersByTimeAsync(20000);
		}
		await overRelay(lane, first);
		expect(text()).toContain('a.bin');
	});

	it('keeps a paused relay resume through a late offer and the old approval deadline', async () => {
		const { dc } = await receiving();
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, hosted_relay: true }));
		dc.close();
		await vi.advanceTimersByTimeAsync(1201);
		const ws = await handshake();
		const lane = await pair(FakeSocket.relays[0]);
		const paused = { type: 'keepalive', next: 20000 };
		await overRelay(lane, ticket, paused);
		await ws.receive(approved, offer);
		expect(ws.last('rtc_answer')).toBeUndefined();
		for (let i = 0; i < 4; i++) {
			await vi.advanceTimersByTimeAsync(20000);
			await overRelay(lane, paused);
		}
		expect(lastSocket()).toBe(ws);
		expect(lane.readyState).toBe(1);
		const at = 4 + manifestBytes().length + FILE_SIZE / 2;
		await overRelay(lane, { type: 'keepalive', next: 2000 }, streamFrame(at, new Uint8Array(FILE_SIZE / 2)));
		expect(text()).toContain('Files 1/1');
	});

	it.each(['relay', 'direct'])('keeps the suspended file when an offer races a pair and %s wins', async (winner) => {
		const { dc } = await receiving();
		fetchMock.mockImplementation(async () => json({ ...ADMISSION, hosted_relay: true }));
		dc.close();
		await vi.advanceTimersByTimeAsync(1201);
		const ws = await handshake();
		const lane = await pair(FakeSocket.relays[0]);
		const at = 4 + manifestBytes().length + FILE_SIZE / 2;
		expect(lane.controls[0]).toMatchObject({ type: 'ack', at });
		const direct = await connect(ws, 1, false);
		expect(direct.log()).toEqual([]);
		if (winner === 'relay') {
			await overRelay(lane, { type: 'keepalive', next: 2000 }, streamFrame(at, new Uint8Array(FILE_SIZE / 2)));
			expect(direct.readyState).toBe('closed');
			expect(lane.controls.at(-1)).toMatchObject({ saved: 1, at: at + FILE_SIZE / 2 });
		} else {
			await direct.receive(control({ type: 'resume_ticket', ticket: TICKET }));
			expect(lane.readyState).toBe(3);
			expect(direct.log()).toEqual(['resume_request']);
			await direct.receive(control({ type: 'resume_accepted' }), chunkFrame(1, true),
				encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1));
		}
		expect(text()).toContain('Files 1/1');
	});

	it('ignores a delayed approval while a direct resume is already receiving files', async () => {
		await interrupted();
		const ws = await handshake();
		const dc = await connect(ws);
		await dc.receive(control({ type: 'resume_accepted' }));
		await ws.receive(approved);
		await vi.advanceTimersByTimeAsync(61000);
		await dc.receive(chunkFrame(1, true), encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1));
		expect(dc.log()).toContain('transfer_complete_ack');
	});

	it('can still use the highest WebRTC lane after all three relay lanes paired', async () => {
		const { ws } = await relayReceiver();
		await pair(FakeSocket.relays[1]);
		await pair(FakeSocket.relays[2]);
		await connect(ws);
		await ws.receive({ ...offer, lane_id: 8, lane_incarnation: 1 });
		expect(ws.last('rtc_answer')).toMatchObject({ lane_id: 8 });
	});

	it('releases the lanes with the first direct frame and keeps saving', async () => {
		const { ws, lane } = await relayReceiver();
		const dc = await connect(ws, 1, false);
		expect(lane.readyState).toBe(1);
		await dc.receive(manifestFrame(), chunkFrame(0));
		await expectReleased();
		await dc.receive(chunkFrame(1, true), encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1));
		expect(dc.log()).toContain('transfer_complete_ack');
	});

	it.each([true, false])('waits longer on a line that has been silent before, hidden phone %s', async (hidden) => {
		const { lane } = await receivingStream();
		if (hidden) {
			vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue('Android');
			vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
		}
		await vi.advanceTimersByTimeAsync(4000);
		expect(lane.readyState).toBe(1);
		await vi.advanceTimersByTimeAsync(1000);
		expect(lane.readyState).toBe(3);
		await vi.advanceTimersByTimeAsync(150);
		const next = await pair(FakeSocket.relays[3]);
		// The new connection gets twice the time for its first frame, and the wait counts from now on.
		await vi.advanceTimersByTimeAsync(5000);
		await overRelay(next, streamFrame(512, bytes.slice(512, 768)));
		await vi.advanceTimersByTimeAsync(14_500);
		expect(next.readyState).toBe(1);
		await vi.advanceTimersByTimeAsync(2000);
		expect(next.readyState).toBe(3);
	});

	it('clears the outage notice when a replacement delivers the last frame', async () => {
		const { lane } = await receivingStream();
		lane.close();
		await vi.advanceTimersByTimeAsync(3000);
		expect(text()).toContain('Connection interrupted');
		const back = await pair(FakeSocket.relays[3]);
		await overRelay(back, rest);
		expect(text()).toContain('Files 1/1');
		expect(text()).not.toContain('Connection interrupted');
	});

	it('warns during an outage and ends after ten minutes without a lane', async () => {
		const { lane } = await receivingStream();
		lane.close();
		await vi.advanceTimersByTimeAsync(3000);
		expect(text()).toContain('Connection interrupted');
		await vi.advanceTimersByTimeAsync(596000);
		expect(atForm()).toBe(false);
		await vi.advanceTimersByTimeAsync(1000);
		expect(alertText()).toContain('ten minutes');
		await expectReleased();
	});

	async function pairTimeouts(lane: FakeSocket) {
		lane.close();
		for (let i = 0; i < 2; i++) {
			await vi.advanceTimersByTimeAsync(1000);
			const attempts = FakeSocket.relays.filter((l) => l.readyState === 0);
			for (const attempt of attempts) attempt.open();
			const next = attempts.find((l) => l.sent[0].ticket === lane.sent[0].ticket)!;
			await vi.advanceTimersByTimeAsync(12000);
			await next.receive({ error: 'pair_timeout' });
		}
		await vi.advanceTimersByTimeAsync(1001);
	}

	async function savingStream() {
		let finish!: () => void;
		saveFolder(() => new Promise<void>((resolve) => finish = resolve));
		const receiver = await receivingStream();
		await overRelay(receiver.lane, rest);
		expect(receiver.lane.controls.at(-1)).toMatchObject({ at: bytes.length, saved: 0 });
		expect(finish).toBeDefined();
		return { ...receiver, finish };
	}

	it.each(['outage', 'pair timeouts', 'room closed', 'cancel'])('finishes saving all received bytes after %s', async (end) => {
		const { lane, ws, finish } = await savingStream();
		const abort = vi.spyOn(ReceiverFileSaver.prototype, 'abort');
		if (end === 'outage') {
			lane.close();
			await vi.advanceTimersByTimeAsync(600000);
		} else if (end === 'pair timeouts') await pairTimeouts(lane);
		else if (end === 'room closed') await ws.receive({ type: 'room_closed' });
		else await overRelay(lane, { type: 'cancel' });
		expect(lastSocket()).toBe(ws);
		expect(abort).not.toHaveBeenCalled();
		expect(text()).toContain('Files 0/1');
		expect(button('Cancel & discard')).toBeDefined();
		finish();
		await settle();
		expect(text()).toContain('Files 1/1');
		expect(button('Cancel & discard')).toBeUndefined();
	});

	it('rejoins with the delivered ticket when only the server answers and saves the rest', async () => {
		const { lane } = await receivingStream();
		const suspend = ReceiverFileSaver.prototype.suspendForReconnect;
		let openAtSuspend: FakeSocket[] | undefined;
		vi.spyOn(ReceiverFileSaver.prototype, 'suspendForReconnect').mockImplementationOnce(function (this: ReceiverFileSaver) {
			openAtSuspend = FakeSocket.relays.filter((l) => l.readyState !== FakeSocket.CLOSED);
			return suspend.call(this);
		});
		await pairTimeouts(lane);
		expect(openAtSuspend).toEqual([]);
		expect(FakeSocket.all).toHaveLength(2);
		expect(fetchMock.mock.calls.at(-1)![1]?.body).toContain('hijkmnp');
		const ws = await handshake();
		expect(ws.last('crypto_resume_proof')?.proof).toMatch(new RegExp('^' + TICKET + '/'));
		const next = await pair(FakeSocket.relays.at(-1)!);
		expect(next.controls[0]).toMatchObject({ at: 512 });
		await overRelay(next, { type: 'keepalive', next: 2000 }, rest);
		expect(text()).toContain('Files 1/1');
	});

	it.each(['reject', 'cancel', 'room closed', 'leave', 'error'])('releases lanes on %s', async (end) => {
		const { lane, ws } = await receivingStream();
		if (end === 'reject') {
			await ws.receive({ type: 'peer_rejected' });
			expect(text()).toContain('declined by the Host');
		} else if (end === 'cancel') {
			await overRelay(lane, { type: 'cancel' });
			expect(alertText()).toContain('The host cancelled');
		} else if (end === 'leave') {
			await leaveRoom();
			await settle();
			expect(lane.controls.at(-1)).toEqual({ type: 'cancel' });
		} else if (end === 'error') {
			await overRelay(lane, streamFrame(bytes.length, Uint8Array.of(1)));
			expect(alertText()).toContain('past stream end');
		} else {
			await ws.receive({ type: 'room_closed', reason: 'Room expired' });
			expect(lane.readyState).toBe(3);
			expect(text()).toContain('Room expired');
		}
		await expectReleased();
	});

	it('returns to the form when the host leaves before the file list', async () => {
		const { lane } = await relayReceiver();
		await overRelay(lane, ticket);
		expect(text()).toContain('Waiting for the file list');
		// The host may only have lost its network for a moment.
		await pairTimeouts(lane);
		expect(atForm()).toBe(false);
		expect(text()).toContain('Connection interrupted');
		await vi.advanceTimersByTimeAsync(90_000);
		expect(atForm()).toBe(false);
		await pairTimeouts(FakeSocket.relays.findLast((l) => l.sent[0]?.ticket === lane.sent[0].ticket)!);
		await vi.advanceTimersByTimeAsync(2000);
		expect(atForm()).toBe(true);
		expect(alertText()).toContain('The host left before the first file arrived');
		await expectReleased();
	});

	it.each([true, false])('takes files that the host has sent while the phone changed its network, %s', async (sent) => {
		const { ws } = await relayReceiver();
		const before = FakeSocket.relays.length;
		ws.close();
		await vi.advanceTimersByTimeAsync(3000);
		expect(atForm()).toBe(false);
		if (sent) {
			const next = await pair(FakeSocket.relays.slice(before).findLast((l) => !l.readyState)!);
			await overRelay(next, ticket, first);
		}
		await vi.advanceTimersByTimeAsync(7100);
		expect(atForm()).toBe(!sent);
		if (sent) expect(text()).toContain('a.bin');
		else expect(alertText()).toContain('before host approval');
	});

	it('returns to the form ten seconds after its network if the host has not pressed Send', async () => {
		const { ws } = await relayReceiver();
		const online = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
		window.dispatchEvent(new Event('offline'));
		ws.close();
		await vi.advanceTimersByTimeAsync(5000);
		online.mockReturnValue(true);
		window.dispatchEvent(new Event('online'));
		await vi.advanceTimersByTimeAsync(9900);
		expect(atForm()).toBe(false);
		await vi.advanceTimersByTimeAsync(200);
		expect(atForm()).toBe(true);
		expect(alertText()).toContain('before host approval');
	});

	it('waits longer for the files while the phone has no network at all', async () => {
		const { ws } = await relayReceiver();
		const online = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
		window.dispatchEvent(new Event('offline'));
		ws.close();
		await vi.advanceTimersByTimeAsync(25_000);
		expect(atForm()).toBe(false);
		online.mockReturnValue(true);
		const before = FakeSocket.relays.length;
		window.dispatchEvent(new Event('online'));
		await vi.advanceTimersByTimeAsync(100);
		await overRelay(await pair(FakeSocket.relays.slice(before).find((l) => !l.readyState)!), ticket, first);
		expect(text()).toContain('a.bin');
	});

	it.each(['online', 'signaling'])('replaces prepared lanes that only look open after a change of network, noticed by %s', async (by) => {
		const { ws } = await relayReceiver();
		await ws.receive(approved, offer);
		const before = FakeSocket.relays.length;
		if (by === 'online') window.dispatchEvent(new Event('online'));
		else ws.close();
		await vi.advanceTimersByTimeAsync(100);
		const next = await pair(FakeSocket.relays.slice(before).find((l) => !l.readyState)!);
		await overRelay(next, ticket, first);
		expect(text()).toContain('a.bin');
	});

	it('keeps a partial file list through a long outage of its own', async () => {
		const { lane } = await relayReceiver();
		await overRelay(lane, ticket);
		for (const l of FakeSocket.relays) l.close();
		await vi.advanceTimersByTimeAsync(400_000);
		expect(atForm()).toBe(false);
		await vi.advanceTimersByTimeAsync(201_000);
		expect(atForm()).toBe(true);
	});

	it('ends with ICE if the relay has no place any more', async () => {
		const { ws } = await relayReceiver();
		await ws.receive(approved, offer);
		for (const l of FakeSocket.relays) l.close();
		for (let s = 0; s < 14; s++) {
			for (const l of FakeSocket.relays.filter((l) => !l.readyState)) {
				l.open();
				await l.receive({ error: 'relay_busy' });
			}
			await vi.advanceTimersByTimeAsync(1000);
		}
		expect(atForm()).toBe(true);
	});

	it('waits at the end of ICE for a host that is offline, if the relay works', async () => {
		const { ws, lane } = await relayReceiver();
		await ws.receive(approved, offer);
		for (const l of FakeSocket.relays) l.close();
		await vi.advanceTimersByTimeAsync(100_000);
		expect(atForm()).toBe(false);
		const dialling = () => FakeSocket.relays.findLast((l) => !l.readyState && l !== lane);
		for (let s = 0; s < 6 && !dialling(); s++) await vi.advanceTimersByTimeAsync(1000);
		const back = dialling()!;
		await pair(back);
		await overRelay(back, ticket, first);
		expect(text()).toContain('a.bin');
	});

	it('does not test its connection while the browser says that there is no network', async () => {
		const { ws } = await relayReceiver();
		const online = vi.spyOn(navigator, 'onLine', 'get').mockReturnValue(false);
		ws.dead = true;
		window.dispatchEvent(new Event('offline'));
		await vi.advanceTimersByTimeAsync(6000);
		expect(ws.readyState).toBe(1);
		expect(atForm()).toBe(false);
		online.mockReturnValue(true);
		window.dispatchEvent(new Event('online'));
		await vi.advanceTimersByTimeAsync(5000);
		expect(ws.readyState).not.toBe(1);
	});

	it('confirms the saved file on a lane that returns a minute after completion', async () => {
		const { lane, finish } = await savingStream();
		lane.close();
		finish();
		await settle();
		expect(text()).toContain('Files 1/1');
		await vi.advanceTimersByTimeAsync(60000);
		const back = FakeSocket.relays.find((l) => l.readyState === FakeSocket.CONNECTING)!;
		expect(back).toBeDefined();
		await pair(back);
		expect(back.controls[0]).toMatchObject({ type: 'ack', at: bytes.length, saved: 1 });
	});

	it.each([true, false])('keeps the confirmation at hand until the host says goodbye, or for ten minutes, goodbye %s', async (bye) => {
		const { lane } = await receivingStream();
		await vi.advanceTimersByTimeAsync(1100); // Allow for the shared download burst limit.
		await overRelay(lane, rest);
		expect(lane.controls.at(-1)).toMatchObject({ at: bytes.length, saved: 1 });
		await vi.advanceTimersByTimeAsync(1000);
		expect(lane.readyState).toBe(1);
		if (bye) await overRelay(lane, { type: 'cancel' });
		else {
			// The lanes look open, but nothing comes any more. The page tries others.
			await vi.advanceTimersByTimeAsync(10_000);
			expect(FakeSocket.relays.length).toBeGreaterThan(3);
			await vi.advanceTimersByTimeAsync(590_000);
		}
		expect(lane.readyState).toBe(3);
		expect(text()).toContain('Files 1/1');
		await expectReleased();
		await lastSocket().receive(approved, offer);
		expect(text()).toContain('Files 1/1');
	});
});

describe('relay permission', () => {
	it.each([[true, 1], [false, 0]])('pairs while the host decides if the room says so without TURN: %s', async (hosted_relay, sockets) => {
		fetchMock.mockImplementationOnce(async () => json({ ...ADMISSION, ice_servers: [{ urls: 'stun:stun.example' }], hosted_relay }));
		await open();
		await submitPin();
		await handshake();
		expect(FakeSocket.relays).toHaveLength(sockets);
	});

	it('does not infer permission to use the WebSocket relay from TURN credentials', async () => {
		fetchMock.mockImplementationOnce(async () => json({
			...ADMISSION, hosted_relay: undefined,
			ice_servers: [{ urls: 'turn:turn.example', username: 'u', credential: 'c' }]
		}));
		await open();
		await submitPin();
		await handshake();
		expect(FakeSocket.relays).toHaveLength(0);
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
		openLaneFrame.mockImplementation(() => new Promise((_, reject) => (fail = reject)));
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
		const offer = { type: 'rtc_offer', from_peer_id: HOST.hostPeerId, sdp: 'v=0', stage: 'auto', attempt_id: 1, lane_id: 0 };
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

describe('receiver that types the PIN', () => {
	async function type(pin: string) {
		const field = document.querySelector<HTMLInputElement>('input[type=password]')!;
		field.value = pin;
		field.dispatchEvent(new Event('input', { bubbles: true }));
		await settle();
	}
	const asked = () => fetchMock.mock.calls.length;

	it('gets its admission meanwhile and uses it once', async () => {
		fetchMock.mockImplementation(async () => json(ADMISSION));
		await open();
		await type('48205');
		expect(asked()).toBe(0);
		await type('482059');
		await type(HOST.pinOrPassword);
		expect(asked()).toBe(1);
		await submitPin();
		expect(asked()).toBe(1);
		await handshake();
		lastSocket().close();
		await settle();
		expect(atForm()).toBe(true);
		await submitPin();
		expect(asked()).toBe(2);
	});

	it('does not use an admission that the server is about to forget', async () => {
		fetchMock.mockImplementation(async () => json(ADMISSION));
		await open();
		await type(HOST.pinOrPassword);
		await vi.advanceTimersByTimeAsync(101_000);
		document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
		await settle();
		expect(asked()).toBe(2);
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
		fetchMock.mockRejectedValueOnce(new TypeError()).mockImplementationOnce(() => new Promise<Response>(() => {}));
		await open();
		await submitPin();
		const signal = fetchMock.mock.calls[1][1]!.signal!;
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
		const list = manifestBytes();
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
		await leaveRoom();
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

	it('does not start a second stream when an earlier approval finishes renewing TURN', async () => {
		let finish!: (response: Response) => void;
		fetchMock.mockImplementation(() => new Promise((resolve) => finish = resolve));
		const { ws, lane } = await relayHost(0, [5, 95], 1024, [login('old')]);
		vi.setSystemTime(Date.now() + HOUR);
		ws.confirmApprovals = false;
		await click('Send files');
		await pair(lane);
		await ws.receive(joined('p1', 'approved'));
		expect(lane.data).toHaveLength(1);
		finish(json({ ice_servers: [login('new')] }));
		await settle();
		expect(ws.types()).not.toContain('rtc_offer');
		expect(lane.controls.filter((c) => c.type === 'ticket')).toHaveLength(1);
		await leaveRoom();
		await vi.advanceTimersByTimeAsync(15000);
		expect(vi.getTimerCount()).toBe(0);
	});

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

	it('is renewed while the host compares the code when it ended, beside the own servers of the user', async () => {
		fetchMock.mockImplementation(async () => json({ ice_servers: [stun, login('new')] }));
		await hostAfter(2 * HOUR);
		expect(asked()).toEqual([['/api/v1/rooms/ice', { room_id: HOST.roomId, host_token: 'host-token' }]]);
		await click('Send files');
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
			hostedRelay: false,
			iceServers: [{ urls: 'turns:turn.example?transport=tcp', username: 'u', credential: 'c' }]
		});
		await authenticate(ws);
		await click('Send files');
		const pc = lastRoom();
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0', attempt_id: 1, lane_id: 0 });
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
		await ws.receive({ type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0', attempt_id: 1, lane_id: 0 });
		pc.iceConnectionState = 'checking';
		pc.dispatchEvent(new Event('signalingstatechange'));
		await ws.receive({
			type: 'rtc_ice_candidate', from_peer_id: 'p1', attempt_id: 1, lane_id: 0,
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
