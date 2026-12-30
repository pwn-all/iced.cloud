import { describe, expect, it, vi } from 'vitest';
import { ReceiverFileSaver, setPendingHostRoom } from '@lib/webrtc/transferEngine';
import {
	ADMISSION, FakeSocket, HOST, alertText, atForm, button, click, fetchMock, json, lastRoom, lastSocket,
	FILE_SIZE, chunkFrame, confirmed, connect, control, crypto, engine, handshake, hello, interrupted, join, joined, leaveRoom,
	manifestFrame, open, openHost, receiving, reloadHost, sending, settle, submitPin, submitResume, text
} from './roomHelpers';

describe('save folder', () => {
	it('explains a denied write permission and only requests admission after a writable choice', async () => {
		const queryPermission = vi.fn().mockResolvedValueOnce('denied').mockResolvedValueOnce('granted');
		const picker = vi.fn().mockResolvedValue({ name: 'Inbox', queryPermission });
		vi.stubGlobal('showDirectoryPicker', picker);
		fetchMock.mockResolvedValueOnce(json(ADMISSION));
		await open();
		await submitPin();
		expect(picker).toHaveBeenCalledWith({ mode: 'readwrite' });
		expect(queryPermission).toHaveBeenCalledWith({ mode: 'readwrite' });
		expect(fetchMock).not.toHaveBeenCalled();
		expect(button('Choose Save Folder & Connect')).toBeDefined();
		expect(alertText()).toContain('Write permission to the selected folder was not granted');

		await submitPin();
		expect(picker).toHaveBeenCalledTimes(2);
		expect(alertText()).toBe('');
		expect(text()).toContain('Save folder selected: Inbox');
		lastSocket().open();
		expect(lastSocket().last('auth_peer')).toMatchObject({ admission_token: ADMISSION.admission_token });
	});
});

describe('room management', () => {
	function expectHostRequest(action: string) {
		const [url, init] = fetchMock.mock.calls.at(-1)!;
		expect(url).toBe(`${HOST.apiBase}/api/v1/rooms/${action}`);
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({ room_id: HOST.roomId, host_token: HOST.hostToken });
	}

	it('keeps the freeze in place on refusal and clears the warning and error on a successful unlock', async () => {
		const ws = await openHost();
		await ws.receive({ type: 'room_frozen', title: 'Locked by server', message: 'Too many attempts' });
		expect(text()).toContain('Locked by server');
		fetchMock.mockResolvedValueOnce(json({ error: { code: 'RATE_LIMITED', message: 'Wait a minute.' } }, 429));
		await click('Unlock room');
		expectHostRequest('unlock');
		expect(alertText()).toBe('Wait a minute.');
		expect(text()).toContain('Too many attempts');

		fetchMock.mockResolvedValueOnce(json({}));
		await click('Unlock room');
		expect(text()).toContain('Room unlocked for new peers');
		expect(button('Unlock room')).toBeUndefined();
		expect(alertText()).toBe('');
	});

	it('keeps hosting after a failed close and reports success on retry without restoring the room', async () => {
		const ws = await openHost();
		fetchMock.mockResolvedValueOnce(json({ error: { code: 'BUSY', message: 'Try later.' } }, 503));
		await click('Close');
		expectHostRequest('close');
		expect(alertText()).toBe('Try later.');
		expect(ws.readyState).toBe(FakeSocket.OPEN);

		fetchMock.mockResolvedValueOnce(json({}));
		await click('Close');
		expect(ws.readyState).toBe(FakeSocket.CLOSED);
		expect(text()).toContain('Room closed and ephemeral state destroyed');
		expect(text()).not.toContain('Try later.');
		await leaveRoom();
		await open();
		expect(atForm()).toBe(true);
	});
});

describe('starting a room', () => {
	it('explains missing WebRTC before offering a PIN form', async () => {
		vi.stubGlobal('RTCPeerConnection', undefined);
		await open();
		expect(text()).toContain('Unsupported Browser');
		expect(text()).toContain('WebRTC DataChannel');
		expect(atForm()).toBe(false);
	});

	it('rejects a malformed link before admission', async () => {
		await open('abcdef');
		expect(text()).toContain('Invalid or missing 7-character room identifier');
		expect(atForm()).toBe(false);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('will not resume hosting an empty selection', async () => {
		await reloadHost();
		await submitResume(HOST.pinOrPassword, []);
		expect(alertText()).toContain('Select the files you want to share');
		expect(fetchMock).not.toHaveBeenCalled();
		expect(FakeSocket.all).toHaveLength(0);
	});

	it('shows a worker startup failure before opening host signaling', async () => {
		crypto.load.mockRejectedValueOnce(new Error('Cannot load transfer worker'));
		setPendingHostRoom(HOST);
		await open();
		expect(alertText()).toBe('Cannot load transfer worker');
		expect(FakeSocket.all).toHaveLength(0);
	});

	it('reports a failed confirmation once and never offers to send to that peer', async () => {
		const ws = await openHost();
		engine.hostHandshakeRespond.mockResolvedValueOnce({
			serverHelloJson: '{}', finish: async () => { throw new Error('Bad confirmation'); }, free: async () => {}
		});
		await ws.receive(joined('p1'), hello('p1'));
		expect(ws.last('crypto_server_hello')).toMatchObject({ to_peer_id: 'p1' });
		await ws.receive(confirmed('p1'), confirmed('p1'));
		expect(ws.sent.filter((m) => m.type === 'host_auth_outcome')).toEqual([
			{ type: 'host_auth_outcome', peer_id: 'p1', authenticated: false, sas_code: null }
		]);
		expect(text()).toContain('rejected');
		expect(button('Send files')).toBeUndefined();
	});

	it('leaves both connections running when the host declines to close during a transfer', async () => {
		const { ws, dc } = await sending();
		const confirm = vi.fn().mockReturnValueOnce(false).mockReturnValueOnce(true);
		vi.stubGlobal('confirm', confirm);
		await click('Close');
		expect(confirm).toHaveBeenCalledWith(expect.stringContaining('transfer is in progress'));
		expect(fetchMock).not.toHaveBeenCalled();
		expect(ws.readyState).toBe(FakeSocket.OPEN);
		expect(dc.readyState).toBe('open');

		fetchMock.mockResolvedValueOnce(json({}));
		await click('Close');
		expect(confirm).toHaveBeenCalledTimes(2);
		expect(dc.readyState).toBe('closed');
		expect(ws.readyState).toBe(FakeSocket.CLOSED);
	});
});

describe('receiver admission', () => {
	it('rejects a short PIN before asking for a folder or admission', async () => {
		const picker = vi.fn();
		vi.stubGlobal('showDirectoryPicker', picker);
		await open();
		await submitPin('12345');
		expect(alertText()).toContain('minimum 6 characters');
		expect(picker).not.toHaveBeenCalled();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it.each([
		['ROOM_UNAVAILABLE', 404, 'Room expired.', 'Room Unavailable', 'Room expired.'],
		['ROOM_FROZEN', 423, 'Locked.', 'Room temporarily frozen', 'New connections have been suspended']
	] as const)('ends the join on %s without retrying', async (code, status, message, title, explanation) => {
		fetchMock.mockResolvedValueOnce(json({ error: { code, message } }, status));
		await open();
		await submitPin();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(text()).toContain(title);
		expect(text()).toContain(explanation);
		expect(atForm()).toBe(false);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('shows the freeze notice while waiting and leaves the queue if admission is revoked', async () => {
		const ws = await join();
		await ws.receive({ type: 'room_frozen', title: 'Temporarily locked', message: 'Please wait.' });
		expect(text()).toContain('Temporarily locked — Please wait.');
		expect(text()).toContain('Session SAS');
		await ws.receive({ type: 'error', code: 'ROOM_FROZEN' });
		expect(text()).toContain('Room temporarily frozen');
		expect(text()).not.toContain('Session SAS');
		expect(atForm()).toBe(false);
	});

	it('waits half a second after a network error and uses the new admission', async () => {
		fetchMock.mockRejectedValueOnce(new TypeError('Network changed')).mockResolvedValueOnce(json(ADMISSION));
		await open();
		await submitPin();
		await vi.advanceTimersByTimeAsync(499);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(1);
		const ws = await handshake();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(ws.last('auth_peer')).toMatchObject({ admission_token: ADMISSION.admission_token });
	});

	it('gives up after two network failures and offers a manual retry', async () => {
		fetchMock.mockRejectedValueOnce(new TypeError()).mockRejectedValueOnce(new TypeError());
		await open();
		await submitPin();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(alertText()).toContain('Check your connection and retry');
		expect(atForm()).toBe(true);
	});

	it.each(['authentication', 'approval'])('says which step was interrupted during %s', async (step) => {
		fetchMock.mockResolvedValueOnce(json(ADMISSION));
		await open();
		await submitPin();
		if (step === 'approval') await handshake();
		else lastSocket().open();
		lastSocket().close();
		await settle();
		expect(atForm()).toBe(true);
		expect(alertText()).toContain(step === 'approval' ? 'before host approval' : 'during authentication');
	});

	it('gives an approved connection 15 seconds to start after a signaling error', async () => {
		const ws = await join();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, { type: 'error', message: 'Host went offline.' });
		await vi.advanceTimersByTimeAsync(14_999);
		expect(atForm()).toBe(false);
		await vi.advanceTimersByTimeAsync(1);
		expect(atForm()).toBe(true);
		expect(alertText()).toBe('Host went offline.');
	});
});

describe('receiver checkpoint failures', () => {
	it.each(['missing', 'failed'])('does not request another admission when the checkpoint is %s', async (result) => {
		const { dc } = await receiving();
		const suspend = vi.spyOn(ReceiverFileSaver.prototype, 'suspendForReconnect');
		if (result === 'missing') suspend.mockResolvedValueOnce(null);
		else suspend.mockRejectedValueOnce(new Error('Cannot flush the partial file.'));
		dc.close();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(atForm()).toBe(true);
		expect(alertText()).toContain(result === 'missing' ? 'before transfer could be checkpointed' : 'Cannot flush');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('waits for a fresh manifest when the host declines a checkpoint', async () => {
		await interrupted();
		const dc = await connect(await handshake());
		expect(dc.log()).toContain('resume_request');
		await dc.receive(control({ type: 'resume_rejected' }));
		expect(text()).toContain('restarting cleanly from 0%');
		expect(button('Retry now')).toBeUndefined();
		await dc.receive(manifestFrame(2 * FILE_SIZE, 'fresh.bin'));
		expect(dc.log()).toContain('manifest_ready');
		expect(text()).not.toContain('Current: a.bin');
		expect(text()).not.toContain('50.0%');
		await dc.receive(chunkFrame(0));
		expect(text()).toContain('Current: fresh.bin');
		expect(document.querySelector('[role=progressbar]')?.getAttribute('aria-valuenow')).toBe('25');
	});
});

const offer = (lane_id: number, lane_incarnation = 1, attempt_id = 1, stage = 'auto') => ({
	type: 'rtc_offer', from_peer_id: HOST.hostPeerId, sdp: 'v=0', stage, attempt_id, lane_id, lane_incarnation
});
const candidate = (id: number, type = 'host') => ({
	candidate: `candidate:${id} 1 udp 2122260223 192.0.2.1 ${5000 + id} typ ${type}`, sdpMid: '0'
});
const ice = (id: number, lane_id: number, lane_incarnation = 1, attempt_id = 1) => ({
	type: 'rtc_ice_candidate', from_peer_id: HOST.hostPeerId, candidate: candidate(id),
	lane_id, lane_incarnation, attempt_id
});

describe('receiver ICE', () => {
	it('routes early and late candidates to the matching replacement of a lane', async () => {
		const { ws } = await receiving();
		await ws.receive(offer(1));
		const first = lastRoom();
		await ws.receive(ice(1, 1), ice(2, 1, 2), offer(1, 2));
		const replacement = lastRoom();
		await ws.receive(ice(3, 1), ice(4, 1, 2));
		expect(first.connectionState).toBe('closed');
		expect(first.candidates).toEqual([candidate(1)]);
		expect(replacement.candidates).toEqual([candidate(2), candidate(4)]);
		expect(ws.last('rtc_answer')).toMatchObject({ lane_id: 1, lane_incarnation: 2 });
	});

	it('keeps queued ICE for a later offer through a failed lane and accepts untagged ICE for the current one', async () => {
		const { ws } = await receiving();
		await ws.receive(ice(1, 1, 2), offer(1));
		const first = lastRoom();
		expect(first.candidates).toEqual([]);
		first.connectionState = 'failed';
		first.onconnectionstatechange!();
		await ws.receive(offer(1, 2), { ...ice(2, 1), lane_incarnation: undefined });
		expect(lastRoom().candidates).toEqual([candidate(1), candidate(2)]);
	});
});
