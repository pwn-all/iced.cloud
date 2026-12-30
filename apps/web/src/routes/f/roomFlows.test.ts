import { describe, expect, it, vi } from 'vitest';
import { AdaptiveLaneController } from '@lib/webrtc/adaptiveLanes';
import {
	FRAME_CONTROL, FRAME_FILE_CHUNK, FRAME_FILE_COMPLETE, FRAME_MANIFEST, ReceiverFileSaver, setPendingHostRoom
} from '@lib/webrtc/transferEngine';
import {
	ADMISSION, FILE_SIZE, HOST, FakeChannel, FakePeerConnection, FakeSocket,
	alertText, atForm, authenticate, button, chunkFrame, click, confirmed, connect, control, crypto,
	encodeFrame, engine, fetchMock, handshake, hello, interrupted, join, joined, json, lastRoom, lastSocket,
	leaveRoom, manifestFrame, open, openHost, overRelay, receiving, reloadHost, sending, settle, submitPin,
	submitResume, text
} from './roomHelpers';

const encodeQr = vi.hoisted(() => vi.fn(async (_url: string) => '<svg/>'));
vi.mock('qrcode', () => ({ default: { toString: encodeQr } }));

describe('save folder', () => {
	it('explains a denied write permission and joins after a writable choice', async () => {
		const queryPermission = vi.fn().mockResolvedValueOnce('denied').mockResolvedValueOnce('granted');
		const picker = vi.fn().mockResolvedValue({ name: 'Inbox', queryPermission });
		vi.stubGlobal('showDirectoryPicker', picker);
		fetchMock.mockResolvedValueOnce(json(ADMISSION));
		await open();
		await submitPin();
		expect(picker).toHaveBeenCalledWith({ mode: 'readwrite' });
		expect(queryPermission).toHaveBeenCalledWith({ mode: 'readwrite' });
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
			{ type: 'host_auth_outcome', peer_id: 'p1', authenticated: false }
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
		fetchMock.mockImplementation(async () => json({ error: { code, message } }, status));
		await open();
		await submitPin();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(text()).toContain(title);
		expect(text()).toContain(explanation);
		expect(atForm()).toBe(false);
		// Once while the PIN was typed and once for the join.
		expect(fetchMock).toHaveBeenCalledTimes(2);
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
		fetchMock.mockRejectedValueOnce(new TypeError('Network changed')).mockRejectedValueOnce(new TypeError('Network changed'))
			.mockResolvedValueOnce(json(ADMISSION));
		await open();
		await submitPin();
		await vi.advanceTimersByTimeAsync(499);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		await vi.advanceTimersByTimeAsync(1);
		const ws = await handshake();
		expect(fetchMock).toHaveBeenCalledTimes(3);
		expect(ws.last('auth_peer')).toMatchObject({ admission_token: ADMISSION.admission_token });
	});

	it('gives up after two network failures and offers a manual retry', async () => {
		fetchMock.mockRejectedValue(new TypeError());
		await open();
		await submitPin();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(fetchMock).toHaveBeenCalledTimes(3);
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
	it('keeps the active primary when the outbox delivers an earlier offer late', async () => {
		const ws = await join();
		const dc = await connect(ws, 2);
		const primary = lastRoom();
		await ws.receive(offer(0), offer(0, 1, 2));
		expect(lastRoom()).toBe(primary);
		expect(dc.readyState).toBe('open');
		expect(ws.sent.filter((m) => m.type === 'rtc_answer')).toHaveLength(1);
	});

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

	it('keeps queued ICE for a later offer through a failed lane', async () => {
		const { ws } = await receiving();
		await ws.receive(ice(1, 1, 2), offer(1));
		const first = lastRoom();
		expect(first.candidates).toEqual([]);
		first.connectionState = 'failed';
		first.onconnectionstatechange!();
		await ws.receive(offer(1, 2));
		expect(lastRoom().candidates).toEqual([candidate(1)]);
	});

	it('buffers only the first 256 candidates for the selected attempt and accepts live ICE after the offer', async () => {
		const ws = await join();
		const early = Array.from({ length: 257 }, (_, i) => ice(i, 0, 1, 2));
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, ice(400, 0), ...early, offer(0, 1, 2));
		const pc = lastRoom();
		await ws.receive(ice(401, 0), ice(402, 0, 1, 2));
		expect(pc.candidates).toEqual([...early.slice(0, 256).map((m) => m.candidate), candidate(402)]);
	});

	it('bounds queued lane ICE independently of the primary and ignores other attempts', async () => {
		const { ws } = await receiving();
		const primary = lastRoom();
		const early = Array.from({ length: 129 }, (_, i) => ice(i, 1));
		const answers = () => ws.sent.filter((m) => m.type === 'rtc_answer' && m.lane_id === 1);
		await ws.receive(offer(1, 1, 2), ice(400, 1, 1, 2));
		expect(answers()).toEqual([]);
		await ws.receive(...early, offer(1));
		expect(answers()).toMatchObject([{ attempt_id: 1, lane_id: 1, lane_incarnation: 1, to_peer_id: HOST.hostPeerId }]);
		expect(lastRoom().candidates).toEqual(early.slice(0, 128).map((m) => m.candidate));
		expect(primary.candidates).toEqual([]);
	});

	it('signals just the first TCP relay candidate on each connection, with its own lane and attempt', async () => {
		const ws = await join();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer(0, 1, 2, 'turn_tls'));
		expect(text()).toContain('connecting via encrypted STUN/TURN relay');
		emitIce(lastRoom(), 1, 'relay');
		emitIce(lastRoom(), 2, 'relay');
		await ws.receive(offer(1, 3, 2, 'turn_tls'));
		emitIce(lastRoom(), 3, 'relay');
		emitIce(lastRoom(), 4, 'relay');
		const common = { type: 'rtc_ice_candidate', to_peer_id: HOST.hostPeerId, attempt_id: 2 };
		expect(ws.sent.filter((m) => m.type === common.type)).toEqual([
			{ ...common, lane_id: 0, candidate: candidate(1, 'relay') },
			{ ...common, lane_id: 1, lane_incarnation: 3, candidate: candidate(3, 'relay') }
		]);
	});

	it('returns to the form when even the final TURN connection fails', async () => {
		const ws = await join();
		await ws.receive({ type: 'peer_approved', peer_id: 'me' }, offer(0, 1, 2, 'turn_tls'));
		const pc = lastRoom();
		pc.iceConnectionState = 'failed';
		pc.oniceconnectionstatechange!();
		await settle();
		expect(atForm()).toBe(true);
		expect(alertText()).toContain('Unable to connect via LAN, Direct P2P, or STUN/TURN relay');
		expect(pc.connectionState).toBe('closed');
	});
});

function emitIce(pc: FakePeerConnection, id: number, type: string) {
	const value = candidate(id, type);
	pc.onicecandidate!({ candidate: { ...value, toJSON: () => value } });
}

function acceptChannel(pc: FakePeerConnection, label: string) {
	const channel = new FakeChannel(label);
	pc.ondatachannel!({ channel });
	if (channel.readyState === 'connecting') channel.open();
	return channel;
}

async function pairRelay(dc: FakeChannel, incarnation: number) {
	const ticket = incarnation.toString(16).padStart(64, '0');
	await dc.receive(control({ type: 'relay_offer', lane: 1, incarnation, ticket }));
	const relay = FakeSocket.relays.at(-1)!;
	relay.open();
	expect(relay.sent).toEqual([{ role: 'peer', ticket }]);
	await relay.receive({ paired: true });
	return relay;
}

describe('receiver bulk lanes', () => {
	const complete = () => encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), 1);
	const invalid = () => encodeFrame(FRAME_FILE_CHUNK, new Uint8Array(4), 9, 0);

	it('refuses duplicate channels but acknowledges a late final chunk on the original lane', async () => {
		const { ws, dc } = await receiving();
		expect(acceptChannel(lastRoom(), dc.label).readyState).toBe('closed');
		await ws.receive(offer(1));
		const pc = lastRoom();
		const lane = acceptChannel(pc, 'iced-pq-lane-1');
		expect(acceptChannel(pc, lane.label).readyState).toBe('closed');
		await dc.receive(complete());
		expect(dc.log()).not.toContain('transfer_complete_ack');
		await lane.receive(chunkFrame(1, true));
		expect(dc.log()).toContain('transfer_complete_ack');
		expect(text()).toContain('Files 1/1');
		expect(pc.connectionState).toBe('closed');
	});

	it('finishes over a replacement relay and ignores frames from the displaced WebRTC and relay lanes', async () => {
		const { ws, dc } = await receiving();
		await ws.receive(offer(1));
		const pc = lastRoom();
		const lane = acceptChannel(pc, 'iced-pq-lane-1');
		const first = await pairRelay(dc, 2);
		expect(pc.connectionState).toBe('closed');
		const second = await pairRelay(dc, 3);
		expect(first.readyState).toBe(FakeSocket.CLOSED);
		await lane.receive(invalid());
		overRelay(first, invalid());
		await dc.receive(complete());
		expect(dc.log()).not.toContain('transfer_complete_ack');
		overRelay(second, chunkFrame(1, true));
		await settle();
		expect(dc.log()).toContain('transfer_complete_ack');
		expect(text()).toContain('Files 1/1');
		expect(second.readyState).toBe(FakeSocket.CLOSED);
	});

	it.each(['WebRTC', 'relay'])('aborts on an unknown file on the active %s lane', async (transport) => {
		const { ws, dc } = await receiving();
		if (transport === 'relay') {
			overRelay(await pairRelay(dc, 1), invalid());
			await settle();
		} else {
			await ws.receive(offer(1));
			await acceptChannel(lastRoom(), 'iced-pq-lane-1').receive(invalid());
		}
		expect(alertText()).toContain('Unknown file_id 9');
		expect(atForm()).toBe(true);
		expect(dc.readyState).toBe('closed');
		expect(dc.log()).not.toContain('transfer_complete_ack');
	});

	it('keeps the primary usable as individual bulk channels close', async () => {
		const { ws, dc } = await receiving();
		const relay = await pairRelay(dc, 1);
		relay.close();
		await settle();
		await ws.receive(offer(1, 2));
		const pc = lastRoom();
		acceptChannel(pc, 'iced-pq-lane-1').close();
		await settle();
		expect(pc.connectionState).toBe('closed');
		await dc.receive(chunkFrame(1, true), complete());
		expect(dc.log()).toContain('transfer_complete_ack');
		expect(text()).toContain('Files 1/1');
	});
});

const turn = { urls: 'turns:turn.example?transport=tcp', username: 'u', credential: 'c' };
async function hostBulk() {
	const ws = await openHost({
		hostedRelay: false, iceServers: [turn], files: [{ ...HOST.files[0], size: 64 * 1024 * 1024 }]
	});
	await authenticate(ws);
	await click('Send files');
	return { ws, primary: lastRoom() };
}

function hostLane(id: number) {
	const label = `iced-pq-lane-${id}`;
	const pc = FakePeerConnection.all.findLast((pc) => pc.channels.some((dc) => dc.label === label))!;
	return { pc, dc: pc.channels.find((dc) => dc.label === label)! };
}

describe('host signaling', () => {
	it('explains why the host cancelled when a receiver sends invalid control JSON', async () => {
		const { dc } = await sending();
		await dc.receive(encodeFrame(FRAME_CONTROL, new TextEncoder().encode('{')));
		expect(dc.readyState).toBe('closed');
		expect(alertText()).toMatch(/JSON/i);
		expect(text()).toContain('stop=control_error');
	});

	it('rejects stale answers and candidates and drains the right ICE queue for each answer', async () => {
		const { ws, primary } = await hostBulk();
		const { pc } = hostLane(1);
		const answer = { type: 'rtc_answer', from_peer_id: 'p1', sdp: 'v=0', attempt_id: 1, lane_id: 1, lane_incarnation: 1 };
		const early = Array.from({ length: 129 }, (_, i) => ({ ...ice(i, 1), from_peer_id: 'p1' }));
		await ws.receive(
			{ ...early[0], lane_incarnation: 2 }, { ...early[0], attempt_id: 2 },
			{ ...early[0], lane_id: 0, candidate: candidate(400) }, ...early,
			{ ...answer, attempt_id: 2 }, { ...answer, lane_incarnation: 2 }
		);
		expect(pc.remoteDescription).toBeNull();
		expect(pc.candidates).toEqual([]);
		await ws.receive(answer);
		expect(pc.remoteDescription).toEqual({ type: 'answer', sdp: 'v=0' });
		expect(pc.candidates).toEqual(early.slice(0, 128).map((m) => m.candidate));
		expect(primary.candidates).toEqual([]);
		await ws.receive({ ...answer, lane_id: 0 }, { ...early[0], candidate: candidate(401) });
		expect(primary.candidates).toEqual([candidate(400)]);
		expect(pc.candidates.at(-1)).toEqual(candidate(401));
	});

	it('allows LAN 1.8 seconds after gathering ends empty and sends only one relay candidate per TCP lane', async () => {
		const { ws, primary } = await hostBulk();
		primary.iceGatheringState = 'complete';
		primary.onicegatheringstatechange!();
		await vi.advanceTimersByTimeAsync(1_799);
		expect(lastRoom()).toBe(primary);
		await vi.advanceTimersByTimeAsync(1);
		const next = lastRoom();
		const { pc } = hostLane(1);
		expect(primary.connectionState).toBe('closed');
		expect(ws.last('rtc_offer')).toMatchObject({ stage: 'turn_tls', attempt_id: 2, lane_id: 1, lane_incarnation: 2 });
		emitIce(next, 1, 'relay');
		emitIce(next, 2, 'relay');
		emitIce(pc, 3, 'relay');
		emitIce(pc, 4, 'relay');
		const common = { type: 'rtc_ice_candidate', to_peer_id: 'p1', attempt_id: 2 };
		expect(ws.sent.filter((m) => m.type === common.type)).toEqual([
			{ ...common, lane_id: 0, candidate: candidate(1, 'relay') },
			{ ...common, lane_id: 1, lane_incarnation: 2, candidate: candidate(3, 'relay') }
		]);
	});

	it('ignores normal TURN challenges but falls back 4.5 seconds after two gathering errors', async () => {
		const { ws, primary } = await hostBulk();
		const fail = (errorCode: number) => primary.dispatchEvent(Object.assign(new Event('icecandidateerror'), { errorCode }));
		fail(401);
		fail(438);
		fail(701);
		await vi.advanceTimersByTimeAsync(1_000);
		fail(701);
		await vi.advanceTimersByTimeAsync(4_499);
		expect(lastRoom()).toBe(primary);
		await vi.advanceTimersByTimeAsync(1);
		expect(ws.last('rtc_offer')).toMatchObject({ stage: 'turn_tls', attempt_id: 2 });
	});
});

describe('host lane scaling', () => {
	async function openLanes() {
		const { ws, primary } = await hostBulk();
		primary.main.open();
		await settle();
		const first = hostLane(1);
		const second = hostLane(2);
		first.dc.open();
		second.dc.open();
		await settle();
		return { ws, primary, first, second };
	}

	it.each(['empties', 'stays blocked'])('drains only the selected lane when its buffer %s', async (state) => {
		const { primary, first, second } = await openLanes();
		second.dc.bufferedAmount = 4096;
		// Supply the controller decision. The real sender and browser buffers determine when the page closes L2.
		vi.spyOn(AdaptiveLaneController.prototype, 'step')
			.mockReturnValueOnce({ type: 'scale_down', laneId: 2, targetLanes: 1, reason: 'congestion' });
		await vi.advanceTimersByTimeAsync(500);
		if (state === 'empties') {
			await vi.advanceTimersByTimeAsync(300);
			expect(second.dc.readyState).toBe('open');
			second.dc.bufferedAmount = 0;
			await vi.advanceTimersByTimeAsync(150);
		} else {
			await vi.advanceTimersByTimeAsync(4_999);
			expect(second.dc.readyState).toBe('open');
			await vi.advanceTimersByTimeAsync(150);
		}
		expect(second.dc.readyState).toBe('closed');
		expect(second.pc.connectionState).toBe('closed');
		expect(first.dc.readyState).toBe('open');
		expect(primary.main.readyState).toBe('open');
	});

	it.each(['connection', 'channel'])('offers an extra lane and isolates its %s failure', async (failure) => {
		const { ws, primary, first, second } = await openLanes();
		vi.spyOn(AdaptiveLaneController.prototype, 'step')
			.mockReturnValueOnce({ type: 'scale_up', laneId: 3, targetLanes: 3, reason: 'demand' });
		await vi.advanceTimersByTimeAsync(500);
		expect(ws.last('rtc_offer')).toMatchObject({ to_peer_id: 'p1', attempt_id: 1, lane_id: 3, lane_incarnation: 1 });
		const { pc, dc } = hostLane(3);
		if (failure === 'connection') {
			pc.connectionState = 'failed';
			pc.onconnectionstatechange!();
		} else dc.onerror!();
		await settle();
		expect(pc.connectionState).toBe('closed');
		expect(dc.readyState).toBe('closed');
		expect(first.dc.readyState).toBe('open');
		expect(second.dc.readyState).toBe('open');
		expect(primary.main.readyState).toBe('open');
	});
});

async function copyDiagnostics() {
	const details = document.querySelector('details')!;
	if (!details.open) details.querySelector('summary')!.click();
	expect(details.open).toBe(true);
	await click('Copy diagnostics');
}

function clipboard() {
	const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
	vi.stubGlobal('navigator', { userAgent: 'Firefox', clipboard: { writeText } });
	return writeText;
}

describe('clipboard permissions', () => {
	it('provides a manual copy of the link even after a receiver joined and clears the error on retry', async () => {
		const writeText = clipboard().mockRejectedValueOnce(new DOMException('Denied', 'NotAllowedError'));
		const ws = await openHost();
		await ws.receive(joined('p1'));
		await click('Copy Link');
		expect(alertText()).toContain('Clipboard access denied');
		expect(alertText()).toContain(HOST.shareUrl);
		await click('Copy Link');
		expect(writeText).toHaveBeenLastCalledWith(HOST.shareUrl);
		expect(alertText()).toBe('');
		expect(button('Copied')).toBeDefined();
	});

	it('keeps diagnostics available to copy manually when clipboard access fails', async () => {
		const writeText = clipboard().mockRejectedValueOnce(new DOMException('Denied', 'NotAllowedError'));
		const { dc } = await receiving();
		await copyDiagnostics();
		expect(text()).toContain('Clipboard access denied');
		expect(text()).toContain('[RECEIVER]');
		expect(button('Copied diagnostics')).toBeUndefined();
		await copyDiagnostics();
		expect(writeText).toHaveBeenCalledTimes(2);
		expect(text()).not.toContain('Clipboard access denied');
		expect(button('Copied diagnostics')).toBeDefined();
		expect(dc.readyState).toBe('open');
	});

	it('shows manual instructions next to the host report when there is no clipboard API', async () => {
		vi.stubGlobal('navigator', { userAgent: 'Firefox' });
		await sending();
		await copyDiagnostics();
		expect(document.querySelector('details [role=alert]')?.textContent).toContain('copy the diagnostics above manually');
		expect(button('Copied diagnostics')).toBeUndefined();
	});
});

it('copies and encodes the rotated invitation without the PIN and lets the host dismiss the QR', async () => {
	HTMLDialogElement.prototype.showModal ??= () => {};
	const writeText = clipboard();
	const url = 'https://one.example/f#hijkmnp';
	await openHost();
	fetchMock.mockResolvedValueOnce(json({ new_room_id: 'hijkmnp', new_share_url: url }));
	await click('Rotate');
	await click('Copy Link');
	expect(writeText.mock.calls).toEqual([[url]]);
	expect(button('Copied')).toBeDefined();
	await vi.advanceTimersByTimeAsync(2_000);
	expect(button('Copy Link')).toBeDefined();

	await click('QR');
	const dialog = document.querySelector('dialog')!;
	await vi.waitFor(() => expect(dialog.querySelector('img')?.src).toContain('data:image/svg+xml'));
	expect(encodeQr.mock.calls).toEqual([[url, expect.anything()]]);
	expect(dialog.getAttribute('aria-label')).toBe('File Room #hijkmnp');
	expect(dialog.querySelector('code')?.textContent).toBe(url);
	dialog.querySelector<HTMLButtonElement>('[aria-label="Close QR dialog"]')!.click();
	await settle();
	expect(document.querySelector('dialog')).toBeNull();
});

describe('transfer diagnostics', () => {
	it('copies the host report with candidate counts and clears the confirmation after 1.5 seconds', async () => {
		const writeText = clipboard();
		const { ws } = await sending();
		emitIce(lastRoom(), 1, 'host');
		await ws.receive({ ...ice(2, 0), from_peer_id: 'p1', candidate: candidate(2, 'srflx') });
		await copyDiagnostics();
		const [report] = writeText.mock.calls[0];
		expect(report).toContain('[HOST] peer=Firefox/Linux');
		expect(report).toContain('host=1/0 · mDNS=0/0 · srflx=0/1');
		expect(report).not.toContain('192.0.2.1');
		expect(report).toBe(document.querySelector('details pre')?.textContent);
		await vi.advanceTimersByTimeAsync(1_499);
		expect(button('Copied diagnostics')).toBeDefined();
		await vi.advanceTimersByTimeAsync(1);
		expect(button('Copy diagnostics')).toBeDefined();
	});

	it('copies receiver errors and the LAN result without signaling the probe candidate', async () => {
		const writeText = clipboard();
		const ws = await join();
		const probe = FakePeerConnection.all.find((pc) => pc.channels.some((c) => c.label === 'iced-lan-prewarm'))!;
		emitIce(probe, 1, 'host');
		await settle();
		expect(probe.connectionState).toBe('closed');
		expect(ws.types()).not.toContain('rtc_ice_candidate');
		const dc = await connect(ws);
		const pc = lastRoom();
		pc.dispatchEvent(Object.assign(new Event('icecandidateerror'), { errorCode: 701 }));
		await ws.receive({ ...ice(2, 0), candidate: candidate(2, 'relay') });
		await dc.receive(manifestFrame(), chunkFrame(0));
		await copyDiagnostics();
		const [report] = writeText.mock.calls[0];
		expect(report).toContain('[RECEIVER]');
		expect(report).toContain('relay=0/1 · err=1(701) · lanProbe=host-candidate');
		expect(report).toContain('50.0%');
		expect(report).toBe(document.querySelector('details pre')?.textContent);
	});

	it('skips local gathering on permission denial but still accepts a transfer', async () => {
		const query = vi.fn().mockResolvedValue({ state: 'denied' });
		vi.stubGlobal('navigator', { permissions: { query }, userAgent: 'Firefox' });
		const ws = await join();
		expect(query).toHaveBeenCalledWith({ name: 'local-network' });
		expect(FakePeerConnection.all).toHaveLength(0);
		const dc = await connect(ws);
		await dc.receive(manifestFrame(), chunkFrame(0));
		expect(text()).toContain('lanProbe=permission-denied');
		expect(text()).toContain('Current: a.bin');
	});
});

it('counts both renamed files, names the first collision and leaves the existing file intact', async () => {
	const created: string[] = [];
	const writes: number[] = [];
	const folder = {
		name: 'Inbox',
		getFileHandle: async (name: string, opts: { create: boolean }) => {
			if (!opts.create) {
				if (name === 'notes.txt') return {};
				throw new DOMException('No such file', 'NotFoundError');
			}
			created.push(name);
			return {
				createWritable: async () => ({
					write: async (bytes: Uint8Array) => { writes.push(...bytes); }, close: async () => {}
				})
			};
		}
	};
	vi.stubGlobal('showDirectoryPicker', async () => folder);
	const dc = await connect(await join());
	const entries = ['notes.txt', 'why?.txt'].map((relative_path, index) => ({
		file_id: index + 1, relative_path, size: 1, mime_type: null, sha256_hex: null
	}));
	await dc.receive(encodeFrame(FRAME_MANIFEST, new TextEncoder().encode(JSON.stringify({
		protocol_version: 1, total_files: 2, total_bytes: 2, entries
	}))));
	for (const { file_id } of entries) {
		await dc.receive(encodeFrame(FRAME_FILE_CHUNK, Uint8Array.of(file_id), file_id),
			encodeFrame(FRAME_FILE_COMPLETE, new Uint8Array(), file_id));
	}
	expect(dc.log()).toContain('transfer_complete_ack');
	expect(created).toEqual([expect.stringMatching(/^iced_\d+_notes\.txt$/), 'why_.txt']);
	expect(writes).toEqual([1, 2]);
	expect(text()).toContain('2 files have another name in your folder');
	expect(text()).toContain(`"notes.txt" is saved as "${created[0]}"`);
	expect(text()).not.toContain('Check your browser');
});
