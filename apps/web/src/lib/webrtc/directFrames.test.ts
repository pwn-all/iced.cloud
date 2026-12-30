import { describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { ADAPTIVE_STRIPE_MIN_BYTES } from './adaptiveLanes';
import { HostFileSender, ReceiverFileSaver } from './transferEngine';
import { CHUNK_PAYLOAD_BYTES, FRAME_CONTROL, FRAME_FILE_CHUNK, DIRECT_COLD_PACING_BPS, type ConnectionDetails } from './protocolFrames';

const payload = 65_472;
const size = 8 * 1024 * 1024;
const direct: ConnectionDetails = {
	connectionType: 'Direct P2P', transportDetail: 'UDP', localRelayProtocol: null, rttMs: 20
};
const session = {
	openFrame: async (plaintext: Uint8Array) => ({ header: { frame_type: FRAME_CONTROL }, plaintext })
} as unknown as AsyncTransferSession;

async function ready(max?: number) {
	const sender = new HostFileSender();
	await sender.handleReceiverControlFrame(session, new TextEncoder().encode(JSON.stringify({
		type: 'manifest_ready', max_chunk_payload_bytes: max,
		initial_credit_bytes: 6 * 1024 * 1024, max_reorder_bytes: 4 * 1024 * 1024
	})));
	return sender;
}

function addLane(sender: HostFileSender, id: number, maxMessageSize?: number) {
	const pc = { sctp: { maxMessageSize }, getStats: async () => new Map() } as unknown as RTCPeerConnection;
	const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0 });
	sender.attachLane(id, pc, dc as RTCDataChannel, session);
}

describe('direct file frame negotiation', () => {
	it.each([undefined, 0, 65_536, 100_000])('requires an exact peer capability, got %s', async max => {
		const sender = await ready(max);
		addLane(sender, 1, 262144);
		expect(sender['shouldUseDirectFrames'](direct, size)).toBe(false);
	});

	it('keeps small, fast, unmeasured and relayed transfers on legacy framing', async () => {
		const sender = await ready(payload);
		addLane(sender, 1, 65536);
		const choose = (route: ConnectionDetails, bytes = size) => sender['shouldUseDirectFrames'](route, bytes);
		expect(choose(direct)).toBe(true);
		expect(choose(direct, size - 1)).toBe(false);
		for (const rttMs of [null, NaN, Infinity, 1, 15]) expect(choose({ ...direct, rttMs })).toBe(false);
		expect(choose({ ...direct, connectionType: 'Secure Relay' })).toBe(false);
		expect(choose({ ...direct, connectionType: 'Unknown' })).toBe(false);
	});

	it('uses them on the WebSocket relay even if nothing is known about a direct route', async () => {
		const unknown = { ...direct, connectionType: 'Connecting' as const, rttMs: null };
		const choose = async (max: number, bytes: number) => {
			const sender = await ready(max);
			sender.useRelayRoute();
			return sender['shouldUseDirectFrames'](unknown, bytes);
		};
		expect(await choose(payload, size)).toBe(true);
		expect(await choose(payload, ADAPTIVE_STRIPE_MIN_BYTES)).toBe(true);
		expect(await choose(payload, ADAPTIVE_STRIPE_MIN_BYTES - 1)).toBe(false);
		expect(await choose(0, size)).toBe(false);
	});

	it.each([16, 35, 36, 70, 90, 110, 200, 300, 380])('uses negotiated frames at %i ms', async rttMs => {
		const sender = await ready(payload);
		addLane(sender, 1, 65536);
		for (const connectionType of ['Direct P2P', 'Local network'] as const) {
			expect(sender['shouldUseDirectFrames']({ ...direct, connectionType, rttMs }, size)).toBe(true);
		}
	});

	it.each([[35, 12], [70, 16], [90, 18], [110, 21], [300, 24]])(
		'bounds in-flight data at %i ms and withdraws extra room on slow feedback', async (rttMs, limit) => {
			const sender = await ready(payload);
			addLane(sender, 1, 65536);
			sender['setPayloadBytes'](payload);
			const lane = sender['lanes'].get(1)!;
			lane.path = { details: { ...direct, rttMs }, pairId: 'path', discards: 0, remoteRelay: false };
			lane.rttMs = lane.minRttMs = rttMs;
			lane.recentAuthRateBps = 100 * 1024 * 1024;
			const window = () => sender['getLaneOutstandingLimit'](lane);
			expect(window()).toBe(4);
			lane.lastAuthBytes = payload;
			expect(window()).toBe(12);
			lane.ackP50Ms = rttMs + 30;
			expect(window()).toBe(limit);
			lane.ackP50Ms = 2 * rttMs + 36;
			expect(window()).toBe(12);
			lane.ackP50Ms = rttMs;
			lane.packetsDiscardedOnSend = 1;
			expect(window()).toBe(12);
			lane.packetsDiscardedOnSend = 0;
			sender['recoveryActive'] = true;
			expect(window()).toBe(12);
			expect(sender['negotiatedMaxReorderChunks']).toBe(64);
		}
	);

	it('bounds parallel direct windows by confirmed rate and releases the bound when lanes drain', async () => {
		const sender = await ready(payload);
		for (const id of [1, 2, 3]) addLane(sender, id, 65536);
		sender['setPayloadBytes'](payload);
		const lane = sender['lanes'].get(1)!;
		lane.path = { details: { ...direct, rttMs: 90 }, pairId: 'path', discards: 0, remoteRelay: false };
		lane.rttMs = lane.minRttMs = 90;
		lane.lastAuthBytes = payload;
		lane.ackP50Ms = 120;
		const limit = () => sender['getLaneOutstandingLimit'](lane);
		expect(limit()).toBe(4);
		lane.recentAuthRateBps = 3 * 1024 * 1024;
		expect(limit()).toBe(8);
		lane.ackP50Ms = 300;
		expect(limit()).toBe(6);
		lane.ackP50Ms = 120;
		sender['lanes'].get(3)!.draining = true;
		expect(limit()).toBe(17);
	});

	it('waits a full baseline RTT between probes and ignores queue-inflated samples', async () => {
		const sender = await ready(payload);
		addLane(sender, 1, 65536);
		sender['setPayloadBytes'](payload);
		const lane = sender['lanes'].get(1)!;
		lane.path = { details: { ...direct, rttMs: 110 }, pairId: 'path', discards: 0, remoteRelay: false };
		lane.rttMs = lane.minRttMs = 110;
		lane.ackP50Ms = 145;
		lane.pacingRateBps = DIRECT_COLD_PACING_BPS;
		// Whole numbers, not the real clock: with a fraction, start + 110 - start can be less than 110
		const start = (lane.probeAuthAt = lane.lastPacingAdjustAt = 1000);
		lane.lastAuthBytes = payload * 5;
		sender['probeDirectRate'](lane, start + 109);
		expect(lane.pacingRateBps).toBe(DIRECT_COLD_PACING_BPS);
		sender['probeDirectRate'](lane, start + 110);
		expect(lane.pacingRateBps).toBe(DIRECT_COLD_PACING_BPS * 1.65);
		lane.lastAuthBytes += payload * 8;
		lane.rttMs = 180;
		sender['probeDirectRate'](lane, start + 220);
		expect(lane.pacingRateBps).toBe(DIRECT_COLD_PACING_BPS * 1.65);
	});

	it.each([undefined, 16384, 65535])('checks every association including late lanes with max %s', async limit => {
		const sender = await ready(payload);
		addLane(sender, 1, 0);
		expect(sender['shouldUseDirectFrames'](direct, size)).toBe(true);
		addLane(sender, 2, limit);
		expect(sender['shouldUseDirectFrames'](direct, size)).toBe(false);
		sender['setPayloadBytes'](payload);
		addLane(sender, 3, limit);
		expect(sender['lanes'].has(3)).toBe(false);
	});

	it('preserves the mobile byte limit and bounds probes by measured ACK latency', async () => {
		const sender = await ready(payload);
		addLane(sender, 1, 65536);
		sender['setPayloadBytes'](payload);
		expect(sender['negotiatedMaxReorderChunks']).toBe(64);
		const lane = sender['lanes'].get(1)!;
		lane.path = { details: direct, pairId: 'selected', discards: 0, remoteRelay: false };
		lane.rttMs = lane.minRttMs = 20;
		lane.pacingRateBps = DIRECT_COLD_PACING_BPS;
		expect(sender['getLaneOutstandingLimit'](lane)).toBe(4);
		const probe = (ack: number) => {
			lane.ackP50Ms = ack;
			lane.lastAuthBytes += 6 * payload;
			sender['probeDirectRate'](lane, lane.probeAuthAt + 200);
		};
		probe(90);
		expect(lane.pacingRateBps).toBe(DIRECT_COLD_PACING_BPS);
		lane.recentAuthRateBps = 100 * 1024 * 1024;
		expect(sender['getLaneOutstandingLimit'](lane)).toBe(12);
		probe(55);
		expect(lane.pacingRateBps).toBe(DIRECT_COLD_PACING_BPS * 2);
	});

	function directReceiver(rttMs: number) {
		const saver = new ReceiverFileSaver(null);
		const entry = { file_id: 1, relative_path: 'file', size, mime_type: null, sha256_hex: null };
		saver['manifest'] = { protocol_version: 1, total_bytes: size, total_files: 1, entries: [entry] };
		saver['entryById'].set(1, entry);
		saver['cachedConn'] = { ...direct, rttMs };
		saver['lastStatsPoll'] = performance.now();
		const send = vi.fn();
		const dc = { readyState: 'open', send } as unknown as RTCDataChannel;
		const control = {
			getTxControlSeq: () => 0n,
			sealFrame: async (...args: unknown[]) => args[4]
		} as unknown as AsyncTransferSession;
		const receive = (index: number) => saver['handleOpenedFrame'](
			{} as RTCPeerConnection, dc, control,
			{ frame_type: FRAME_FILE_CHUNK, file_id: 1, seq: index, chunk_index: index, flags: 0 },
			new Uint8Array(payload), async () => {}, () => {}, () => {}, 1
		);
		const feedback = () => send.mock.calls.map(([data]) => JSON.parse(new TextDecoder().decode(data)));
		return { saver, send, receive, feedback };
	}

	it('SACKs two unique large frames behind a hole and grants credit only once', async () => {
		const { saver, receive, feedback } = directReceiver(90);
		try {
			await receive(1);
			await receive(1);
			expect(feedback()).toHaveLength(0);
			await receive(2);
			expect(feedback()).toMatchObject([{
				type: 'progress', bytes: 0, authenticated_total: 2 * payload, received_total: 0, sack_base: 0
			}]);
			await receive(0);
			expect(feedback()).toHaveLength(2);
			expect(feedback()[1]).toMatchObject({
				type: 'credit', bytes: 3 * payload, contiguous_chunk_index: 3, reorder_bytes: 0
			});
		} finally {
			await saver.abort();
		}
	});

	it.each([[20, 2], [90, 1], [300, 1]])(
		'returns startup credit after contiguous data at %i ms', async (rttMs, frames) => {
			const { saver, receive, send } = directReceiver(rttMs);
			try {
				for (let index = 0; index < frames; index++) {
					expect(send).not.toHaveBeenCalled();
					await receive(index);
				}
				expect(send).toHaveBeenCalledOnce();
				const grant = JSON.parse(new TextDecoder().decode(send.mock.calls[0][0]));
				expect(grant).toMatchObject({ type: 'credit', bytes: frames * payload });
				await receive(0);
				expect(send).toHaveBeenCalledOnce();
			} finally {
				await saver.abort();
			}
		}
	);

	it.each([CHUNK_PAYLOAD_BYTES, payload])('reports the partial file geometry on resume at %i bytes', async bytes => {
		const saver = new ReceiverFileSaver(null);
		vi.spyOn(saver, 'getResumeCheckpoint').mockResolvedValue({
			completedFileIds: [], currentFileId: 1, byteOffset: 2 * bytes, expectedChunkIndex: 2,
			prefixSha256Hex: 'ab'.repeat(32), transferredBytes: 2 * bytes, totalBytes: size
		});
		const dc = { readyState: 'open', send: vi.fn() } as unknown as RTCDataChannel;
		const sealFrame = vi.fn(async (...args: unknown[]) => args[4]);
		await saver.sendResumeRequest(dc, { sealFrame } as unknown as AsyncTransferSession);
		const request = JSON.parse(new TextDecoder().decode(sealFrame.mock.calls[0][4] as Uint8Array));
		expect(request.chunk_payload_bytes).toBe(bytes === payload ? payload : undefined);
		expect(request.expected_chunk_index).toBe(2);
	});
});
