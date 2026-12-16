import { describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { HostFileSender, ReceiverFileSaver } from './transferEngine';
import { CHUNK_PAYLOAD_BYTES, FRAME_CONTROL, DIRECT_COLD_PACING_BPS, type ConnectionDetails } from './protocolFrames';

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

	it('keeps small, fast, long, unmeasured and relayed transfers on legacy framing', async () => {
		const sender = await ready(payload);
		addLane(sender, 1, 65536);
		const choose = (route: ConnectionDetails, bytes = size) => sender['shouldUseDirectFrames'](route, bytes);
		expect(choose(direct)).toBe(true);
		expect(choose(direct, size - 1)).toBe(false);
		for (const rttMs of [null, 1, 15, 36, 120]) expect(choose({ ...direct, rttMs })).toBe(false);
		expect(choose({ ...direct, connectionType: 'Secure Relay' })).toBe(false);
		expect(choose({ ...direct, connectionType: 'Unknown' })).toBe(false);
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
