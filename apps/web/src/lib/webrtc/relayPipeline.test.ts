import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import {
	CHUNK_PAYLOAD_BYTES as chunk,
	FRAME_FILE_CHUNK,
	FRAME_WIRE_OVERHEAD_BYTES as overhead,
	RELAY_TCP_INIT_HIGH_WATER,
	RELAY_TCP_INIT_PACING_BPS
} from './protocolFrames';
import { HostFileSender, ReceiverFileSaver } from './transferEngine';

const pc = {
	connectionState: 'connected',
	getStats: async () => new Map<string, Record<string, unknown>>([
		['t', { type: 'transport', selectedCandidatePairId: 'p' }],
		['p', { id: 'p', type: 'candidate-pair', state: 'succeeded', currentRoundTripTime: 0.05,
			localCandidateId: 'l', remoteCandidateId: 'r' }],
		['l', { candidateType: 'relay', protocol: 'udp', relayProtocol: 'tls' }],
		['r', { candidateType: 'relay' }]
	])
} as unknown as RTCPeerConnection;

function channel(send: (wire: Uint8Array) => void, bufferedAmount = 0) {
	return Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount, send }) as RTCDataChannel;
}

type ChunkEvent = { lane: number; index: number; at: number };

async function relayTransfer(scenario: 'warm' | 'cold' | 'single-credit' | 'detach' | 'early' | 'pause' | 'cancel' | 'deferred-close' = 'warm') {
	vi.useFakeTimers();
	const sender = new HostFileSender();
	const tailBytes = 71;
	const payload = Uint8Array.from({ length: 6 * chunk + tailBytes }, (_, i) => i % 251);
	const output = new Uint8Array(payload.length);
	let written = 0;
	const saver = new ReceiverFileSaver({
		getFileHandle: async (_name: string, { create }: { create: boolean }) => create ? ({
			createWritable: async () => ({
				write: async (bytes: Uint8Array) => {
					output.set(bytes, written);
					written += bytes.length;
				},
				close: async () => {}
			})
		}) : Promise.reject(new DOMException('No such file', 'NotFoundError'))
	} as unknown as FileSystemDirectoryHandle);
	if (scenario === 'single-credit') {
		// Simulate one chunk of remaining credit after the initial negotiation.
		sender['negotiatedMaxCreditBytes'] = saver['initialCreditBytes'];
		sender['flowCreditBytes'] = chunk;
	}

	const starts: ChunkEvent[] = [];
	const sends: ChunkEvent[] = [];
	const pending = new Set<number>();
	let peak = 0;
	function session(lane: number): AsyncTransferSession {
		return {
			sasCode: '123456',
			sessionIdHex: '00'.repeat(16),
			deriveLane: async id => session(id),
			sealRekeyAndRatchet: async () => new Uint8Array(0),
			free: async () => {},
			getTxControlSeq: () => 0n,
			getTxDataSeq: () => 0n,
			async sealFrame(type, fileId, chunkIndex, flags, plaintext) {
				const index = Number(chunkIndex);
				if (type === FRAME_FILE_CHUNK) {
					expect(pending.has(lane)).toBe(false);
					expect(sender['lanes'].get(lane)?.reservedWireBytes).toBe(plaintext.length + overhead);
					pending.add(lane);
					peak = Math.max(peak, pending.size);
					starts.push({ lane, index, at: performance.now() });
					// Force chunk 1 to arrive first. Optionally lose the slower channel mid-seal.
					if (scenario === 'detach' && starts.length === 1) setTimeout(() => sender.detachLane(lane), 2);
					if (starts.length === 1 && scenario === 'pause') {
						setTimeout(() => sender.pause(), 2);
						setTimeout(() => sender.resume(), 25);
					}
					if (starts.length === 1 && scenario === 'cancel') setTimeout(() => sender.cancel(), 2);
					if (starts.length === 1 && scenario === 'deferred-close') setTimeout(() => sender.detachLane(2), 2);
					await new Promise(resolve => setTimeout(resolve, index === 0 ? 3 : 1));
					pending.delete(lane);
				}
				// Pass-through mock with a full-size wire reservation and short test-only header.
				const wire = new Uint8Array(overhead + plaintext.length);
				wire.set([type, fileId, index, flags, lane]);
				wire.set(plaintext, overhead);
				return wire;
			},
			async sealFrameBatch() {
				throw new Error('Multiple frames batched on one relay lane');
			},
			async openFrame(wire) {
				const [frame_type, file_id, chunk_index, flags] = wire;
				return { header: { frame_type, file_id, chunk_index, flags, seq: 0 }, plaintext: wire.subarray(overhead) };
			}
		};
	}

	const jobs: Promise<void>[] = [];
	const primary = session(0);
	const feedback = channel(wire => jobs.push(sender.handleReceiverControlFrame(primary, wire)));
	function outbound(lane: number, crypto: AsyncTransferSession, buffered = 0) {
		return channel(wire => {
			expect(wire[4]).toBe(lane);
			if (wire[0] === FRAME_FILE_CHUNK) sends.push({ lane, index: wire[2], at: performance.now() });
			jobs.push(saver.enqueueEncryptedFrame(
				pc, feedback, crypto, primary, wire, async () => {}, () => {}, () => {}, lane
			));
		}, buffered);
	}

	for (const id of [1, 2, 3, 4]) {
		const crypto = session(id);
		// L3 is paced out and L4 has room only for the tail plaintext, excluding framing.
		const buffered = id === 4 ? RELAY_TCP_INIT_HIGH_WATER - tailBytes : 0;
		sender.attachLane(id, pc, outbound(id, crypto, buffered), crypto);
		const lane = sender['lanes'].get(id)!;
		if (scenario !== 'cold') lane.lastAuthBytes = chunk;
		if (id === 2 && ['early', 'pause', 'cancel', 'deferred-close'].includes(scenario)) lane.nextSendAllowedAt = performance.now() + 4;
		if (id === 3) lane.nextSendAllowedAt = performance.now() + 1000;
	}

	const file = {
		stream: () => new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(payload);
				controller.close();
			}
		})
	} as File;
	const transfer = sender.sendFiles(pc, outbound(0, primary), primary,
		[{ fileId: 1, relativePath: 'relay.bin', file, size: payload.length, mimeType: '' }],
		() => {}, { dedicatedControlLane: true });
	await Promise.all([transfer, vi.advanceTimersByTimeAsync(500)]);
	await Promise.all(jobs);
	expect(pending.size).toBe(0);
	if (scenario === 'cancel') {
		expect(written).toBe(0);
		return { starts, sends, peak };
	}
	expect(written).toBe(payload.length);
	expect(output.every((byte, i) => byte === payload[i])).toBe(true);
	return { starts, sends, peak };
}

afterEach(() => vi.useRealTimers());

describe('dedicated TURN TCP/TLS relay pipeline', () => {
	it('overlaps only eligible lanes and reassembles out-of-order seals without breaking pacing', async () => {
		const { starts, sends, peak } = await relayTransfer();
		expect(peak).toBe(2);
		expect(starts.map(e => e.index)).toEqual([0, 1, 2, 3, 4, 5, 6]);
		expect(new Set(starts.map(e => e.lane))).toEqual(new Set([1, 2]));
		expect(sends.slice(0, 2).map(e => e.index)).toEqual([1, 0]);
		// The token bucket permits up to 4 ms of catch-up after a delayed send.
		const minDelay = (chunk + overhead) * 1000 / RELAY_TCP_INIT_PACING_BPS - 4;
		for (const lane of [1, 2]) {
			const laneSends = sends.filter(e => e.lane === lane);
			const laneStarts = starts.filter(e => e.lane === lane);
			expect(laneSends.map(e => e.index)).toEqual(laneStarts.map(e => e.index));
			for (let i = 1; i < laneStarts.length; i++) {
				expect(laneSends[i].at - laneSends[i - 1].at).toBeGreaterThanOrEqual(minDelay);
			}
		}
	});

	it('seals slightly ahead on a sibling while respecting its wire deadline', async () => {
		const { starts, sends, peak } = await relayTransfer('early');
		expect(peak).toBe(2);
		expect(starts[1].at).toBe(starts[0].at);
		expect(sends.find(e => e.lane === 2)!.at).toBeGreaterThanOrEqual(4);
		expect(sends[0].lane).toBe(1);
	});

	it('holds sealed frames during a pause and releases them on resume', async () => {
		const { sends } = await relayTransfer('pause');
		expect(sends[0].at).toBeGreaterThanOrEqual(25);
	});

	it('does not dispatch sealed or pending frames after cancellation', async () => {
		const { sends, peak } = await relayTransfer('cancel');
		expect(peak).toBe(2);
		expect(sends).toHaveLength(0);
	});

	it('recovers an already sealed frame if its lane closes before its pacing deadline', async () => {
		const { starts, sends } = await relayTransfer('deferred-close');
		expect(starts.filter(e => e.index === 1).map(e => e.lane)).toEqual([2, 1]);
		expect(sends.filter(e => e.index === 1).map(e => e.lane)).toEqual([1]);
	});

	it('waits for delivery evidence before overlapping seals on cold lanes', async () => {
		const { starts, sends } = await relayTransfer('cold');
		expect(sends[0].index).toBe(0);
		expect(starts[1].at).toBeGreaterThanOrEqual(sends[0].at);
	});

	it('waits for fresh receiver credit when only one chunk fits', async () => {
		const { starts, sends, peak } = await relayTransfer('single-credit');
		expect(peak).toBe(1);
		expect(starts[1].at).toBeGreaterThan(sends[0].at);
	});

	it('retries a chunk lost mid-seal once on its surviving sibling', async () => {
		const { starts, sends, peak } = await relayTransfer('detach');
		expect(peak).toBe(2);
		expect(starts.filter(e => e.index === 0).map(e => e.lane)).toEqual([starts[0].lane, starts[1].lane]);
		expect(new Set(sends.map(e => e.lane))).toEqual(new Set([starts[1].lane]));
		expect(sends.map(e => e.index).sort()).toEqual([0, 1, 2, 3, 4, 5, 6]);
	});
});
