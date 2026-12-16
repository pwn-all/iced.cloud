import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { encodeReceivedBitmap } from './protocolFrames';
import { FRAME_CONTROL, FRAME_FILE_CHUNK, HostFileSender } from './transferEngine';

const pc = { connectionState: 'connected', getStats: async () => new Map() } as unknown as RTCPeerConnection;
const session = {
	getTxDataSeq: () => 0n,
	getTxControlSeq: () => 0n,
	sealFrame: async (type: number) => Uint8Array.of(type),
	openFrame: async (plaintext: Uint8Array) => ({ header: { frame_type: FRAME_CONTROL }, plaintext })
} as unknown as AsyncTransferSession;

function channel() {
	return Object.assign(new EventTarget(), {
		readyState: 'open',
		bufferedAmount: 0,
		send: vi.fn<(wire: Uint8Array) => void>()
	});
}

function feedback(sender: HostFileSender, message: object) {
	return sender.handleReceiverControlFrame(session, new TextEncoder().encode(JSON.stringify(message)));
}

function missingChunk(laneId: number) {
	return {
		key: '1:0', fileId: 1, chunkIndex: 0, bytes: Uint8Array.of(1), isFinal: true,
		firstSentAt: performance.now(), lastSentAt: performance.now(), lastLaneId: laneId, attempts: 1
	};
}

describe('sender delivery watchdog', () => {
	beforeEach(() => { vi.useFakeTimers(); });
	afterEach(() => { vi.useRealTimers(); });

	it.each(['timeout', 'cancel', 'pause'])('interrupts a pending file read on %s', async (mode) => {
		const sender = new HostFileSender();
		const dc = channel();
		await feedback(sender, { type: 'manifest_ready' });
		const cancel = vi.fn();
		const file = {
			stream: () => new ReadableStream<Uint8Array>({ cancel })
		} as File;
		const transfer = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session,
			[{ fileId: 1, relativePath: 'test', file, size: 1, mimeType: '' }], () => {});
		const check = mode === 'cancel'
			? expect(transfer).resolves.toBeUndefined()
			: expect(transfer).rejects.toThrow(/file read stalled/i);
		await vi.advanceTimersByTimeAsync(1000);
		if (mode === 'cancel') sender.cancel();
		else {
			if (mode === 'pause') {
				sender.pause();
				await vi.advanceTimersByTimeAsync(60_000);
				expect(cancel).not.toHaveBeenCalled();
				sender.resume();
			}
			await vi.advanceTimersByTimeAsync(45_250);
		}
		await check;
		expect(cancel).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each(['scheduler', 'EOF flush'])('bounds the %s when retries never reach the receiver', async (phase) => {
		const sender = new HostFileSender();
		const dc = channel();
		const missing = missingChunk(0);
		await feedback(sender, { type: 'manifest_ready' });
		const file = {
			stream: () => new ReadableStream<Uint8Array>({
				start(controller) {
					controller.enqueue(Uint8Array.of(1));
					controller.close();
				}
			})
		} as File;

		if (phase === 'scheduler') {
			sender['flowCreditBytes'] = 0;
			sender['outstandingChunks'].set(missing.key, missing);
			// Retries can still go out while the next new chunk waits for credit.
			setInterval(() => sender['queueRetryChunk'](missing), 5_000);
		} else {
			dc.send.mockImplementation(([type]) => {
				if (type !== FRAME_FILE_CHUNK) return;
				sender['outstandingChunks'].set(missing.key, missing);
				sender['queueRetryChunk'](missing);
				dc.bufferedAmount = 8 * 1024 * 1024;
			});
		}

		const pending = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session,
			[{ fileId: 1, relativePath: 'test', file, size: 1, mimeType: '' }], () => {});
		const check = expect(pending).rejects.toThrow(/stalled/);
		await vi.advanceTimersByTimeAsync(45_100);
		await check;
		const sent = dc.send.mock.calls.filter(([[type]]) => type === FRAME_FILE_CHUNK);
		if (phase === 'scheduler') expect(sent.length).toBeGreaterThan(1);
		else expect(sent).toHaveLength(1);
	});

	it('keeps the same deadline through the final ACK despite draining buffers and repeated feedback', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		dc.bufferedAmount = 1024;
		sender.attachLane(1, pc, dc as unknown as RTCDataChannel, session);
		await feedback(sender, { type: 'manifest_ready' });
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await vi.advanceTimersByTimeAsync(30_000);
		const pending = sender['waitForTransferAck'](dc as unknown as RTCDataChannel, 1, 1);
		const check = expect(pending).rejects.toThrow(/no progress/);
		await vi.advanceTimersByTimeAsync(10_000);
		dc.bufferedAmount = 0;
		await feedback(sender, { type: 'credit', bytes: 1, authenticated_total: 0, received_total: 0 });
		await feedback(sender, { type: 'manifest_ready' });
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await vi.advanceTimersByTimeAsync(5_000);
		await check;
		expect(vi.getTimerCount()).toBe(0);
	});

	it('allows slow authentication and contiguous delivery, then times out at EOF if both stop', async () => {
		const sender = new HostFileSender();
		const dc = channel() as unknown as RTCDataChannel;
		const pending = sender['waitForFileCompleteAck'](dc, 1, 65536, 32768);
		const check = expect(pending).rejects.toThrow(/file confirmation/);
		await vi.advanceTimersByTimeAsync(40_000);
		await feedback(sender, { type: 'progress', authenticated_total: 1, received_total: 0 });
		await vi.advanceTimersByTimeAsync(40_000);
		await feedback(sender, { type: 'progress', authenticated_total: 1, received_total: 1 });
		await vi.advanceTimersByTimeAsync(44_999);
		expect(sender['fileAckWaiters'].has(1)).toBe(true);
		await vi.advanceTimersByTimeAsync(1);
		await check;
		expect(sender['fileAckWaiters'].size).toBe(0);
	});

	it('suspends the final ACK deadline during pause and restarts it on resume', async () => {
		const sender = new HostFileSender();
		const pending = sender['waitForTransferAck'](channel() as unknown as RTCDataChannel, 1, 1);
		sender.pause();
		await vi.advanceTimersByTimeAsync(60_000);
		sender.resume();
		await vi.advanceTimersByTimeAsync(44_000);
		await feedback(sender, { type: 'transfer_complete_ack', files: 1, bytes: 1 });
		await expect(pending).resolves.toBeUndefined();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('allows a fresh manifest wait on an older page and bounds control backpressure at EOF', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		sender.attachLane(1, pc, dc as unknown as RTCDataChannel, session);
		const lane = sender['lanes'].get(1)!;
		sender['lanes'].set(0, lane);
		await vi.advanceTimersByTimeAsync(60_000);
		dc.bufferedAmount = 1024;
		const startup = sender['waitForLaneBackpressure'](lane, 512, 256);
		await vi.advanceTimersByTimeAsync(100);
		dc.bufferedAmount = 0;
		await vi.advanceTimersByTimeAsync(100);
		await startup;

		await feedback(sender, { type: 'manifest_ready' });
		sender['currentSendingFileId'] = 1;
		await vi.advanceTimersByTimeAsync(44_000);
		dc.bufferedAmount = 1024;
		const check = expect(sender['waitForLaneBackpressure'](lane, 512, 256)).rejects.toThrow(/stalled/);
		await vi.advanceTimersByTimeAsync(1_000);
		await check;
	});

	it('keeps a slow pressure-blocked lane, then evacuates its missing chunk after delivery stops', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		sender.attachLane(1, pc, dc as unknown as RTCDataChannel, session);
		const lane = sender['lanes'].get(1)!;
		lane.lastSentAt = performance.now();
		dc.bufferedAmount = lane.highWater;
		const missing = missingChunk(1);
		sender['outstandingChunks'].set(missing.key, missing);
		const evaluate = () => sender['evaluateLaneHealthAndRecovery'](performance.now(), 1, 0, false);
		for (let i = 1; i <= 12; i++) {
			await vi.advanceTimersByTimeAsync(1_000);
			await feedback(sender, { type: 'progress', lane_auth_bytes: { 1: i * 8192 } });
			evaluate();
			expect(lane.health).toBe('healthy');
		}
		expect(sender['retryChunks']).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(8_000);
		evaluate();
		expect(lane.health).toBe('quarantined');
		expect(sender['retryChunks']).toHaveLength(1);
	});

	it('rescues an old gap without quarantining a lane between slow deliveries', async () => {
		const sender = new HostFileSender();
		sender.attachLane(1, pc, channel() as unknown as RTCDataChannel, session);
		sender.attachLane(2, pc, channel() as unknown as RTCDataChannel, session);
		const lane = sender['lanes'].get(1)!;
		const missing = missingChunk(1);
		sender['outstandingChunks'].set(missing.key, missing);
		await vi.advanceTimersByTimeAsync(3_000);
		await feedback(sender, { type: 'progress', lane_auth_bytes: { 1: 8192 } });
		await vi.advanceTimersByTimeAsync(2_000);
		await feedback(sender, { type: 'progress', lane_auth_bytes: { 2: 65536 } });
		sender['evaluateLaneHealthAndRecovery'](performance.now(), 1, 0, false);
		expect(sender['retryChunks']).toHaveLength(1);
		expect(lane.health).toBe('suspect');
		await feedback(sender, { type: 'progress', lane_auth_bytes: { 1: 16384 } });
		expect(lane.health).toBe('healthy');
	});
});

describe('TURN TCP frontier recovery', () => {
	beforeEach(() => { vi.useFakeTimers(); });
	afterEach(() => { vi.useRealTimers(); });

	async function stalled() {
		const sender = new HostFileSender();
		for (const id of [1, 2]) sender.attachLane(id, pc, channel() as unknown as RTCDataChannel, session);
		await feedback(sender, { type: 'manifest_ready' });
		await vi.advanceTimersByTimeAsync(100);
		const owner = sender['lanes'].get(1)!;
		const sibling = sender['lanes'].get(2)!;
		owner.path = {
			pairId: 'test', discards: 0, remoteRelay: false,
			details: { connectionType: 'Secure Relay', localRelayProtocol: 'tcp', rttMs: 380, transportDetail: 'TURN TCP/TLS' }
		};
		owner.minRttMs = 380;
		owner.ackP50Ms = 560;
		for (const i of [0, 5, 8]) {
			const key = '1:' + i;
			sender['outstandingChunks'].set(key, { ...missingChunk(1), key, chunkIndex: i, isFinal: false });
		}
		const msg = { type: 'progress', current_file_id: 1, contiguous_chunk_index: 0 };
		await feedback(sender, { ...msg, lane_auth_bytes: { 1: 16320 } });
		await vi.advanceTimersByTimeAsync(930);
		await feedback(sender, { ...msg, lane_auth_bytes: { 2: 400000 }, authenticated_total: 416320, reorder_bytes: 400000 });
		const evaluate = () => sender['evaluateLaneHealthAndRecovery'](performance.now(), 1, 27, false);
		evaluate();
		expect(sender['retryChunks']).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(100);
		return { sender, owner, sibling, evaluate, msg };
	}

	it('moves two missing chunks off the silent lane, preserving credit and sequencing', async () => {
		const { sender, owner, sibling, evaluate, msg } = await stalled();
		evaluate();
		expect(sender['retryChunks'].map(r => r.chunkIndex)).toEqual([0, 5]);
		expect(owner.health).toBe('healthy');
		expect(sender['selectReadyLane'](65536, 0, true, 43, true, true)).toBe(sibling);
		const credit = sender['flowCreditBytes'];
		for (let i = 0; i < 2; i++) {
			await sender['drainRetriesOnLane'](sibling, 65536, 0);
			await vi.advanceTimersByTimeAsync(20);
		}
		expect(sender['flowCreditBytes']).toBe(credit);
		expect(sender['outstandingChunks'].count(2)).toBe(2);
		evaluate();
		expect(sender['retryChunks']).toHaveLength(0);
		await feedback(sender, { ...msg, contiguous_chunk_index: 8, received_total: 130560 });
		evaluate();
		expect(sender['retryChunks'].map(r => r.chunkIndex)).toEqual([8]);
		await feedback(sender, { ...msg, lane_auth_bytes: { 1: 32640 } });
		expect(sender['deferFrontierOwner'](owner, performance.now())).toBe(false);
	});

	it('avoids both silent owners when the next missing index is on a second stalled TCP lane', async () => {
		const { sender, owner, sibling, evaluate } = await stalled();
		sender.attachLane(3, pc, channel() as unknown as RTCDataChannel, session);
		const other = sender['lanes'].get(3)!;
		await Promise.resolve();
		Object.assign(other, {
			path: owner.path, minRttMs: 380, openedAt: 0, pathStartedAt: 0,
			lastAuthProgressAt: owner.lastAuthProgressAt, lastAuthBytes: owner.lastAuthBytes
		});
		sender['outstandingChunks'].move(sender['outstandingChunks'].get('1:5')!, 3);
		evaluate();
		expect(sender['retryChunks'].map(r => r.chunkIndex)).toEqual([0, 5]);
		expect(sender['deferFrontierOwner'](other, performance.now())).toBe(true);
		expect(sender['selectReadyLane'](65536, 0, true, 43, true, true)).toBe(sibling);
		sibling.closed = true;
		expect(sender['deferFrontierOwner'](other, performance.now())).toBe(false);
		expect(sender['deferFrontierOwner'](owner, performance.now())).toBe(false);
	});

	it('skips a queued copy if its SACK races the scheduler', async () => {
		const { sender, sibling, evaluate, msg } = await stalled();
		evaluate();
		const sack = encodeReceivedBitmap(0, new Map([[5, true]]))!;
		await feedback(sender, { ...msg, sack_bitmap: sack.bitmapB64, sack_base: sack.base });
		await sender['drainRetriesOnLane'](sibling, 65536, 0);
		await vi.advanceTimersByTimeAsync(20);
		await sender['drainRetriesOnLane'](sibling, 65536, 0);
		expect(sibling.dc.send).toHaveBeenCalledOnce();
		expect(sender['outstandingChunks'].has('1:5')).toBe(false);
	});

	it('refills only the free slots when the first retry advances the frontier', async () => {
		const { sender, sibling, evaluate, msg } = await stalled();
		const base = sender['outstandingChunks'].get('1:0')!;
		for (let i = 1; i <= 12; i++) {
			const key = '1:' + i;
			sender['outstandingChunks'].set(key, { ...base, key, chunkIndex: i });
		}
		evaluate();
		expect(sender['retryChunks']).toHaveLength(2);
		for (let i = 0; i < 2; i++) {
			await sender['drainRetriesOnLane'](sibling, 65536, 0);
			await vi.advanceTimersByTimeAsync(20);
		}
		await feedback(sender, { ...msg, contiguous_chunk_index: 1 });
		evaluate();
		expect(sender['retryChunks']).toHaveLength(0);
		await feedback(sender, { ...msg, contiguous_chunk_index: 2 });
		evaluate();
		expect(sender['retryChunks'].map(r => r.chunkIndex)).toEqual([2, 3, 4, 5, 6, 7]);
		expect(sender['frontierPending']).toHaveLength(6);
	});

	it.each(['epoch', 'sibling lost', 'file', 'resume'])('releases the deferred owner on %s', async mode => {
		const { sender, owner, sibling, evaluate } = await stalled();
		evaluate();
		expect(sender['deferFrontierOwner'](owner, performance.now())).toBe(true);
		if (mode === 'epoch') owner.pathEpoch++;
		if (mode === 'sibling lost') sibling.closed = true;
		if (mode === 'file') sender['receiverContiguousFileId']++;
		if (mode === 'resume') {
			sender.pause();
			await vi.advanceTimersByTimeAsync(1);
			sender.resume();
		}
		expect(sender['deferFrontierOwner'](owner, performance.now())).toBe(false);
	});

	it.each(['slow', 'solo', 'path change', 'global stall', 'direct', 'duplicate', 'pause', 'disk only'])(
		'skips speculative recovery for %s', async mode => {
			const { sender, owner, sibling, evaluate, msg } = await stalled();
			if (mode === 'slow') await feedback(sender, { ...msg, lane_auth_bytes: { 1: 32640 } });
			if (mode === 'solo') sibling.closed = true;
			if (mode === 'path change') owner.pathStartedAt = performance.now();
			if (mode === 'global stall') sibling.lastAuthProgressAt = 100;
			if (mode === 'direct') owner.path!.details.connectionType = 'Direct P2P';
			if (mode === 'duplicate') sender['outstandingChunks'].get('1:0')!.attempts = 2;
			if (mode === 'pause') sender.pause();
			if (mode === 'disk only') sender['receiverReorderBytes'] = 0;
			evaluate();
			expect(sender['retryChunks']).toHaveLength(0);
			expect(sender['deferFrontierOwner'](owner, performance.now())).toBe(false);
		}
	);
});
