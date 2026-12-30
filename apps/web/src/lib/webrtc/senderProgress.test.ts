import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { ADAPTIVE_STRIPE_MIN_BYTES } from './adaptiveLanes';
import { DEFAULT_HOST_CTRL_MAX_FRAMES } from './admissionGuards';
import { CHUNK_PAYLOAD_BYTES, encodeReceivedBitmap, FRAME_WIRE_OVERHEAD_BYTES, HASH_SLICE_BYTES } from './protocolFrames';
import { FRAME_CONTROL, FRAME_FILE_CHUNK, FRAME_FILE_COMPLETE, HostFileSender, ReceiverFileSaver } from './transferEngine';

const pc = { connectionState: 'connected', getStats: async () => new Map() } as unknown as RTCPeerConnection;
const session = {
	getTxDataSeq: () => 0n,
	getTxControlSeq: () => 0n,
	sealFrame: async (type: number) => Uint8Array.of(type),
	sealFrameBatch: async (batch: { frameType: number }[]) => batch.map(({ frameType }) => Uint8Array.of(frameType)),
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

	it('resends missing chunks at lane pace while awaiting the file ACK', async () => {
		const sender = new HostFileSender();
		const bulk = channel();
		sender.attachLane(1, pc, bulk as unknown as RTCDataChannel, session);
		sender['fileIds'].add(1);
		await feedback(sender, { type: 'manifest_ready' });
		for (let i = 0; i < 4; i++) {
			const rec = { ...missingChunk(-1), key: `1:${i}`, chunkIndex: i,
				bytes: new Uint8Array(CHUNK_PAYLOAD_BYTES), isFinal: i === 3 };
			sender['outstandingChunks'].set(rec.key, rec);
			sender['queueRetryChunk'](rec);
		}
		const pending = sender['waitForFileCompleteAck'](channel() as unknown as RTCDataChannel, 1, 65536, 32768);
		await vi.advanceTimersByTimeAsync(10);
		expect(bulk.send).toHaveBeenCalledOnce();
		await vi.advanceTimersByTimeAsync(100);
		expect(bulk.send).toHaveBeenCalledTimes(4);
		// A busy disk can hold up feedback even when all four copies arrived.
		await vi.advanceTimersByTimeAsync(2_000);
		expect(bulk.send).toHaveBeenCalledTimes(4);
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await pending;
		expect(vi.getTimerCount()).toBe(0);
	});

	it('retries the tail on an idle sibling when the direct window is full at EOF', async () => {
		const sender = new HostFileSender();
		const idle = channel();
		sender.attachLane(1, pc, channel() as unknown as RTCDataChannel, session);
		sender.attachLane(2, pc, idle as unknown as RTCDataChannel, session);
		sender['directCcEnabled'] = true;
		sender['currentCachedConn'].connectionType = 'Direct P2P';
		sender['fileIds'].add(1);
		await feedback(sender, { type: 'manifest_ready' });
		const stalled = sender['lanes'].get(1)!;
		const size = sender['directCc'].cwndBytes();
		for (let i = 0; i * CHUNK_PAYLOAD_BYTES < size; i++) {
			const bytes = new Uint8Array(CHUNK_PAYLOAD_BYTES);
			const rec = { ...missingChunk(1), key: '1:' + i, chunkIndex: i, bytes,
				stamp: sender['directCc'].onSend(performance.now(), i * bytes.length) };
			sender['outstandingChunks'].set(rec.key, rec);
			sender['laneSend'](stalled, bytes, rec);
		}
		expect(sender['getLaneOutstandingLimit'](sender['lanes'].get(2)!)).toBe(0);
		const pending = sender['waitForFileCompleteAck'](channel() as unknown as RTCDataChannel, 1, 65536, 32768);
		await vi.advanceTimersByTimeAsync(3_800);
		expect(idle.send).toHaveBeenCalledWith(Uint8Array.of(FRAME_FILE_CHUNK));
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await pending;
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

	it('keeps a retry for another lane if its session closes before or during rekey', async () => {
		for (const duringSeal of [false, true]) {
			const sender = new HostFileSender();
			const dc = channel();
			const sealFrame = vi.fn(session.sealFrame);
			const sealRekeyAndRatchet = vi.fn(async () => {
				sender.detachLane(1);
				return Uint8Array.of(0);
			});
			sender.attachLane(1, pc, dc as unknown as RTCDataChannel, {
				...session, getTxDataSeq: () => 16_000_000n, sealRekeyAndRatchet, sealFrame
			});
			const rec = missingChunk(-1);
			sender['outstandingChunks'].set(rec.key, rec);
			sender['queueRetryChunk'](rec);
			const lane = sender['lanes'].get(1)!;
			const sending = sender['drainRetriesOnLane'](lane, 65536, 32768);
			if (!duringSeal) sender.detachLane(1);
			await sending;
			expect(sealRekeyAndRatchet).toHaveBeenCalledTimes(duringSeal ? 1 : 0);
			expect(dc.send).not.toHaveBeenCalled();
			expect(sealFrame).not.toHaveBeenCalled();
			expect(sender['retryChunks']).toHaveLength(1);
		}
	});

	it('stops relay retries at the last free slot even when the browser queue drains immediately', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		sender['dedicatedControlLane'] = true;
		await feedback(sender, { type: 'manifest_ready' });
		sender.attachLane(2, pc, dc as unknown as RTCDataChannel, session, true);
		const lane = sender['lanes'].get(2)!;
		const limit = sender['getLaneOutstandingLimit'](lane);
		for (let i = 0; i <= limit; i++) {
			const rec = { ...missingChunk(i < 2 ? -1 : 2), key: '1:' + i, chunkIndex: i };
			sender['outstandingChunks'].set(rec.key, rec);
			if (i < 2) sender['queueRetryChunk'](rec);
		}
		await sender['drainRetriesOnLane'](lane, lane.highWater, 0);
		expect(dc.send).toHaveBeenCalledOnce();
		expect(sender['retryChunks']).toHaveLength(1);
		expect(sender['selectReadyLane'](lane.highWater, 0, true, 43, true, true)).toBeNull();
		await feedback(sender, { type: 'progress', current_file_id: 1, contiguous_chunk_index: 1 });
		await sender['drainRetriesOnLane'](lane, lane.highWater, 0);
		expect(dc.send).toHaveBeenCalledTimes(2);
	});

	it('keeps arrivals pending authentication across two lane losses and retries only missing data', async () => {
		const sender = new HostFileSender();
		for (const id of [1, 2]) {
			sender.attachLane(id, pc, channel() as unknown as RTCDataChannel, session, true);
			const lane = sender['lanes'].get(id)!;
			const rec = { ...missingChunk(id), key: '1:' + (id - 1), chunkIndex: id - 1 };
			sender['outstandingChunks'].set(rec.key, rec);
			sender['laneSend'](lane, rec.bytes, rec);
			if (id === 1) sender['queueRetryChunk'](rec);
		}
		const missing = { ...missingChunk(2), key: '1:2', chunkIndex: 2 };
		sender['outstandingChunks'].set(missing.key, missing);
		sender['laneSend'](sender['lanes'].get(2)!, missing.bytes, missing);
		await feedback(sender, { type: 'rx_receipt', lane_rx_bytes: { 1: 1, 2: 1 } });
		sender.detachLane(1);
		sender.detachLane(2);
		await vi.advanceTimersByTimeAsync(5000);
		sender['evaluateLaneHealthAndRecovery'](performance.now(), 1, 0, true);
		const replacement = channel();
		sender.attachLane(1, pc, replacement as unknown as RTCDataChannel, session, true);
		await sender['drainRetriesOnLane'](sender['lanes'].get(1)!, 65536, 0);
		expect(replacement.send).toHaveBeenCalledOnce();
		expect(missing.attempts).toBe(2);
		expect(sender['outstandingChunks'].size).toBe(3);
		await feedback(sender, { type: 'progress', current_file_id: 1, contiguous_chunk_index: 3 });
		expect(sender['outstandingChunks'].size).toBe(0);
	});

	it('retries a stalled frame despite an equal byte total from the previous lane', () => {
		const sender = new HostFileSender();
		const attach = () => {
			sender.attachLane(1, pc, channel() as unknown as RTCDataChannel, session);
			return sender['lanes'].get(1)!;
		};
		const wire = new Uint8Array(16384);
		sender['laneSend'](attach(), wire);
		const delayed = new Map([[1, wire.length]]);
		sender.detachLane(1);
		const replacement = attach();
		const rec = missingChunk(1);
		sender['outstandingChunks'].set(rec.key, rec);
		sender['laneSend'](replacement, wire, rec);
		sender['onRxReceipt'](delayed);
		sender['queueRetryChunk'](rec);
		expect(sender['retryChunks']).toHaveLength(1);
	});

	it('counts direct delivery once when receipts go silent and the probe channel closes', async () => {
		const sender = new HostFileSender();
		const probe = channel();
		sender.attachLane(1, pc, channel() as unknown as RTCDataChannel, session);
		sender['directCcEnabled'] = true;
		sender['currentCachedConn'].connectionType = 'Direct P2P';
		sender['startRttPings'](probe as unknown as RTCDataChannel);
		const lane = sender['lanes'].get(1)!;
		const delivered = vi.spyOn(sender['directCc'], 'onDelivered');
		const send = (i: number) => {
			const rec = { ...missingChunk(1), key: '1:' + i, chunkIndex: i, stamp: sender['directCc'].onSend(performance.now(), 0) };
			sender['outstandingChunks'].set(rec.key, rec);
			sender['laneSend'](lane, rec.bytes, rec);
		};
		const confirm = (n: number) => feedback(sender, {
			type: 'progress', current_file_id: 1, contiguous_chunk_index: n, authenticated_total: n
		});
		send(0);
		sender['onRxReceipt'](new Map([[1, 1]]));
		send(1);
		await vi.advanceTimersByTimeAsync(2000);
		await confirm(2);
		expect(sender['directInflightBytes']()).toBe(0);
		sender['onRxReceipt'](new Map([[1, 2]]));
		send(2);
		probe.readyState = 'closed';
		probe.dispatchEvent(new Event('close'));
		await confirm(3);
		expect(sender['directInflightBytes']()).toBe(0);
		expect(delivered).toHaveBeenCalledTimes(3);
		sender['stopRttPings']();
	});

	it('keeps WebSocket lanes unpaced when the control RTT drops into direct range', () => {
		const sender = new HostFileSender();
		sender['directCcEnabled'] = true;
		sender['currentCachedConn'].connectionType = 'Direct P2P';
		sender['currentCachedConn'].rttMs = 49;
		sender.attachLane(1, pc, channel() as unknown as RTCDataChannel, session, true);
		const relay = sender['lanes'].get(1)!;
		expect(relay.pacingRateBps).toBe(0);
		expect(relay.highWater).toBe(1024 * 1024);
	});

	it.each(['direct', 'relay'])('keeps a working %s lane when optional recycling is declined', (route) => {
		const sender = new HostFileSender();
		const slow = channel();
		sender.attachLane(1, pc, slow as unknown as RTCDataChannel, session);
		sender.attachLane(2, pc, channel() as unknown as RTCDataChannel, session);
		sender['directCcEnabled'] = route === 'direct';
		sender['currentCachedConn'].connectionType = route === 'direct' ? 'Direct P2P' : 'Secure Relay';
		sender['currentCachedConn'].localRelayProtocol = 'tcp';
		sender['currentTotalBytes'] = 64 * 1024 * 1024;
		const replace = vi.fn(() => false);
		sender['onRequestLaneReplacement'] = replace;
		const lane = sender['lanes'].get(1)!;
		for (const l of sender['lanes'].values()) {
			l.relayStartDone = true;
			l.minRttMs = 20;
			l.recentAuthRateBps = l === lane ? 100_000 : 500_000;
		}
		slow.bufferedAmount = lane.highWater;
		sender['outstandingChunks'].set('1:0', missingChunk(1));
		for (let now = 10000; now < 30000 && !replace.mock.calls.length; now += 250) {
			if (route === 'direct') sender['recycleCrippledDirectLanes'](now, 20);
			else sender['recycleCrippledRelayLanes'](now);
		}
		expect(replace).toHaveBeenCalledWith(1, route + '_recycle');
		expect(lane.health).toBe('healthy');
		expect(sender['retryChunks']).toHaveLength(0);
	});

	it('gives an idle direct lane a full stall interval from its oldest unarrived frame', async () => {
		const sender = new HostFileSender();
		for (const id of [1, 2]) sender.attachLane(id, pc, channel() as unknown as RTCDataChannel, session);
		sender['directCcEnabled'] = true;
		sender['directCc'].setPathRtt(20);
		sender['currentCachedConn'].connectionType = 'Direct P2P';
		const replace = vi.fn(() => true);
		sender['onRequestLaneReplacement'] = replace;
		const lane = sender['lanes'].get(1)!;
		await feedback(sender, { type: 'progress', lane_auth_bytes: { 1: 65536 } });
		sender['outstandingChunks'].set('1:0', { ...missingChunk(1), wireEnd: 65536 });
		lane.rxBytes = 65536;
		await vi.advanceTimersByTimeAsync(10_000);
		await feedback(sender, { type: 'progress', lane_auth_bytes: { 2: 65536 } });
		sender['outstandingChunks'].set('1:1', { ...missingChunk(1), key: '1:1', chunkIndex: 1 });
		lane.lastSentAt = performance.now();
		const evaluate = () => sender['evaluateLaneHealthAndRecovery'](performance.now(), 1, 0, false);
		evaluate();
		expect(replace).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(1_100);
		await feedback(sender, { type: 'progress', lane_auth_bytes: { 2: 131072 } });
		evaluate();
		expect(replace).toHaveBeenCalledWith(1, 'direct_stall');
		expect(sender['retryChunks'].map(r => r.chunkIndex)).toEqual([1]);
	});

	it('waits for a thin lane between frames and copies only the frontier while suspect', async () => {
		const sender = new HostFileSender();
		for (const id of [1, 2]) sender.attachLane(id, pc, channel() as unknown as RTCDataChannel, session);
		const payload = 65_472;
		sender['setPayloadBytes'](payload);
		sender['directCcEnabled'] = true;
		sender['directCc'].setPathRtt(20);
		sender['currentCachedConn'].connectionType = 'Direct P2P';
		const lane = sender['lanes'].get(1)!;
		const progress = (frames: number, sibling: number) => feedback(sender, {
			type: 'progress', current_file_id: 1, contiguous_chunk_index: frames,
			reorder_bytes: payload, lane_auth_bytes: { 1: frames * payload, 2: sibling * payload }
		});
		await vi.advanceTimersByTimeAsync(3_000);
		await progress(1, 1);
		await vi.advanceTimersByTimeAsync(15_000);
		for (let i = 1; i <= 12; i++) {
			const key = '1:' + i;
			sender['outstandingChunks'].set(key, { ...missingChunk(1), key, chunkIndex: i, isFinal: false });
		}
		const evaluate = (eof: boolean) => sender['evaluateLaneHealthAndRecovery'](performance.now(), 1, 0, eof);
		for (let i = 1; i <= 5; i++) {
			await vi.advanceTimersByTimeAsync(1_000);
			await progress(i < 3 ? 1 : i === 3 ? 2 : 3, i + 1);
			if (i === 3) {
				await vi.advanceTimersByTimeAsync(10);
				await progress(3, i + 1);
			}
			evaluate(false);
			evaluate(true);
			expect(lane.health).toBe('healthy');
			expect(sender['retryChunks']).toHaveLength(0);
		}
		await vi.advanceTimersByTimeAsync(7_100);
		await progress(3, 20);
		evaluate(false);
		expect(lane.health).toBe('suspect');
		expect(sender['retryChunks'].map(r => r.chunkIndex)).toEqual([3, 4, 5, 6]);
		await vi.advanceTimersByTimeAsync(9_000);
		await progress(3, 30);
		evaluate(true);
		expect(lane.health).toBe('quarantined');
		expect(sender['retryChunks']).toHaveLength(10);
	});

	it('restores a suspect WebSocket lane without shrinking its send buffer', async () => {
		const sender = new HostFileSender();
		for (const id of [1, 2]) sender.attachLane(id, pc, channel() as unknown as RTCDataChannel, session, true);
		const lane = sender['lanes'].get(1)!;
		const initial = lane.highWater;
		const evaluate = () => sender['evaluateLaneHealthAndRecovery'](performance.now(), 1, 0, false);
		await vi.advanceTimersByTimeAsync(5_000);
		sender['outstandingChunks'].set('1:0', missingChunk(1));
		await vi.advanceTimersByTimeAsync(2_500);
		await feedback(sender, { type: 'progress', lane_auth_bytes: { 2: 65536 } });
		evaluate();
		expect(lane.health).toBe('suspect');
		await feedback(sender, { type: 'progress', current_file_id: 1, contiguous_chunk_index: 1,
			lane_auth_bytes: { 1: 65536, 2: 65536 } });
		evaluate();
		expect(lane.health).toBe('healthy');
		expect(lane.highWater).toBe(initial);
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

describe('receiver limits', () => {
	beforeEach(() => { vi.useFakeTimers(); });
	afterEach(() => { vi.useRealTimers(); });

	const items = (sizes: number[]) => sizes.map((size, i) => ({
		fileId: i + 1, relativePath: `f${i}`, size, mimeType: '',
		file: {
			stream: () => new ReadableStream<Uint8Array>({
				start(controller) {
					if (size) controller.enqueue(new Uint8Array(size));
					controller.close();
				}
			})
		} as File
	}));
	const sent = (dc: ReturnType<typeof channel>, type: number) =>
		dc.send.mock.calls.filter(([[t]]) => t === type).length;

	it('waits for a confirmed large file to close on both acknowledgment paths', async () => {
		const size = 2 * 1024 ** 3;
		const slice = new ArrayBuffer(HASH_SLICE_BYTES);
		const digest = 'a'.repeat(64);
		for (const sizes of [[size], [size, 1]]) {
			const sender = new HostFileSender();
			const dc = channel();
			const files = items(sizes);
			files[0].file = { size, slice: () => ({ arrayBuffer: async () => slice }) } as unknown as File;
			await feedback(sender, {
				type: 'resume_request', completed_file_ids: [], current_file_id: 1, byte_offset: size,
				expected_chunk_index: Math.ceil(size / CHUNK_PAYLOAD_BYTES), prefix_sha256_hex: digest
			});
			const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, files, () => {}, {
				expectResumeRequest: true,
				createSha256: async () => ({ update: async () => {}, snapshotHex: async () => digest, free: async () => {} })
			}).catch(err => err);
			await vi.advanceTimersByTimeAsync(90_000);
			expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(1);
			await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
			await vi.advanceTimersByTimeAsync(10);
			expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(files.length);
			await feedback(sender, { type: 'transfer_complete_ack', files: files.length, bytes: size + files.length - 1 });
			expect(await done).toBeUndefined();
			expect(vi.getTimerCount()).toBe(0);
		}
	});

	it('recovers a queued retry before FileComplete when the remaining lane is stuck', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		const lost = channel();
		const stuck = channel();
		sender.attachLane(1, pc, lost as unknown as RTCDataChannel, session);
		sender.attachLane(2, pc, stuck as unknown as RTCDataChannel, session);
		stuck.bufferedAmount = 1024 * 1024;
		sender['lanes'].get(2)!.lastSentAt = performance.now();
		lost.send.mockImplementation(() => sender.detachLane(1));
		await feedback(sender, { type: 'manifest_ready' });
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items([1]), () => {},
			{ dedicatedControlLane: true });
		await vi.advanceTimersByTimeAsync(1_000);
		expect(sender['retryChunks']).toHaveLength(1);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(0);
		await vi.advanceTimersByTimeAsync(11_500);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(1);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(1);
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await feedback(sender, { type: 'transfer_complete_ack', files: 1, bytes: 1 });
		await done;
	});

	it('lets a small transfer follow its file list without waiting for the receiver', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items([1]), () => {});
		await vi.advanceTimersByTimeAsync(1);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(1);
		await feedback(sender, { type: 'manifest_ready' });
		await feedback(sender, { type: 'transfer_complete_ack', files: 1, bytes: 1 });
		await done;
	});

	it.each([
		{ count: 80, size: 65536, maxMessageSize: 65536, expected: 42 },
		{ count: 10000, size: 512, maxMessageSize: 512, expected: 0 }
	])('starts $expected small files before manifest_ready within both queue budgets', async ({
		count, size, maxMessageSize, expected
	}) => {
		const sender = new HostFileSender();
		const dc = channel();
		const files = items(Array(count).fill(size));
		for (const f of files) f.relativePath = f.relativePath.padStart(100, 'a');
		const connection = { ...pc, sctp: { maxMessageSize } } as RTCPeerConnection;
		const done = sender.sendFiles(connection, dc as unknown as RTCDataChannel, session, files, () => {});
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(expected);
		sender.cancel();
		await done;
	});

	it.each([false, true])('bounds small relay files before mobile credit arrives (rejectResume=%s)', async rejectResume => {
		const sender = new HostFileSender();
		sender.useRelayRoute();
		const dc = channel();
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session,
			items(Array(120).fill(65472)), () => {}, { rejectResume });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(rejectResume ? 0 : 64);
		await feedback(sender, { type: 'manifest_ready', initial_credit_bytes: 6 * 1024 * 1024,
			max_chunk_payload_bytes: 65472, max_reorder_bytes: 4 * 1024 * 1024 });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(96);
		await feedback(sender, { type: 'credit', bytes: 24 * 65472 });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(120);
		await feedback(sender, { type: 'transfer_complete_ack', files: 120, bytes: 120 * 65472 });
		await done;
	});

	it('charges the early relay prefix against negotiated credit and keeps bulk behind manifest_ready', async () => {
		const sender = new HostFileSender();
		sender.useRelayRoute();
		const dc = channel(), bulk = channel();
		sender.attachLane(1, pc, bulk as unknown as RTCDataChannel, session, true);
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items([5 * 1024 * 1024]),
			() => {}, { dedicatedControlLane: true });
		const stopped = expect(done).rejects.toThrow(/cancelled/);
		await vi.advanceTimersByTimeAsync(500);
		const prefix = sent(dc, FRAME_FILE_CHUNK);
		expect(prefix).toBeGreaterThan(0);
		const credit = 4608 * 1024;
		expect(prefix * 65472).toBeLessThanOrEqual(4 * 1024 * 1024);
		expect(sent(bulk, FRAME_FILE_CHUNK)).toBe(0);
		await feedback(sender, { type: 'manifest_ready', initial_credit_bytes: credit,
			max_chunk_payload_bytes: 65472, max_reorder_bytes: 8 * 1024 * 1024 });
		await vi.advanceTimersByTimeAsync(500);
		expect(sent(bulk, FRAME_FILE_CHUNK)).toBe(Math.floor(credit / 65472) - prefix);
		sender.cancel();
		await stopped;
	});

	it('starts a large relay file in 64 KiB frames before readiness and charges them to mobile credit', async () => {
		const sender = new HostFileSender();
		sender.useRelayRoute();
		const main = channel(), bulk = channel();
		sender.attachLane(1, pc, bulk as unknown as RTCDataChannel, session, true);
		const done = sender.sendFiles(pc, main as unknown as RTCDataChannel, session, items([10 * 1024 * 1024]),
			() => {}, { dedicatedControlLane: true });
		const stopped = expect(done).rejects.toThrow(/cancelled/);
		await vi.advanceTimersByTimeAsync(324);
		const early = sent(main, FRAME_FILE_CHUNK);
		const earlyBulk = sent(bulk, FRAME_FILE_CHUNK);
		const payload = sender['negotiatedPayloadBytes'];
		const credit = 6 * 1024 * 1024;
		await feedback(sender, { type: 'manifest_ready', initial_credit_bytes: credit,
			max_chunk_payload_bytes: 65472, max_reorder_bytes: 8 * 1024 * 1024 });
		await vi.advanceTimersByTimeAsync(100);
		sender.cancel();
		await stopped;
		expect(early).toBe(64);
		expect(earlyBulk).toBe(0);
		expect(payload).toBe(65472);
		expect(sent(main, FRAME_FILE_CHUNK) + sent(bulk, FRAME_FILE_CHUNK)).toBe(Math.floor(credit / payload));
	});

	it('sends no data of a large transfer until the receiver is ready, and gives up after 45 s', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		const check = expect(sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items([ADAPTIVE_STRIPE_MIN_BYTES]), () => {}))
			.rejects.toThrow(/receiver.*not ready/i);
		await vi.advanceTimersByTimeAsync(44_000);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(0);
		await vi.advanceTimersByTimeAsync(2_000);
		await check;
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(0);
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each([0, 2])('negotiates large relay frames at offset zero only with a capable receiver (file %i)', async currentFileId => {
		const saver = new ReceiverFileSaver(null);
		const size = 4 * 1024 * 1024;
		const checkpoint = {
			completedFileIds: [1], currentFileId, byteOffset: 0, expectedChunkIndex: 0,
			prefixSha256Hex: '', transferredBytes: size, totalBytes: 2 * size
		};
		vi.spyOn(saver, 'getResumeCheckpoint').mockResolvedValue(checkpoint).mockResolvedValueOnce({
			...checkpoint, completedFileIds: Array.from({ length: 3450 }, (_, i) => i + 1)
		});
		const receiver = channel();
		const resume = () => saver.sendResumeRequest(receiver as unknown as RTCDataChannel,
			{ ...session, sealFrame: async (_t, _id, _idx, _flags, payload) => payload });
		await resume();
		expect(receiver.send.mock.calls[0][0].byteLength + FRAME_WIRE_OVERHEAD_BYTES).toBeLessThanOrEqual(16384);
		saver.useRelayRoute();
		await resume();
		const request = JSON.parse(new TextDecoder().decode(receiver.send.mock.calls[1][0]));
		for (const legacy of [false, true]) {
			const sender = new HostFileSender();
			sender.useRelayRoute();
			const dc = channel();
			if (legacy) delete request.max_chunk_payload_bytes;
			await feedback(sender, request);
			const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items([size, size]),
				() => {}, { expectResumeRequest: true });
			await vi.advanceTimersByTimeAsync(100);
			expect(sent(dc, FRAME_FILE_CHUNK)).toBe(legacy ? 258 : 65);
			await feedback(sender, { type: 'transfer_complete_ack', files: 2, bytes: 2 * size });
			await done;
		}
	});

	it.each(['late', 'missing'])('preserves the checkpoint when a resume request is %s', async (arrival) => {
		const sender = new HostFileSender();
		const dc = channel();
		const sealFrame = vi.fn<AsyncTransferSession['sealFrame']>(async (_type, _id, _index, _flags, payload) => payload);
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, { ...session, sealFrame },
			items([1, 1]), () => {}, { expectResumeRequest: true });
		await vi.advanceTimersByTimeAsync(10_000);
		expect(dc.send).not.toHaveBeenCalled();
		if (arrival === 'missing') {
			const check = expect(done).rejects.toThrow(/resume request/i);
			await vi.advanceTimersByTimeAsync(35_000);
			await check;
			expect(dc.send).not.toHaveBeenCalled();
		} else {
			await feedback(sender, {
				type: 'resume_request', completed_file_ids: [1], current_file_id: 0,
				byte_offset: 0, expected_chunk_index: 0, prefix_sha256_hex: ''
			});
			await vi.advanceTimersByTimeAsync(1);
			expect(JSON.parse(new TextDecoder().decode(dc.send.mock.calls[0][0])).type).toBe('resume_accepted');
			expect(sealFrame.mock.calls.filter(([type]) => type === FRAME_FILE_CHUNK).map(([, id]) => id)).toEqual([2]);
			await feedback(sender, { type: 'transfer_complete_ack', files: 2, bytes: 2 });
			await done;
		}
	});

	it('starts late when the receiver needs more than a few seconds to prepare', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items([ADAPTIVE_STRIPE_MIN_BYTES]), () => {});
		await vi.advanceTimersByTimeAsync(20_000);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(0);
		await feedback(sender, { type: 'manifest_ready' });
		await vi.advanceTimersByTimeAsync(200);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBeGreaterThan(0);
		await feedback(sender, { type: 'transfer_complete_ack', files: 1, bytes: ADAPTIVE_STRIPE_MIN_BYTES });
		await done;
	});

	it('resumes a full direct window on a receipt before the scheduler timer fires', async () => {
		const sender = new HostFileSender();
		const bulk = channel();
		const lan = { ...pc, getStats: async () => new Map<string, object>([
			['p', { id: 'p', type: 'candidate-pair', state: 'succeeded', nominated: true,
				currentRoundTripTime: 0.002, localCandidateId: 'l', remoteCandidateId: 'r' }],
			['l', { candidateType: 'host', protocol: 'udp' }], ['r', { candidateType: 'host' }]
		]) } as RTCPeerConnection;
		sender.attachLane(1, lan, bulk as unknown as RTCDataChannel, session);
		await feedback(sender, { type: 'manifest_ready' });
		const done = sender.sendFiles(lan, channel() as unknown as RTCDataChannel, session,
			items([2 * 1024 * 1024]), () => {}, { dedicatedControlLane: true });
		const stopped = expect(done).rejects.toThrow(/cancelled/);
		await vi.advanceTimersByTimeAsync(12);
		expect(sender['currentBlockedBy']).toBe('outstanding');
		const before = bulk.send.mock.calls.length;
		sender['onRxReceipt'](new Map([[1, sender['lanes'].get(1)!.txBytes!]]));
		await vi.advanceTimersByTimeAsync(1);
		sender.cancel();
		await stopped;
		expect(bulk.send.mock.calls.length).toBeGreaterThan(before);
	});

	it('fills relay batches without ICE stats and stops at the remaining receiver credit', async () => {
		const sender = new HostFileSender();
		sender.useRelayRoute();
		const main = channel(), bulk = channel();
		const sealFrameBatch = vi.fn(session.sealFrameBatch);
		sender.attachLane(1, pc, bulk as unknown as RTCDataChannel, { ...session, sealFrameBatch }, true);
		await feedback(sender, { type: 'manifest_ready' });
		sender['flowCreditBytes'] = 17 * CHUNK_PAYLOAD_BYTES;
		const file = new File([new Uint8Array(4 * 1024 * 1024)], 'f');
		file.stream = () => new ReadableStream({
			pull(controller) { controller.enqueue(new Uint8Array(65536)); }
		});
		const done = sender.sendFiles(pc, main as unknown as RTCDataChannel, session,
			[{ fileId: 1, relativePath: 'f', file, size: file.size, mimeType: '' }], () => {}, { dedicatedControlLane: true });
		const stopped = expect(done).rejects.toThrow(/cancelled/);
		await vi.advanceTimersByTimeAsync(500);
		sender.cancel();
		await stopped;
		expect(sent(bulk, FRAME_FILE_CHUNK) + sent(main, FRAME_FILE_CHUNK)).toBe(17);
		expect(sealFrameBatch.mock.calls[0][0]).toHaveLength(16);
	});

	it('does not resend a relay control file behind its own completion marker', async () => {
		const sender = new HostFileSender();
		sender.useRelayRoute();
		const dc = channel();
		await feedback(sender, { type: 'manifest_ready', max_chunk_payload_bytes: 65472,
			max_reorder_bytes: 8 * 1024 * 1024 });
		const size = 4 * 1024 * 1024;
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items([size, size]),
			() => {}, { dedicatedControlLane: true });
		await vi.advanceTimersByTimeAsync(5000);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(2);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(2 * 65);
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await vi.advanceTimersByTimeAsync(100);
		await feedback(sender, { type: 'file_complete_ack', file_id: 2 });
		await feedback(sender, { type: 'transfer_complete_ack', files: 2, bytes: 2 * size });
		await done;
	});

	it('keeps relay control available across bulk lane loss', () => {
		const sender = new HostFileSender();
		sender.useRelayRoute();
		sender['dedicatedControlLane'] = true;
		sender['onRequestLaneReplacement'] = vi.fn();
		sender.attachLane(1, pc, channel() as unknown as RTCDataChannel, session, true);
		expect(sender.isControlPlaneDedicated()).toBe(false);
		sender.detachLane(1);
		expect(sender['onRequestLaneReplacement']).toHaveBeenCalledWith(1, 'all_bulk_lanes_lost');
		expect(sender.isControlPlaneDedicated()).toBe(false);
	});

	it('keeps sending full relay batches on L0 after a bulk lane opens', async () => {
		const sender = new HostFileSender();
		sender.useRelayRoute();
		await feedback(sender, { type: 'manifest_ready' });
		const main = channel(), bulk = channel();
		main.send.mockImplementation(([type]) => {
			if (type === FRAME_FILE_CHUNK && !sender.getActiveBulkLaneCount()) main.bufferedAmount = 8 * 1024 * 1024;
		});
		const file = new File([new Uint8Array(ADAPTIVE_STRIPE_MIN_BYTES)], 'f');
		const done = sender.sendFiles(pc, main as unknown as RTCDataChannel, session,
			[{ fileId: 1, relativePath: 'f', file, size: file.size, mimeType: '' }], () => {}, { dedicatedControlLane: true });
		const stopped = expect(done).rejects.toThrow(/cancelled/);
		await vi.advanceTimersByTimeAsync(20);
		const early = sent(main, FRAME_FILE_CHUNK);
		expect(early).toBe(16);
		const primary = sender['lanes'].get(0)!;
		expect(primary.highWater).toBe(1024 * 1024);
		sender.attachLane(1, pc, bulk as unknown as RTCDataChannel, session, true);
		main.bufferedAmount = 0;
		await vi.advanceTimersByTimeAsync(200);
		const outstanding = sender['outstandingChunks'].count(0);
		sender.cancel();
		await stopped;
		expect(sent(main, FRAME_FILE_CHUNK)).toBeGreaterThan(early);
		expect(outstanding).toBe(sent(main, FRAME_FILE_CHUNK));
		expect(sent(bulk, FRAME_FILE_CHUNK)).toBeGreaterThan(0);
	});

	it('seals frames for a WebSocket relay lane in batches', async () => {
		const sender = new HostFileSender();
		const batches: number[] = [];
		const lane = { ...session, sealFrameBatch: async (batch: unknown[]) => {
			batches.push(batch.length);
			return batch.map(() => Uint8Array.of(FRAME_FILE_CHUNK));
		} } as unknown as AsyncTransferSession;
		const file = new File([new Uint8Array(ADAPTIVE_STRIPE_MIN_BYTES)], 'f');
		await feedback(sender, { type: 'manifest_ready' });
		sender.attachLane(1, pc, channel() as unknown as RTCDataChannel, lane, true);
		const relayed = { connectionState: 'connected', getStats: async () => new Map<string, object>([
			['t', { type: 'transport', selectedCandidatePairId: 'p' }],
			['p', { id: 'p', type: 'candidate-pair', state: 'succeeded', currentRoundTripTime: 0.2, localCandidateId: 'l', remoteCandidateId: 'r' }],
			['l', { candidateType: 'relay', relayProtocol: 'tls' }], ['r', { candidateType: 'relay' }]
		]) } as unknown as RTCPeerConnection;
		const done = sender.sendFiles(relayed, channel() as unknown as RTCDataChannel, session,
			[{ fileId: 1, relativePath: 'f', file, size: file.size, mimeType: '' }], () => {}, { dedicatedControlLane: true });
		const stopped = expect(done).rejects.toThrow(/cancelled/);
		await vi.advanceTimersByTimeAsync(500);
		sender.cancel();
		await stopped;
		expect(Math.max(...batches)).toBe(16);
	});

	it.each([
		{ relay: true, size: 65537, count: 90, window: 84 },
		{ relay: true, size: 1024 * 1024, count: 5, window: 5 },
		{ relay: true, size: 2 * 1024 * 1024, count: 3, window: 3 },
		{ relay: true, size: 3 * 1024 * 1024, count: 5, window: 5 },
		{ relay: false, size: 320 * 1024, count: 16, window: 11 }
	])('pipelines $size-byte files within the ACK budget (relay=$relay)', async ({ relay, size, count, window }) => {
		const sender = new HostFileSender();
		if (relay) sender.useRelayRoute();
		const dc = channel(), bulk = channel();
		sender.attachLane(1, pc, bulk as unknown as RTCDataChannel, session, relay);
		await feedback(sender, { type: 'manifest_ready', max_chunk_payload_bytes: 65472,
			initial_credit_bytes: 16 * 1024 * 1024 });
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items(Array(count).fill(size)),
			() => {}, { dedicatedControlLane: true });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(window);
		expect(sent(bulk, FRAME_FILE_CHUNK)).toBe(0);
		for (let id = 1; id <= count; id++) await feedback(sender, { type: 'file_complete_ack', file_id: id });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(count);
		await feedback(sender, { type: 'transfer_complete_ack', files: count, bytes: size * count });
		await done;
	});

	it('leaves room for late relay limits alongside trailing credit and the final transfer ACK', async () => {
		const sender = new HostFileSender();
		sender.useRelayRoute();
		const dc = channel();
		await feedback(sender, { type: 'manifest_ready', max_chunk_payload_bytes: 65472,
			max_reorder_bytes: 8 * 1024 * 1024, initial_credit_bytes: 12 * 1024 * 1024 });
		const sizes = [8 * 1024 * 1024 - 65536, 65537, 65537, ...Array(124).fill(1)];
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items(sizes),
			() => {}, { dedicatedControlLane: true });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(64);
		await feedback(sender, { type: 'progress', current_file_id: 1, contiguous_chunk_index: 64 });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(1);
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(sizes.length - 1);
		await feedback(sender, { type: 'file_complete_ack', file_id: 2 });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(sizes.length);
		await feedback(sender, { type: 'transfer_complete_ack', files: sizes.length, bytes: sizes.reduce((a, b) => a + b) });
		await done;
	});

	it('uses bulk lanes for a folder of documents over long WebRTC routes', async () => {
		const sender = new HostFileSender();
		const main = channel(), bulk = channel();
		const wan = { ...pc, getStats: async () => new Map<string, object>([
			['p', { id: 'p', type: 'candidate-pair', state: 'succeeded', nominated: true,
				currentRoundTripTime: 0.1, localCandidateId: 'l', remoteCandidateId: 'r' }],
			['l', { candidateType: 'srflx', protocol: 'udp' }], ['r', { candidateType: 'srflx' }]
		]) } as RTCPeerConnection;
		sender.attachLane(1, wan, bulk as unknown as RTCDataChannel, session);
		await feedback(sender, { type: 'manifest_ready' });
		const done = sender.sendFiles(wan, main as unknown as RTCDataChannel, session,
			items(Array(16).fill(320 * 1024)), () => {}, { dedicatedControlLane: true });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(bulk, FRAME_FILE_CHUNK)).toBeGreaterThan(0);
		expect(sent(main, FRAME_FILE_CHUNK)).toBe(0);
		const stopped = expect(done).rejects.toThrow(/cancelled/);
		sender.cancel();
		await stopped;
	});

	it('pipelines a small-file run on L0 and drains its ACKs before returning to bulk', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		const bulk = channel();
		sender.attachLane(1, pc, bulk as unknown as RTCDataChannel, session, true);
		await feedback(sender, { type: 'manifest_ready' });
		const sizes = [65537, 65536, 1024, 65537];
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items(sizes),
			() => {}, { dedicatedControlLane: true });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(bulk, FRAME_FILE_CHUNK)).toBe(5);
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(dc, FRAME_FILE_CHUNK)).toBe(6);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(3);
		expect(sender['outstandingChunks'].size).toBe(0);
		await feedback(sender, { type: 'file_complete_ack', file_id: 2 });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(bulk, FRAME_FILE_CHUNK)).toBe(5);
		await feedback(sender, { type: 'file_complete_ack', file_id: 3 });
		await vi.advanceTimersByTimeAsync(100);
		expect(sent(bulk, FRAME_FILE_CHUNK)).toBe(10);
		await feedback(sender, { type: 'file_complete_ack', file_id: 4 });
		await feedback(sender, { type: 'transfer_complete_ack', files: 4, bytes: sizes.reduce((a, b) => a + b) });
		await done;
	});

	it('keeps thousands of small files below the frame limit of the receiver queue', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		const total = 3000;
		await feedback(sender, { type: 'manifest_ready' });
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session,
			items(Array.from({ length: total }, () => 0)), () => {});
		await vi.advanceTimersByTimeAsync(1_000);
		// MAX_QUEUED_RECEIVER_FRAMES in the receiver
		expect(dc.send.mock.calls.length).toBeLessThan(4096);
		const first = sent(dc, FRAME_FILE_COMPLETE);
		expect(first).toBeGreaterThan(1);
		expect(first).toBeLessThan(DEFAULT_HOST_CTRL_MAX_FRAMES);
		// One acknowledgment makes room for one file, without waiting for the rest.
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		await vi.advanceTimersByTimeAsync(10);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(first + 1);
		for (let id = 2; id <= total; id++) await feedback(sender, { type: 'file_complete_ack', file_id: id });
		await vi.advanceTimersByTimeAsync(1_000);
		expect(sent(dc, FRAME_FILE_COMPLETE)).toBe(total);
		await feedback(sender, { type: 'transfer_complete_ack', files: total, bytes: 0 });
		await done;
	});

	it('answers a receiver that asks for a sign', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		sender['controlDc'] = dc as unknown as RTCDataChannel;
		sender['controlSession'] = session;
		await feedback(sender, { type: 'ping' });
		await vi.advanceTimersByTimeAsync(1);
		expect(sent(dc, FRAME_CONTROL)).toBe(1);
	});

	it('ignores feedback about lanes and files that do not exist', async () => {
		const sender = new HostFileSender();
		const dc = channel();
		await feedback(sender, { type: 'manifest_ready' });
		const done = sender.sendFiles(pc, dc as unknown as RTCDataChannel, session, items([1]), () => {});
		await vi.advanceTimersByTimeAsync(200);
		const lanes = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [i - 5, 100 + i]));
		await feedback(sender, { type: 'progress', lane_auth_bytes: { ...lanes, 1e9: 5 } });
		expect([...sender['lastObservedLaneAuthBytes'].keys()]).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8]);
		// JSON turns 1e999 into Infinity.
		await sender.handleReceiverControlFrame(session,
			new TextEncoder().encode('{"type":"progress","lane_auth_bytes":{"3":1e999}}'));
		expect(sender['lastObservedLaneAuthBytes'].get(3)).toBe(108);
		for (const file_id of [2, -1, 1.5, 1e9]) await feedback(sender, { type: 'file_complete_ack', file_id });
		expect(sender['completedFileAckSet'].size).toBe(0);
		await feedback(sender, { type: 'file_complete_ack', file_id: 1 });
		expect(sender['completedFileAckSet'].size).toBe(1);
		await feedback(sender, { type: 'transfer_complete_ack', files: 1, bytes: 1 });
		await done;
	});

	it.each([[0, 1, true], [0, 0, true], [0, 2, false], [5, 1, false], [5, 0, true]])(
		'checks a resume at offset 0 of a %i byte file with chunk index %i', async (size, index, ok) => {
			const plan = await new HostFileSender()['validateResumeRequest'](
				{ completed_file_ids: [], current_file_id: 1, byte_offset: 0, expected_chunk_index: index, prefix_sha256_hex: '' },
				items([size]), 1000);
			expect(plan?.resumeChunkIndex).toBe(ok ? index : undefined);
		}
	);

	it('stops reading a partial file once the attempt is cancelled', async () => {
		const sender = new HostFileSender();
		const size = 3 * HASH_SLICE_BYTES;
		const update = vi.fn(async () => sender.cancel());
		const free = vi.fn(async () => {});
		const plan = await sender['validateResumeRequest'](
			{ completed_file_ids: [], current_file_id: 1, byte_offset: size, expected_chunk_index: 3, prefix_sha256_hex: 'a'.repeat(64) },
			[{ ...items([size])[0], file: new File([new Uint8Array(size)], 'a') }], HASH_SLICE_BYTES,
			async () => ({ update, snapshotHex: async () => 'a'.repeat(64), free }));
		expect(plan).toBeNull();
		expect(update).toHaveBeenCalledTimes(1);
		expect(free).toHaveBeenCalledTimes(1);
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
