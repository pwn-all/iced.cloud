import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { CHUNK_PAYLOAD_BYTES as chunk, FRAME_CONTROL, FRAME_FILE_CHUNK, HostFileSender, ReceiverFileSaver } from './transferEngine';
import { relayFileReader, tcpFeedbackDelay, tcpQueueCeiling } from './relayFlow';

const KiB = 1024;

afterEach(() => {
	vi.restoreAllMocks();
	vi.useRealTimers();
});

function receiver(protocol: 'tls' | 'tcp' | 'udp') {
	vi.useFakeTimers();
	const saver = new ReceiverFileSaver(null);
	const size = 32 * chunk;
	const entry = { file_id: 1, relative_path: 'file', size, mime_type: null, sha256_hex: null };
	saver['manifest'] = { protocol_version: 1, total_bytes: size, total_files: 1, entries: [entry] };
	saver['entryById'].set(1, entry);
	saver['currentFileId'] = 1;
	saver['cachedConn'] = {
		connectionType: 'Secure Relay', localRelayProtocol: protocol, rttMs: 319,
		transportDetail: protocol === 'udp' ? 'TURN UDP' : 'TURN TCP/TLS'
	};
	const send = vi.fn();
	const dc = { readyState: 'open', send } as unknown as RTCDataChannel;
	const session = {
		getTxControlSeq: () => 0n,
		sealFrame: async (_type: number, _id: number, _index: bigint, _flags: number, data: Uint8Array) => data
	} as unknown as AsyncTransferSession;
	saver['activePrimaryDc'] = dc;
	saver['activePrimarySession'] = session;
	const receive = (index: number) => saver['handleOpenedFrame'](
		{} as RTCPeerConnection, dc, session,
		{ frame_type: FRAME_FILE_CHUNK, file_id: 1, seq: index, chunk_index: index, flags: 0 },
		new Uint8Array(chunk), async () => {}, () => {}, () => {}, 1
	);
	const feedback = () => send.mock.calls.map(([data]) => JSON.parse(new TextDecoder().decode(data)));
	return { saver, dc, session, receive, feedback };
}

describe('relay feedback', () => {
	it('returns credit for bulk frames that beat resume acceptance', async () => {
		const { saver, dc, session, receive, feedback } = receiver('tcp');
		await receive(0);
		await saver.suspendForReconnect();
		for (let i = 1; i <= 8; i++) await receive(i);
		expect(feedback()).toHaveLength(0);
		await saver['handleOpenedFrame'](
			{} as RTCPeerConnection, dc, session,
			{ frame_type: FRAME_CONTROL, file_id: 0, seq: 0, chunk_index: 0, flags: 0 },
			new TextEncoder().encode('{"type":"resume_accepted"}'), async () => {}, () => {}, () => {}
		);
		expect(feedback()).toMatchObject([{
			type: 'credit', bytes: 8 * chunk, authenticated_total: 9 * chunk, contiguous_chunk_index: 9
		}]);
	});

	it.each([['tcp', 40], ['tls', 40], ['udp', 150]] as const)(
		'coalesces %s from the first pending frame for %i ms',
		async (protocol, delay) => {
			const { receive, feedback } = receiver(protocol);
			await receive(0);
			await vi.advanceTimersByTimeAsync(delay - 1);
			await receive(1);
			expect(feedback()).toHaveLength(0);
			await vi.advanceTimersByTimeAsync(1);
			expect(feedback()).toMatchObject([{ type: 'credit', bytes: 2 * chunk }]);
		}
	);

	it('scales the deadline with RTT and bounds unknown or very slow paths', () => {
		expect([1, 68, 175, 319, null, 0].map(tcpFeedbackDelay)).toEqual([12, 14, 35, 40, 40, 40]);
	});

	it('merges nearby small gap closures without deferring the earliest deadline', async () => {
		const { receive, feedback } = receiver('tcp');
		await receive(1);
		await receive(0);
		expect(feedback()).toMatchObject([{ bytes: 2 * chunk }]);
		await vi.advanceTimersByTimeAsync(2);
		await receive(3);
		await receive(2);
		await vi.advanceTimersByTimeAsync(5);
		await receive(5);
		await receive(4);
		expect(feedback()).toHaveLength(1);
		await vi.advanceTimersByTimeAsync(1);
		expect(feedback()).toMatchObject([{ bytes: 2 * chunk }, { bytes: 4 * chunk }]);
		await vi.advanceTimersByTimeAsync(80);
		expect(feedback()).toHaveLength(2);
	});

	it('reports unique out-of-order bytes early and grants them once on gap closure', async () => {
		const { receive, feedback } = receiver('tcp');
		for (let i = 1; i <= 8; i++) await receive(i);
		await receive(8);
		expect(feedback()).toHaveLength(0);
		await receive(9);
		expect(feedback()).toMatchObject([{
			type: 'progress', bytes: 0, authenticated_total: 9 * chunk, received_total: 0,
			sack_base: 0, lane_auth_bytes: { '1': 9 * chunk }
		}]);
		await receive(0);
		await vi.advanceTimersByTimeAsync(200);
		expect(feedback()).toHaveLength(2);
		expect(feedback()[1]).toMatchObject({
			type: 'credit', bytes: 10 * chunk, contiguous_chunk_index: 10, reorder_bytes: 0
		});
	});

	it('releases SACKed frames without moving the contiguous frontier or returning reorder credit', async () => {
		const { receive, feedback } = receiver('tcp');
		const host = new HostFileSender();
		const session = {
			openFrame: async (plaintext: Uint8Array) => ({ header: { frame_type: FRAME_CONTROL }, plaintext })
		} as unknown as AsyncTransferSession;
		const sendFeedback = (index: number) => host.handleReceiverControlFrame(
			session, new TextEncoder().encode(JSON.stringify(feedback()[index]))
		);
		host['flowCreditBytes'] = 0;
		for (let i = 0; i < 10; i++) {
			const key = '1:' + i;
			host['outstandingChunks'].set(key, {
				key, fileId: 1, chunkIndex: i, bytes: new Uint8Array(chunk), isFinal: false,
				firstSentAt: 0, lastSentAt: 0, lastLaneId: 1, attempts: 1
			});
			if (i > 0) await receive(i);
		}
		await sendFeedback(0);
		expect([...host['outstandingChunks'].keys()]).toEqual(['1:0']);
		expect(host['outstandingChunks'].count(1)).toBe(1);
		expect(host['receiverContiguousChunkIndex']).toBe(0);
		expect(host['flowCreditBytes']).toBe(0);
		await receive(0);
		await sendFeedback(1);
		expect(host['outstandingChunks'].size).toBe(0);
		expect(host['receiverContiguousChunkIndex']).toBe(10);
		expect(host['flowCreditBytes']).toBe(10 * chunk);
		host.cancel();
	});

	it('keeps the immediate contiguous grant and cancels its fallback timer', async () => {
		const { receive, feedback } = receiver('tls');
		for (let i = 0; i < 16; i++) await receive(i);
		expect(feedback()).toHaveLength(0);
		await receive(16);
		await vi.advanceTimersByTimeAsync(200);
		expect(feedback()).toMatchObject([{ type: 'credit', bytes: 17 * chunk }]);
	});

	it('announces the larger windows once per connection when relay lanes rejoin', async () => {
		const { saver, dc, session, feedback } = receiver('tls');
		await saver.enableRelayLimits(dc, session);
		await saver.suspendForReconnect();
		const next = { ...dc };
		await saver.sendResumeRequest(next, session);
		await saver.enableRelayLimits(next, session);
		await saver.enableRelayLimits(next, session);
		const limits = { type: 'relay_limits', initial_credit_bytes: 16 * 1024 * KiB, max_reorder_bytes: 16 * 1024 * KiB };
		expect(feedback()).toMatchObject([limits, { type: 'resume_request' }, limits]);
	});

	it('does not restore a failed control grant into a replacement session', async () => {
		const { saver, session, receive } = receiver('tls');
		await receive(0);
		vi.spyOn(session, 'sealFrame').mockImplementationOnce(async () => {
			saver['activePrimarySession'] = {} as AsyncTransferSession;
			throw new Error('old session closed');
		});
		await vi.advanceTimersByTimeAsync(50);
		expect(saver['creditAccumBytes']).toBe(0);
	});
});

describe('TCP relay queue and pacing', () => {
	it('bounds all six roaming queues and preserves capacity on faster paths', () => {
		const rates = [223, 197, 214, 197, 214, 170];
		const floors = [315, 330, 325, 377, 312, 315];
		expect(rates.map((rate, i) => tcpQueueCeiling(rate * KiB, floors[i]) / KiB))
			.toEqual([48, 32, 48, 32, 48, 32]);
		expect(tcpQueueCeiling(982 * KiB, 59)).toBe(112 * KiB);
		expect(tcpQueueCeiling(754 * KiB, 220)).toBe(96 * KiB);
		expect(tcpQueueCeiling(4 * 1024 * KiB, 315)).toBe(112 * KiB);
	});

	it('filters short rate dips and keeps two frames until sustained recovery on long paths', () => {
		const cap = (rate: number, peak: number, prev: number, rtt = 390) =>
			tcpQueueCeiling(rate * KiB, rtt, peak * KiB, prev * KiB) / KiB;
		expect(cap(150, 400, 48)).toBe(48);
		expect(cap(150, 180, 48, 120)).toBe(48);
		expect(cap(150, 180, 48)).toBe(32);
		expect(cap(215, 230, 32)).toBe(32);
		expect(cap(245, 245, 32)).toBe(48);
		expect(cap(0, 0, 48)).toBe(48);
	});

	it('only probes on fresh, confirmed delivery with available room', () => {
		const host = new HostFileSender();
		const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0 });
		host.attachLane(1, {} as RTCPeerConnection, dc as RTCDataChannel, {} as AsyncTransferSession);
		const lane = host['lanes'].get(1)!;
		host['flowCreditBytes'] = 3674 * KiB;
		Object.assign(lane, {
			lastPacingAdjustAt: 0, lastAuthProgressAt: 250, minRttMs: 59, highWater: 112 * KiB,
			recentAuthRateBps: 982 * KiB, pacingRateBps: 1024 * KiB,
			ackLatenciesMs: Array(8).fill(185)
		});
		const tick = (now: number) => host['adjustTcpPacing'](lane, now, 59, 0, false, true);
		tick(300);
		expect(lane.pacingRateBps).toBe(1536 * KiB);
		tick(600);
		expect(lane.pacingRateBps).toBe(1536 * KiB);
		lane.lastAuthProgressAt = 700;
		dc.bufferedAmount = lane.highWater;
		tick(800);
		expect(lane.pacingRateBps).toBe(1536 * KiB);
		host.cancel();
	});

	it('reports simultaneous buffer pressure across scaling intervals', () => {
		const host = new HostFileSender();
		const clock = vi.spyOn(performance, 'now').mockReturnValue(300);
		host['recordBlockedSample'](100, 'pace', 5 / 6);
		host.getScalingSnapshot();
		expect(host['lastBufferShare']).toBe(83);
		host['recordBlockedSample'](400, 'buffer', 1);
		clock.mockReturnValue(500);
		host.getScalingSnapshot();
		expect(host['lastBufferShare']).toBe(92);
		host.cancel();
	});
});

describe('aligned relay file reads', () => {
	it('prefetches one block, preserves byte order and returns a short tail once', async () => {
		const bytes = Uint8Array.from({ length: 3 * 16 * 256 + 73 }, (_, i) => i % 251);
		const slice = vi.fn((a: number, b: number) => ({
			arrayBuffer: async () => bytes.slice(a, b).buffer
		}));
		const reader = relayFileReader({ size: bytes.length, slice } as unknown as Blob, 256);
		expect(slice).not.toHaveBeenCalled();
		const first = await reader.read();
		expect(slice).toHaveBeenCalledTimes(2);
		expect(first.value).toEqual(bytes.slice(0, 4096));
		for (let i = 1; i <= 3; i++) {
			const part = await reader.read();
			expect(part.value).toEqual(bytes.slice(i * 4096, (i + 1) * 4096));
		}
		expect((await reader.read()).done).toBe(true);
		expect(slice).toHaveBeenCalledTimes(4);
	});

	it('surfaces a speculative read failure only when consuming the failed block', async () => {
		const blob = {
			size: 8192,
			slice: (a: number) => ({
				arrayBuffer: async () => {
					if (a) throw new Error('read failed');
					return new ArrayBuffer(4096);
				}
			})
		} as unknown as Blob;
		const reader = relayFileReader(blob, 256);
		expect((await reader.read()).value?.byteLength).toBe(4096);
		await expect(reader.read()).rejects.toThrow('read failed');
	});

	it('does not prefetch again if the source resumes after cancellation', async () => {
		const buffer = new ArrayBuffer(4096);
		const slice = vi.fn(() => ({ arrayBuffer: async () => buffer }));
		const reader = relayFileReader({ size: 8192, slice } as unknown as Blob, 256);
		const late = reader.read();
		await reader.cancel();
		expect((await late).done).toBe(true);
		expect((await reader.read()).done).toBe(true);
		expect(slice).toHaveBeenCalledOnce();
	});

	it('rejects truncated snapshots before sending a partial block', async () => {
		const blob = { size: 4096, slice: () => ({ arrayBuffer: async () => new ArrayBuffer(31) }) };
		await expect(relayFileReader(blob as unknown as Blob, 256).read()).rejects.toThrow('Incomplete');
	});
});
