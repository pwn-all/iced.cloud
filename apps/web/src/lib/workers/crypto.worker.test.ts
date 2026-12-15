// @vitest-environment node
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AsyncCryptoEngine, AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import type { WasmTransferSessionInstance } from '@lib/crypto/p2pCrypto';
import { CHUNK_PAYLOAD_BYTES, FRAME_CONTROL, FRAME_FILE_CHUNK } from '@lib/webrtc/protocolFrames';

const loadWasm = vi.hoisted(() => vi.fn());
vi.mock('@lib/crypto/p2pCrypto', async (importOriginal) => ({
	...(await importOriginal<typeof import('@lib/crypto/p2pCrypto')>()),
	loadP2pCryptoWasm: loadWasm
}));

const requests = vi.fn();
const replies = vi.fn();

// Exercise the worker and client together with real transfer/detachment in both directions.
async function installLoopbackWorker() {
	let client: LoopbackWorker;
	const scope = {
		onmessage: (_event: { data: unknown }) => {},
		postMessage(data: unknown, transfer: Transferable[] = []) {
			replies(data, transfer);
			client.onmessage({ data: structuredClone(data, { transfer }) });
		}
	};
	class LoopbackWorker {
		onmessage!: (event: { data: unknown }) => void;
		constructor() {
			client = this;
		}
		postMessage(data: unknown, transfer: Transferable[]) {
			requests(data, transfer);
			scope.onmessage({ data: structuredClone(data, { transfer }) });
		}
		terminate() {}
	}
	vi.stubGlobal('self', scope);
	vi.stubGlobal('Worker', LoopbackWorker);
	await import('./crypto.worker');
}

let engine: AsyncCryptoEngine | undefined;
async function startSession(
	methods: Partial<WasmTransferSessionInstance>,
	worker = true
) {
	const session = { sas_code: () => '', session_id_hex: () => '', ...methods };
	loadWasm.mockResolvedValue({
		WasmHostHandshake: {
			respond: () => ({ server_hello_json: () => '', finish: () => session, free: () => {} })
		}
	});
	if (worker) await installLoopbackWorker();
	else vi.stubGlobal('Worker', undefined);
	const { loadAsyncCryptoEngine } = await import('@lib/crypto/cryptoWorkerClient');
	engine = await loadAsyncCryptoEngine();
	expect(engine.isWorkerBacked).toBe(worker);
	const handshake = await engine.hostHandshakeRespond('', '', '', '', '');
	return handshake.finish('');
}

afterEach(() => {
	engine?.terminate();
	engine = undefined;
	requests.mockReset();
	replies.mockReset();
	vi.unstubAllGlobals();
	vi.resetModules();
});

describe('opened frame ownership', () => {
	it('transfers an owned wire and the exact packed allocation, retaining only the payload view', async () => {
		const packed = new Uint8Array(26);
		packed[0] = 2;
		packed.set([4, 5, 6], 23);
		const session = await startSession({
			open_frame_binary(wire) {
				expect([...wire]).toEqual([1, 2]);
				return packed;
			}
		});
		const wire = new Uint8Array([1, 2]);
		const { header, plaintext } = await session.openFrame(wire, { transferOwnership: true });
		expect(wire.byteLength).toBe(0);
		expect(packed.byteLength).toBe(0);
		expect(header.frame_type).toBe(2);
		expect(plaintext.byteOffset).toBe(23);
		expect([...plaintext]).toEqual([4, 5, 6]);
	});

	it('isolates borrowed, sliced and shared inputs and never transfers unrelated WASM bytes', async () => {
		const backing = new Uint8Array(27).fill(99);
		const packed = backing.subarray(1, 26);
		const session = await startSession({
			open_frame_binary(wire) {
				packed.set(wire, 23);
				return packed;
			}
		});
		const borrowed = new Uint8Array([1, 2]);
		const sliced = new Uint8Array([9, 3, 4, 9]);
		const shared = new Uint8Array(new SharedArrayBuffer(2));
		shared.set([5, 6]);
		const first = await session.openFrame(borrowed);
		const second = await session.openFrame(sliced.subarray(1, 3), { transferOwnership: true });
		const third = await session.openFrame(shared, { transferOwnership: true });
		expect([...borrowed]).toEqual([1, 2]);
		expect([...sliced]).toEqual([9, 3, 4, 9]);
		expect(backing.byteLength).toBe(27);
		expect(first.plaintext.buffer.byteLength).toBe(25);
		expect([...first.plaintext]).toEqual([1, 2]);
		expect([...second.plaintext]).toEqual([3, 4]);
		expect([...third.plaintext]).toEqual([5, 6]);
	});

	it('isolates a shared WASM view on the main thread when Workers are unavailable', async () => {
		const packed = new Uint8Array(new SharedArrayBuffer(24));
		packed[23] = 8;
		const session = await startSession({ open_frame_binary: () => packed }, false);
		const { plaintext } = await session.openFrame(new Uint8Array([1]), { transferOwnership: true });
		packed[23] = 9;
		expect(plaintext.buffer).toBeInstanceOf(ArrayBuffer);
		expect([...plaintext]).toEqual([8]);
	});

	it('preserves the JSON fallback with a variable offset and empty plaintext', async () => {
		const json = new TextEncoder().encode(JSON.stringify({ frame_type: 7 }));
		const packed = new Uint8Array(4 + json.byteLength);
		new DataView(packed.buffer).setUint32(0, json.byteLength);
		packed.set(json, 4);
		const session = await startSession({ open_frame: () => packed });
		const { header, plaintext } = await session.openFrame(new Uint8Array([1]));
		expect(header.frame_type).toBe(7);
		expect(plaintext.byteOffset).toBe(4 + json.byteLength);
		expect(plaintext.byteLength).toBe(0);
	});
});

async function startLanes(count: number) {
	const session = await startSession({
		derive_lane(laneId) {
			let data = BigInt(laneId * 10);
			let control = BigInt(laneId);
			return {
				sas_code: () => '',
				session_id_hex: () => '',
				tx_data_seq: () => data,
				tx_control_seq: () => control,
				seal_frame(type, file, chunk, flags, bytes) {
					if (file === 0) throw new Error('Invalid file');
					if (type === FRAME_FILE_CHUNK) data++;
					else control++;
					return Uint8Array.of(laneId, file, Number(chunk), flags, ...bytes);
				},
				seal_rekey_and_ratchet() {
					data = control = 0n;
					return Uint8Array.of(laneId);
				},
				rekey_epoch: vi.fn(),
				open_frame: vi.fn(),
				derive_lane: vi.fn(),
				free: vi.fn()
			};
		}
	});
	const lanes = await Promise.all(
		Array.from({ length: count }, (_, i) => session.deriveLane((i % 8) + 1, Math.floor(i / 8)))
	);
	requests.mockClear();
	replies.mockClear();
	return lanes;
}

function seal(lane: AsyncTransferSession, bytes = Uint8Array.of(1)) {
	return lane.sealFrame(FRAME_FILE_CHUNK, 5, 6n, 1, bytes);
}

describe('independent data seals', () => {
	it('uses one RPC and transfers exact snapshots and results for concurrent lanes', async () => {
		const [a, b] = await startLanes(2);
		const source = Uint8Array.of(9, 4, 5, 9);
		const first = seal(a, source.subarray(1, 3));
		const second = b.sealFrame(FRAME_FILE_CHUNK, 7, 8n, 0, source);
		source.fill(0);
		expect([...source]).toEqual([0, 0, 0, 0]);
		expect(requests).not.toHaveBeenCalled();
		const wires = await Promise.all([first, second]);
		expect(wires).toEqual([Uint8Array.of(1, 5, 6, 1, 4, 5), Uint8Array.of(2, 7, 8, 0, 9, 4, 5, 9)]);
		expect([a.getTxDataSeq(), a.getTxControlSeq()]).toEqual([11n, 1n]);
		expect([b.getTxDataSeq(), b.getTxControlSeq()]).toEqual([21n, 2n]);
		expect(requests).toHaveBeenCalledOnce();
		expect(requests.mock.calls[0][0].op).toBe('sessions_seal_frames');
		expect(replies).toHaveBeenCalledOnce();
		for (const [, transfer] of [requests.mock.calls[0], replies.mock.calls[0]]) {
			expect(transfer).toHaveLength(2);
			for (const buffer of transfer) expect(buffer.byteLength).toBe(0);
		}
	});

	it('keeps successful wires and sequence counters on either side of a failed seal', async () => {
		const [a, b, c] = await startLanes(3);
		const results = await Promise.allSettled([
			seal(a),
			b.sealFrame(FRAME_FILE_CHUNK, 0, 6n, 1, Uint8Array.of(2)),
			seal(c)
		]);
		expect(requests).toHaveBeenCalledOnce();
		expect(results).toEqual([
			{ status: 'fulfilled', value: Uint8Array.of(1, 5, 6, 1, 1) },
			{ status: 'rejected', reason: new Error('Invalid file') },
			{ status: 'fulfilled', value: Uint8Array.of(3, 5, 6, 1, 1) }
		]);
		expect([a.getTxDataSeq(), b.getTxDataSeq(), c.getTxDataSeq()]).toEqual([11n, 0n, 31n]);
	});

	it('settles unaffected callers even when one result is missing', async () => {
		const [a, b] = await startLanes(2);
		replies.mockImplementationOnce((reply) => { reply.result[0] = null; });
		const results = await Promise.allSettled([seal(a), seal(b)]);
		expect(results[0].status).toBe('rejected');
		expect(results[1].status).toBe('fulfilled');
		expect(b.getTxDataSeq()).toBe(21n);
	});

	it('flushes before repeated handles, control, explicit batches, rekeys and free', async () => {
		const [a, b] = await startLanes(2);
		await Promise.all([
			seal(a),
			seal(b),
			seal(a),
			a.sealFrame(FRAME_CONTROL, 1, 0n, 0, new Uint8Array()),
			seal(a),
			a.sealFrameBatch([
				{ frameType: FRAME_FILE_CHUNK, fileId: 1, chunkIndex: 1n, flags: 0, plaintext: Uint8Array.of(1) }
			]),
			seal(a),
			seal(b),
			a.sealRekeyAndRatchet(),
			seal(b),
			b.free()
		]);
		expect(requests.mock.calls.map(([req]) => req.op)).toEqual([
			'sessions_seal_frames', 'session_seal_frame', 'session_seal_frame',
			'session_seal_frame', 'session_seal_batch',
			'sessions_seal_frames', 'session_rekey',
			'session_seal_frame', 'session_free'
		]);
		expect([a.getTxDataSeq(), a.getTxControlSeq()]).toEqual([0n, 0n]);
		expect(b.getTxDataSeq()).toBe(23n);
	});

	it('flushes eight chunks immediately and keeps oversized frames out of the queue', async () => {
		const lanes = await startLanes(10);
		const seals = lanes.map((lane) => seal(lane));
		expect(requests).toHaveBeenCalledOnce();
		const oversized = seal(lanes[0], new Uint8Array(CHUNK_PAYLOAD_BYTES + 1));
		expect(requests.mock.calls.map(([, transfers]) => transfers.length)).toEqual([8, 2, 1]);
		await Promise.all([...seals, oversized]);
	});

	it('rejects all queued callers on shutdown without posting their bytes', async () => {
		const [a, b] = await startLanes(2);
		const seals = [seal(a), seal(b)];
		engine!.terminate();
		for (const pending of seals) await expect(pending).rejects.toThrow('Crypto worker terminated');
		expect(requests).not.toHaveBeenCalled();
	});

	it('rejects every caller after a failed post and allows a subsequent seal', async () => {
		const [a, b] = await startLanes(2);
		requests.mockImplementationOnce(() => { throw new Error('post failed'); });
		const seals = [seal(a), seal(b)];
		for (const pending of seals) await expect(pending).rejects.toThrow('post failed');
		await seal(a);
		expect(a.getTxDataSeq()).toBe(11n);
		expect(requests.mock.calls[1][0].op).toBe('session_seal_frame');
	});
});
