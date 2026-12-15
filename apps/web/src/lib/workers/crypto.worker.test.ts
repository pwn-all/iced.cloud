// @vitest-environment node
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AsyncCryptoEngine } from '@lib/crypto/cryptoWorkerClient';

const loadWasm = vi.hoisted(() => vi.fn());
vi.mock('@lib/crypto/p2pCrypto', async (importOriginal) => ({
	...(await importOriginal<typeof import('@lib/crypto/p2pCrypto')>()),
	loadP2pCryptoWasm: loadWasm
}));

// Exercise the worker and client together with real transfer/detachment in both directions.
async function installLoopbackWorker() {
	let client: LoopbackWorker;
	const scope = {
		onmessage: (_event: { data: unknown }) => {},
		postMessage(data: unknown, transfer: Transferable[] = []) {
			client.onmessage({ data: structuredClone(data, { transfer }) });
		}
	};
	class LoopbackWorker {
		onmessage!: (event: { data: unknown }) => void;
		constructor() {
			client = this;
		}
		postMessage(data: unknown, transfer: Transferable[]) {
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
	methods: {
		open_frame_binary?: (wire: Uint8Array) => Uint8Array;
		open_frame?: (wire: Uint8Array) => Uint8Array;
	},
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

describe('opened frame ownership', () => {
	afterEach(() => {
		engine?.terminate();
		engine = undefined;
		vi.unstubAllGlobals();
		vi.resetModules();
	});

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
