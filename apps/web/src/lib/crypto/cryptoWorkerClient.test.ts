import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const fallback = vi.hoisted(() => vi.fn());
vi.mock('./p2pCrypto', () => ({ loadP2pCryptoWasm: fallback }));

const workers: MockWorker[] = [];
class MockWorker {
	onerror!: (error: { message: string }) => void;
	onmessage!: (message: { data: { id: number; ok: boolean } }) => void;
	terminate = vi.fn();
	postMessage = vi.fn();
	constructor() {
		workers.push(this);
	}
	ready() {
		this.onmessage({ data: { id: this.postMessage.mock.calls[0][0].id, ok: true } });
	}
}

describe('shared crypto startup', () => {
	beforeEach(() => {
		vi.resetModules();
		fallback.mockReset();
		workers.length = 0;
		vi.stubGlobal('Worker', MockWorker);
	});
	afterEach(() => vi.unstubAllGlobals());

	it('shares one worker between preflight and the room, and recovers after termination', async () => {
		const { loadAsyncCryptoEngine } = await import('./cryptoWorkerClient');
		const first = loadAsyncCryptoEngine();
		const second = loadAsyncCryptoEngine();
		expect(workers).toHaveLength(1);
		workers[0].ready();
		const engine = await first;
		expect(engine).toBe(await second);
		engine.terminate();
		const replacement = loadAsyncCryptoEngine();
		workers[1].ready();
		expect(await replacement).not.toBe(engine);
		engine.terminate();
		expect(await loadAsyncCryptoEngine()).toBe(await replacement);
		expect(workers).toHaveLength(2);
	});

	it('preserves the fallback in flight when the worker fails during initialization', async () => {
		const { loadAsyncCryptoEngine } = await import('./cryptoWorkerClient');
		fallback.mockResolvedValue({});
		const warmup = loadAsyncCryptoEngine();
		workers[0].onerror({ message: 'Module workers unavailable' });
		const submit = loadAsyncCryptoEngine();
		expect(workers).toHaveLength(1);
		expect(await warmup).toBe(await submit);
		expect((await submit).isWorkerBacked).toBe(false);
		expect(fallback).toHaveBeenCalledOnce();
	});

	it('lets a PIN retry start again after both worker and WASM startup stall', async () => {
		const { loadAsyncCryptoEngine } = await import('./cryptoWorkerClient');
		const { loadP2pCryptoWasm } = await vi.importActual<typeof import('./p2pCrypto')>('./p2pCrypto');
		const glue = location.origin + '/wasm/iced_crypto_wasm.js';
		vi.doMock(glue, () => ({ default: vi.fn() }));
		vi.doMock(glue + '?retry=1', () => ({ default: vi.fn() }));
		vi.spyOn(WebAssembly, 'validate').mockReturnValue(false);
		const download = vi.fn()
			.mockReturnValueOnce(new Promise<Response>(() => {}))
			.mockImplementation(() => new Promise((resolve) => setTimeout(() => resolve(new Response()), 13_000)));
		vi.stubGlobal('fetch', download);
		fallback.mockImplementation(loadP2pCryptoWasm);
		vi.useFakeTimers();
		try {
			const failed = vi.fn();
			void loadAsyncCryptoEngine().catch(failed);
			await vi.advanceTimersByTimeAsync(30_000);
			expect(workers[0].terminate).toHaveBeenCalledOnce();
			expect(failed).toHaveBeenCalledWith(expect.objectContaining({ message: expect.stringMatching(/timed out/) }));
			const retry = expect(loadAsyncCryptoEngine()).resolves.toMatchObject({ isWorkerBacked: false });
			workers[1].onerror({ message: 'Unavailable' });
			await vi.advanceTimersByTimeAsync(14_000);
			await retry;
			expect(download).toHaveBeenCalledTimes(2);
		} finally {
			vi.useRealTimers();
			vi.restoreAllMocks();
			vi.doUnmock(glue);
			vi.doUnmock(glue + '?retry=1');
		}
	});

	it('retries a rejected warmup when the user submits', async () => {
		const { loadAsyncCryptoEngine } = await import('./cryptoWorkerClient');
		fallback.mockRejectedValueOnce(new Error('offline'));
		const warmup = loadAsyncCryptoEngine();
		workers[0].onerror({ message: 'offline' });
		await expect(warmup).rejects.toThrow('offline');
		const submit = loadAsyncCryptoEngine();
		workers[1].ready();
		expect((await submit).isWorkerBacked).toBe(true);
	});
});
