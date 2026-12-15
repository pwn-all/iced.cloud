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
