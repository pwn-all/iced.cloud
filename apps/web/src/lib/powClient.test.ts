import { afterEach, expect, it, vi } from 'vitest';
import { generateClientSession, solvePowInWorker } from './powClient';

const challenge = {
	challenge_id: 'c', operation: 'resolve_link', resource_id: 'abc', client_session: 's',
	salt_hex: '01', difficulty_bits: 12, expires_at_unix: 123, signature_hex: '02'
};

afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

it('preserves leading zeroes in the 12-byte session identifier', () => {
	vi.spyOn(crypto, 'getRandomValues').mockImplementation((bytes) => {
		(bytes as Uint8Array).set([0, 1, 15, 16, 255, 254, 2, 3, 4, 5, 6, 7]);
		return bytes;
	});
	expect(generateClientSession()).toBe('00010f10fffe020304050607');
});

function mockWorker() {
	const worker = { postMessage: vi.fn(), terminate: vi.fn(), onmessage: (_: { data: unknown }) => {}, onerror: () => {} };
	vi.stubGlobal('Worker', class { constructor() { return worker; } });
	return worker;
}

it('forwards the retry budget and nonce and stops the worker on success', async () => {
	const worker = mockWorker();
	const result = solvePowInWorker(challenge, 500, 8192);
	expect(worker.postMessage).toHaveBeenCalledWith({ challenge, maxMs: 500, startNonce: 8192 });
	const solution = { challenge, nonce: 9001 };
	worker.onmessage({ data: { ok: true, solution } });
	await expect(result).resolves.toEqual(solution);
	expect(worker.terminate).toHaveBeenCalledOnce();
});

it.each([
	[{ ok: false, error: 'POW_INVALID' }, 'POW_INVALID'],
	[{ ok: true }, 'timed out'],
	[null, 'worker failed']
] as const)('rejects failed or incomplete worker replies (%s)', async (data, error) => {
	const worker = mockWorker();
	const result = solvePowInWorker(challenge);
	if (data) worker.onmessage({ data });
	else worker.onerror();
	await expect(result).rejects.toThrow(error);
	expect(worker.terminate).toHaveBeenCalledOnce();
});

it('explains why verification is unavailable without workers', async () => {
	vi.stubGlobal('Worker', undefined);
	await expect(solvePowInWorker(challenge)).rejects.toThrow(/Web Worker support is required/);
});
