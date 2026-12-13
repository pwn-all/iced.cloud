import type { PowChallenge, PowSolution } from '$lib/api';

export interface PowChallengeEnvelope {
	required: boolean;
	challenge?: PowChallenge | null;
}

export function generateClientSession(): string {
	const rnd = new Uint8Array(12);
	crypto.getRandomValues(rnd);
	return Array.from(rnd, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function solvePowInWorker(
	challenge: PowChallenge,
	maxMs = 20000,
	startNonce = 0
): Promise<PowSolution> {
	if (typeof Worker === 'undefined') {
		throw new Error('Browser Web Worker support is required for anti-spam verification.');
	}
	const worker = new Worker(new URL('$lib/workers/pow.worker.ts', import.meta.url), {
		type: 'module'
	});
	return new Promise((resolve, reject) => {
		worker.onmessage = (e: MessageEvent) => {
			worker.terminate();
			if (e.data?.ok && e.data?.solution) {
				resolve(e.data.solution as PowSolution);
			} else {
				reject(new Error(e.data?.error || 'Anti-spam proof verification timed out. Please retry.'));
			}
		};
		worker.onerror = () => {
			worker.terminate();
			reject(new Error('Anti-spam verification worker failed. Please retry.'));
		};
		worker.postMessage({ challenge, maxMs, startNonce });
	});
}
