// High-speed Web Worker for non-blocking Mini Proof-of-Work SHA-256 verification.
// Uses synchronous RFC 6234 SHA-256 (10-40x faster than per-nonce async WebCrypto IPC)
// so difficulty 16 (~65k hashes) resolves in ~80-200ms without blocking the UI.
// Matches backend `crates/security/src/pow.rs`:
// SHA-256("iced-pow-v1:" + challenge_id + ":" + resource_id + ":" + salt_hex + ":" + nonce)

export interface PowChallenge {
	challenge_id: string;
	operation: string;
	resource_id: string;
	client_session: string;
	salt_hex: string;
	difficulty_bits: number;
	expires_at_unix: number;
	signature_hex: string;
}

export interface PowWorkerResult {
	ok: boolean;
	solution?: { challenge: PowChallenge; nonce: number };
	elapsedMs?: number;
	error?: string;
	nextNonce?: number;
}

const K = new Uint32Array([
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const W = new Uint32Array(64);
const BLOCK = new Uint8Array(256); // Fits full prefix + ASCII nonce + padding (<= 192 bytes)
const DIGEST = new Uint8Array(32);

function sha256Into(dataLen: number): void {
	let h0 = 0x6a09e667;
	let h1 = 0xbb67ae85;
	let h2 = 0x3c6ef372;
	let h3 = 0xa54ff53a;
	let h4 = 0x510e527f;
	let h5 = 0x9b05688c;
	let h6 = 0x1f83d9ab;
	let h7 = 0x5be0cd19;

	// Pad in-place inside BLOCK
	const bitLen = dataLen * 8;
	BLOCK[dataLen] = 0x80;
	const paddedLen = ((dataLen + 9 + 63) >> 6) << 6;
	for (let i = dataLen + 1; i < paddedLen - 8; i++) BLOCK[i] = 0;
	// Big-endian 64-bit length (dataLen < 256 so high 32 bits are 0)
	BLOCK[paddedLen - 8] = 0;
	BLOCK[paddedLen - 7] = 0;
	BLOCK[paddedLen - 6] = 0;
	BLOCK[paddedLen - 5] = 0;
	BLOCK[paddedLen - 4] = (bitLen >>> 24) & 0xff;
	BLOCK[paddedLen - 3] = (bitLen >>> 16) & 0xff;
	BLOCK[paddedLen - 2] = (bitLen >>> 8) & 0xff;
	BLOCK[paddedLen - 1] = bitLen & 0xff;

	for (let offset = 0; offset < paddedLen; offset += 64) {
		for (let i = 0; i < 16; i++) {
			const j = offset + (i << 2);
			W[i] = ((BLOCK[j] << 24) | (BLOCK[j + 1] << 16) | (BLOCK[j + 2] << 8) | BLOCK[j + 3]) >>> 0;
		}
		for (let i = 16; i < 64; i++) {
			const w15 = W[i - 15];
			const w2 = W[i - 2];
			const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
			const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
			W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
		}

		let a = h0;
		let b = h1;
		let c = h2;
		let d = h3;
		let e = h4;
		let f = h5;
		let g = h6;
		let h = h7;

		for (let i = 0; i < 64; i++) {
			const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
			const ch = (e & f) ^ (~e & g);
			const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
			const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const temp2 = (S0 + maj) >>> 0;

			h = g;
			g = f;
			f = e;
			e = (d + temp1) >>> 0;
			d = c;
			c = b;
			b = a;
			a = (temp1 + temp2) >>> 0;
		}

		h0 = (h0 + a) >>> 0;
		h1 = (h1 + b) >>> 0;
		h2 = (h2 + c) >>> 0;
		h3 = (h3 + d) >>> 0;
		h4 = (h4 + e) >>> 0;
		h5 = (h5 + f) >>> 0;
		h6 = (h6 + g) >>> 0;
		h7 = (h7 + h) >>> 0;
	}

	const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
	for (let i = 0; i < 8; i++) {
		const v = hs[i];
		const j = i << 2;
		DIGEST[j] = (v >>> 24) & 0xff;
		DIGEST[j + 1] = (v >>> 16) & 0xff;
		DIGEST[j + 2] = (v >>> 8) & 0xff;
		DIGEST[j + 3] = v & 0xff;
	}
}

export function sha256Short(input: Uint8Array): Uint8Array {
	if (input.byteLength > 240) {
		throw new Error('Input exceeds fast PoW buffer');
	}
	BLOCK.set(input, 0);
	sha256Into(input.byteLength);
	return DIGEST.slice();
}

export function hasLeadingZeroBits(bytes: Uint8Array, bits: number): boolean {
	const fullBytes = bits >> 3;
	const remBits = bits & 7;
	for (let i = 0; i < fullBytes; i++) {
		if (bytes[i] !== 0) return false;
	}
	if (remBits > 0) {
		const mask = (0xff << (8 - remBits)) & 0xff;
		if ((bytes[fullBytes] & mask) !== 0) return false;
	}
	return true;
}

export function solvePowSync(
	challenge: PowChallenge,
	maxMs = 6000,
	startNonce = 0
): PowWorkerResult {
	if (challenge.expires_at_unix * 1000 <= Date.now()) {
		return { ok: false, error: 'POW_EXPIRED', nextNonce: startNonce };
	}

	const prefix = `iced-pow-v1:${challenge.challenge_id}:${challenge.resource_id}:${challenge.salt_hex}:`;
	const prefixBytes = new TextEncoder().encode(prefix);
	if (prefixBytes.byteLength > 200) {
		return { ok: false, error: 'POW_INVALID', nextNonce: startNonce };
	}
	BLOCK.set(prefixBytes, 0);
	const prefixLen = prefixBytes.byteLength;
	const started = performance.now();

	for (let nonce = startNonce; nonce < Number.MAX_SAFE_INTEGER; nonce++) {
		if ((nonce & 4095) === 0 && nonce > startNonce) {
			if (performance.now() - started > maxMs) {
				return { ok: false, error: 'POW_TIMEOUT', nextNonce: nonce };
			}
		}

		// Write ASCII decimal nonce directly into BLOCK after prefix
		const s = nonce.toString();
		const sLen = s.length;
		for (let i = 0; i < sLen; i++) {
			BLOCK[prefixLen + i] = s.charCodeAt(i);
		}

		sha256Into(prefixLen + sLen);
		if (hasLeadingZeroBits(DIGEST, challenge.difficulty_bits)) {
			return {
				ok: true,
				solution: { challenge, nonce },
				elapsedMs: Math.round(performance.now() - started)
			};
		}
	}

	return { ok: false, error: 'POW_EXHAUSTED', nextNonce: startNonce };
}

if (typeof self !== 'undefined' && typeof self.postMessage === 'function') {
	self.onmessage = (
		event: MessageEvent<{ challenge: PowChallenge; maxMs?: number; startNonce?: number }>
	) => {
		const { challenge, maxMs = 6000, startNonce = 0 } = event.data;
		self.postMessage(solvePowSync(challenge, maxMs, startNonce));
	};
}
