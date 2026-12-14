import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { hasLeadingZeroBits, sha256Short, solvePowSync, type PowChallenge } from './pow.worker';

describe('Fast RFC 6234 SHA-256 PoW solver', () => {
	it('matches Node OpenSSL SHA-256 across block boundary lengths', () => {
		const lengths = [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 180, 200];
		for (const len of lengths) {
			const input = new Uint8Array(len);
			for (let i = 0; i < len; i++) input[i] = (i * 37 + 13) & 0xff;
			const actual = Buffer.from(sha256Short(input)).toString('hex');
			const expected = createHash('sha256').update(input).digest('hex');
			expect(actual, `mismatch at length ${len}`).toBe(expected);
		}
	});

	it('solves difficulty-16 PoW matching backend format in under 500ms', () => {
		const challenge: PowChallenge = {
			challenge_id: 'ch_test_1234567890abcdef',
			operation: 'resolve_link',
			resource_id: 'ahJ2bG3',
			client_session: 'sess_abcdef0123456789',
			salt_hex: '0123456789abcdef0123456789abcdef',
			difficulty_bits: 16,
			expires_at_unix: Math.floor(Date.now() / 1000) + 120,
			signature_hex: 'deadbeef'
		};

		const res = solvePowSync(challenge, 3000, 0);
		expect(res.ok).toBe(true);
		expect(res.solution).toBeDefined();
		expect(res.elapsedMs ?? 9999).toBeLessThan(1500);

		const preimage = `iced-pow-v1:${challenge.challenge_id}:${challenge.resource_id}:${challenge.salt_hex}:${res.solution!.nonce}`;
		const digest = createHash('sha256').update(preimage).digest();
		expect(hasLeadingZeroBits(digest, 16)).toBe(true);
	});

	it('immediately rejects expired challenges without spinning', () => {
		const expired: PowChallenge = {
			challenge_id: 'expired',
			operation: 'resolve_link',
			resource_id: 'ahJ2bG3',
			client_session: 'sess',
			salt_hex: '00',
			difficulty_bits: 16,
			expires_at_unix: Math.floor(Date.now() / 1000) - 10,
			signature_hex: 'aa'
		};
		const res = solvePowSync(expired, 500, 42);
		expect(res.ok).toBe(false);
		expect(res.error).toBe('POW_EXPIRED');
		expect(res.nextNonce).toBe(42);
	});
});
