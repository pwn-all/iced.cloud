import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
	generateRandomPin,
	isValidAdminSecret,
	isValidPublicId,
	parseLinkFragment,
	parseRoomFragment,
	validatePinOrPassword
} from './p2pCrypto';
import { sanitizeLocalPath } from '../webrtc/transferEngine';

describe('Base58 identifiers & fragment parsing', () => {
	it('accepts valid 7-char Base58 IDs and rejects forbidden chars 0, O, I, l', () => {
		expect(isValidPublicId('ahJ2bG3')).toBe(true);
		expect(isValidPublicId('p4Xn8Ws')).toBe(true);
		expect(isValidPublicId('0hJ2bG3')).toBe(false);
		expect(isValidPublicId('OhJ2bG3')).toBe(false);
		expect(isValidPublicId('IhJ2bG3')).toBe(false);
		expect(isValidPublicId('lhJ2bG3')).toBe(false);
		expect(isValidPublicId('short')).toBe(false);
		expect(isValidPublicId('toolong1')).toBe(false);
	});

	it('parses public and private capability link fragments cleanly', () => {
		expect(parseLinkFragment('#ahJ2bG3')).toEqual({ id: 'ahJ2bG3', adminSecret: null });
		const secret = 'a'.repeat(44);
		expect(parseLinkFragment(`#ahJ2bG3!${secret}`)).toEqual({
			id: 'ahJ2bG3',
			adminSecret: secret
		});
		expect(parseLinkFragment('#ahJ2bG3!tooshort')).toBeNull();
		expect(parseLinkFragment('#0hJ2bG3')).toBeNull();
		expect(parseRoomFragment('#p4Xn8Ws')).toBe('p4Xn8Ws');
		expect(parseRoomFragment('#p4Xn8W0')).toBeNull();
		expect(isValidAdminSecret(secret)).toBe(true);
	});
});

describe('PIN and password policy', () => {
	it('rejects all mandatory weak PINs and common passwords', () => {
		const weakPins = [
			'000000',
			'111111',
			'222222',
			'123456',
			'654321',
			'123123',
			'112233',
			'121212',
			'12345'
		];
		for (const pin of weakPins) {
			expect(validatePinOrPassword(pin, 'pin').valid, `PIN ${pin} should fail`).toBe(false);
		}

		const weakPasswords = ['qwerty', 'asdfgh', 'password', 'test123', 'abcdef', '12345'];
		for (const pw of weakPasswords) {
			expect(validatePinOrPassword(pw, 'password').valid, `Password ${pw} should fail`).toBe(false);
		}
	});

	// Rust defines the policy (crates/crypto/src/password_policy.rs). This page checks
	// the same rules while the user types.
	it('rejects everything on the Rust blocklist', () => {
		const rust = readFileSync('../../crates/crypto/src/password_policy.rs', 'utf8');
		const list = rust.slice(rust.indexOf('COMMON_BLOCKLIST'), rust.indexOf('];'));
		const entries = [...list.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
		expect(entries.length).toBeGreaterThan(50);
		expect(entries.filter((entry) => validatePinOrPassword(entry, 'password').valid)).toEqual([]);
	});

	it('finds patterns in characters outside the basic plane like Rust does', () => {
		for (const weak of ['😀😀😀😀😀😀', '😀😁😀😁😀😁', '😀😀😁😁😂😂']) {
			expect(validatePinOrPassword(weak, 'password').valid, weak).toBe(false);
		}
	});

	it('accepts strong credentials and generates valid CSPRNG PINs', () => {
		const okPin = validatePinOrPassword('839204', 'pin');
		expect(okPin.valid).toBe(true);
		expect(okPin.strength).toBe('acceptable');

		const strongPw = validatePinOrPassword('arctic-glacier-9482', 'password');
		expect(strongPw.valid).toBe(true);
		expect(strongPw.strength).toBe('strong');

		const gen = generateRandomPin(8);
		expect(gen).toHaveLength(8);
		expect(validatePinOrPassword(gen, 'pin').valid).toBe(true);
	});
});

describe('Path traversal sanitization', () => {
	it('normalizes nested relative paths and strips traversal segments', () => {
		expect(sanitizeLocalPath('folder/sub/report.pdf')).toBe('folder/sub/report.pdf');
		expect(sanitizeLocalPath('../../etc/passwd')).toBe('etc/passwd');
		expect(sanitizeLocalPath('a\\b\\c.txt')).toBe('a/b/c.txt');
	});
});
