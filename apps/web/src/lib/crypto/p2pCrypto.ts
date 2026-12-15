// Lazy loader for Rust/WASM Post-Quantum Cryptography (`crates/crypto-wasm`)
// plus client-side credential policy, Base58 validation, and fragment parsing.

export const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_SET = new Set(BASE58_ALPHABET.split(''));

export function isValidPublicId(id: string): boolean {
	if (id.length !== 7) return false;
	for (const ch of id) {
		if (!BASE58_SET.has(ch)) return false;
	}
	return true;
}

export function isValidAdminSecret(secret: string): boolean {
	if (secret.length < 32 || secret.length > 64) return false;
	for (const ch of secret) {
		if (!BASE58_SET.has(ch)) return false;
	}
	return true;
}

export interface ParsedLinkFragment {
	id: string;
	adminSecret: string | null;
}

/** Parse `#ahJ2bG3` or `#ahJ2bG3!ADMIN_SECRET` strictly from `location.hash`. */
export function parseLinkFragment(hash: string): ParsedLinkFragment | null {
	const clean = hash.startsWith('#') ? hash.slice(1) : hash;
	if (!clean) return null;
	const bang = clean.indexOf('!');
	if (bang === -1) {
		return isValidPublicId(clean) ? { id: clean, adminSecret: null } : null;
	}
	const id = clean.slice(0, bang);
	const secret = clean.slice(bang + 1);
	if (!isValidPublicId(id) || !isValidAdminSecret(secret)) return null;
	return { id, adminSecret: secret };
}

export function parseRoomFragment(hash: string): string | null {
	const clean = hash.startsWith('#') ? hash.slice(1) : hash;
	return isValidPublicId(clean) ? clean : null;
}

const COMMON_WEAK = new Set([
	'000000', '111111', '222222', '333333', '444444', '555555', '666666', '777777', '888888',
	'999999', '123456', '654321', '123123', '112233', '121212', '012345', '543210', '1234567',
	'12345678', '123456789', '1234567890', '00000000', '11111111', '696969', '420420', '987654',
	'qwerty', 'qwertyuiop', 'qwerty123', 'asdfgh', 'asdfghjkl', 'zxcvbn', 'password', 'password1',
	'password123', 'passw0rd', 'letmein', 'welcome', 'admin123', 'test123', 'iloveyou', 'abc123',
	'abcdef', 'secret', 'secret123', 'icedcloud', 'freeze'
]);

const KEYBOARD_ROWS = [
	'qwertyuiop',
	'asdfghjkl',
	'zxcvbnm',
	'1234567890',
	'0987654321',
	'poiuytrewq',
	'lkjhgfdsa',
	'mnbvcxz'
];

export interface CredentialValidation {
	valid: boolean;
	strength?: 'acceptable' | 'strong';
	error?: string;
	advisory?: string;
}

export function validatePinOrPassword(value: string, kind: 'pin' | 'password'): CredentialValidation {
	const chars = Array.from(value);
	if (chars.length < 6) {
		return { valid: false, error: 'PIN or password must be at least 6 characters long.' };
	}
	if (chars.length > 256) {
		return { valid: false, error: 'Maximum length is 256 characters.' };
	}
	if (kind === 'pin' && !/^\d+$/.test(value)) {
		return { valid: false, error: 'PIN must contain digits (0-9) only.' };
	}

	const lower = value.toLowerCase();
	if (COMMON_WEAK.has(lower)) {
		return { valid: false, error: 'This PIN or password is too common. Choose a stronger one.' };
	}
	if (chars.every((c) => c.toLowerCase() === lower[0])) {
		return { valid: false, error: 'Avoid repeating the same character.' };
	}
	for (const period of [1, 2, 3]) {
		if (lower.length >= period * 2 && lower.length % period === 0) {
			const pat = lower.slice(0, period);
			if (pat.repeat(lower.length / period) === lower) {
				return { valid: false, error: 'Avoid simple repeating patterns.' };
			}
		}
	}
	if (lower.length >= 6 && lower.length <= 8 && lower.length % 2 === 0) {
		let allPairs = true;
		for (let i = 0; i < lower.length; i += 2) {
			if (lower[i] !== lower[i + 1]) allPairs = false;
		}
		if (allPairs) {
			return { valid: false, error: 'Avoid paired repetitions like 112233.' };
		}
	}
	let asc = true;
	let desc = true;
	for (let i = 1; i < lower.length; i++) {
		const diff = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
		if (diff !== 1) asc = false;
		if (diff !== -1) desc = false;
	}
	if (asc || desc) {
		return { valid: false, error: 'Avoid sequential digits or letters.' };
	}
	if (lower.length <= 10 && KEYBOARD_ROWS.some((row) => row.includes(lower))) {
		return { valid: false, error: 'Avoid common keyboard patterns.' };
	}

	const strong = kind === 'pin' ? chars.length >= 10 : chars.length >= 12;
	return {
		valid: true,
		strength: strong ? 'strong' : 'acceptable',
		advisory: strong
			? undefined
			: 'For highly sensitive files, a passphrase of 12+ characters is recommended.'
	};
}

/** Generate a CSPRNG 256-bit single-use resume ticket (hex-encoded, never logged or persisted). */
export function generateResumeTicket(): string {
	const bytes = new Uint8Array(32);
	crypto.getRandomValues(bytes);
	return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Generate a CSPRNG random numeric PIN (uses `crypto.getRandomValues`, NEVER `Math.random()`). */
export function generateRandomPin(digits = 8): string {
	const len = Math.max(6, Math.min(16, digits));
	const buf = new Uint8Array(32);
	while (true) {
		let pin = '';
		while (pin.length < len) {
			crypto.getRandomValues(buf);
			for (const b of buf) {
				if (b < 250) {
					pin += String(b % 10);
					if (pin.length === len) break;
				}
			}
		}
		if (validatePinOrPassword(pin, 'pin').valid) return pin;
	}
}

export interface WasmSha256Instance {
	update(data: Uint8Array): void;
	snapshot_hex(): string;
	reset(): void;
	free(): void;
}

export interface WasmCryptoModule {
	default: (input?: unknown) => Promise<unknown>;
	wasm_validate_credential: (value: string, isPin: boolean) => string;
	wasm_generate_secure_pin: (digits: number) => string;
	wasm_sanitize_path: (path: string) => string;
	wasm_validate_manifest_json: (json: string) => void;
	wasm_compute_resume_proof: (ticket: string, sessionIdHex: string) => string;
	wasm_verify_resume_proof: (
		ticket: string,
		sessionIdHex: string,
		candidateHex: string
	) => boolean;
	WasmSha256: new () => WasmSha256Instance;
	WasmHostHandshake: {
		respond: (
			roomId: string,
			hostPeerId: string,
			receiverPeerId: string,
			pin: string,
			clientHelloJson: string
		) => WasmHostHandshakeInstance;
	};
	WasmReceiverHandshake: new (
		roomId: string,
		hostPeerId: string,
		receiverPeerId: string,
		pin: string
	) => WasmReceiverHandshakeInstance;
}

export interface WasmHostHandshakeInstance {
	server_hello_json(): string;
	finish(clientConfirmJson: string): WasmTransferSessionInstance;
	free(): void;
}

export interface WasmReceiverHandshakeInstance {
	client_hello_json(): string;
	finish(serverHelloJson: string): {
		client_confirm_json(): string;
		take_session(): WasmTransferSessionInstance | undefined;
		free(): void;
	};
	free(): void;
}

export interface WasmTransferSessionInstance {
	session_id_hex(): string;
	sas_code(): string;
	rekey_epoch(): number;
	tx_data_seq(): bigint;
	tx_control_seq?(): bigint;
	seal_rekey_and_ratchet(): Uint8Array;
	derive_lane(laneId: number, incarnation: number): WasmTransferSessionInstance;
	seal_frame(
		frameType: number,
		fileId: number,
		chunkIndex: bigint,
		flags: number,
		plaintext: Uint8Array
	): Uint8Array;
	open_frame(wire: Uint8Array): Uint8Array;
	open_frame_binary?(wire: Uint8Array): Uint8Array;
	free(): void;
}

// Minimal Wasm function returning i8x16.splat(0). No UA sniffing or network probe.
export function supportsWasmSimd(): boolean {
	return typeof WebAssembly !== 'undefined' && WebAssembly.validate(Uint8Array.of(
		0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123,
		3, 2, 1, 0, 10, 8, 1, 6, 0, 65, 0, 253, 15, 11
	));
}

async function loadCryptoVariant(base: string): Promise<WasmCryptoModule> {
	const [mod, binary] = await Promise.all([
		import(/* @vite-ignore */ `${base}.js`) as Promise<WasmCryptoModule>,
		fetch(`${base}_bg.wasm`)
	]);
	if (!binary.ok) throw new Error(`WASM download failed (HTTP ${binary.status}).`);
	await mod.default({ module_or_path: binary });
	return mod;
}

let cachedWasm: Promise<WasmCryptoModule> | null = null;

/** Lazily loads the compiled Rust/WASM ML-KEM-768 + SPAKE2 + XChaCha20-Poly1305 module on demand. */
export async function loadP2pCryptoWasm(): Promise<WasmCryptoModule> {
	if (!cachedWasm) {
		cachedWasm = (async () => {
			// Dynamic runtime import served from same origin (`<base>/wasm/iced_crypto_wasm.js`, zero external CDN).
			// Uses compile-time `__ICED_BASE_PATH__` rather than `import.meta.env.BASE_URL` (which SvelteKit sets to `"./"`).
			const basePrefix =
				typeof __ICED_BASE_PATH__ === 'string' && __ICED_BASE_PATH__.startsWith('/')
					? __ICED_BASE_PATH__.replace(/\/+$/, '')
					: '';
			const origin = typeof globalThis.location !== 'undefined' ? globalThis.location.origin : '';
			const root = `${origin}${basePrefix}/wasm`;
			if (supportsWasmSimd()) {
				try {
					return await loadCryptoVariant(`${root}/simd/iced_crypto_wasm`);
				} catch {
					// A rolling update or older host may only have the portable build.
					// Both artifacts implement the same protocol and crypto suite.
				}
			}
			return loadCryptoVariant(`${root}/iced_crypto_wasm`);
		})().catch((err) => {
			cachedWasm = null;
			throw new Error(
				`Post-quantum WASM crypto module unavailable (${err instanceof Error ? err.message : String(err)}). Silent classical fallback is forbidden.`
			);
		});
	}
	return cachedWasm;
}

/** Reuse an owned allocation only when transferring it exposes exactly this view. */
export function toExactArrayBuffer(view: Uint8Array): ArrayBuffer {
	if (
		view.byteOffset === 0 &&
		view.byteLength === view.buffer.byteLength &&
		view.buffer instanceof ArrayBuffer
	) {
		return view.buffer;
	}
	return new Uint8Array(view).buffer;
}

/** wasm-bindgen returns a fresh packed frame. Isolate partial or shared views before retaining it. */
export function openSessionFrame(session: WasmTransferSessionInstance, wire: Uint8Array) {
	const packed = session.open_frame_binary
		? session.open_frame_binary(wire)
		: session.open_frame(wire);
	const bytes = new Uint8Array(toExactArrayBuffer(packed));
	return session.open_frame_binary ? unpackOpenedFrameBinary(bytes) : unpackOpenedFrame(bytes);
}

/** Unpack `WasmTransferSession.open_frame_binary()` output: `[u8 type][u32 file_id][u64 seq][u64 chunk_index][u16 flags][plaintext]`. */
export function unpackOpenedFrameBinary<T extends ArrayBufferLike>(buf: Uint8Array<T>): {
	header: {
		frame_type: number;
		file_id: number;
		seq: number;
		chunk_index: number;
		flags: number;
	};
	plaintext: Uint8Array<T>;
} {
	if (buf.byteLength < 23) {
		throw new Error('Malformed binary opened frame header.');
	}
	const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
	const frame_type = view.getUint8(0);
	const file_id = view.getUint32(1, false);
	const seq = Number(view.getBigUint64(5, false));
	const chunk_index = Number(view.getBigUint64(13, false));
	const flags = view.getUint16(21, false);
	const plaintext = buf.subarray(23);
	return {
		header: { frame_type, file_id, seq, chunk_index, flags },
		plaintext
	};
}

/** Unpack `WasmTransferSession.open_frame()` output: `[u32_be hdrLen][hdrJson][plaintext]`. */
export function unpackOpenedFrame<T extends ArrayBufferLike>(buf: Uint8Array<T>): {
	header: {
		frame_type: number;
		file_id: number;
		seq: number;
		chunk_index: number;
		flags: number;
	};
	plaintext: Uint8Array<T>;
} {
	const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
	const hdrLen = view.getUint32(0, false);
	const hdrBytes = buf.subarray(4, 4 + hdrLen);
	const header = JSON.parse(new TextDecoder().decode(hdrBytes));
	const plaintext = buf.subarray(4 + hdrLen);
	return { header, plaintext };
}
