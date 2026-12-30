// Async client for off-thread Post-Quantum Rust/WASM cryptography (`crypto.worker.ts`).
// Uses zero-copy transferable ArrayBuffers and transparently falls back to main-thread WASM
// if dedicated module Workers are unavailable (e.g. restricted environments or jsdom tests).

import { MAX_SECONDARY_LANE_ID } from '@lib/webrtc/adaptiveLanes';
import { CHUNK_PAYLOAD_BYTES, FRAME_FILE_CHUNK } from '@lib/webrtc/protocolFrames';
import type { SealFrameOutcome, SealFrameRequest, SealFrameResult } from './cryptoWorkerProtocol';
import {
	loadP2pCryptoWasm,
	openSessionFrame,
	toExactArrayBuffer,
	type WasmCryptoModule,
	type WasmHostHandshakeInstance,
	type WasmReceiverHandshakeInstance,
	type WasmSha256Instance,
	type WasmTransferSessionInstance
} from './p2pCrypto';

export interface OpenedFrameHeader {
	frame_type: number;
	file_id: number;
	seq: number;
	chunk_index: number;
	flags: number;
}

export interface AsyncSha256Handle {
	update(data: Uint8Array): Promise<void>;
	snapshotHex(): Promise<string>;
	free(): Promise<void>;
}

export interface SealBatchItem {
	frameType: number;
	fileId: number;
	chunkIndex: bigint;
	flags: number;
	plaintext: Uint8Array;
}

export interface AsyncTransferSession {
	readonly sasCode: string;
	readonly sessionIdHex: string;
	getTxDataSeq(): bigint;
	getTxControlSeq(): bigint;
	deriveLane(laneId: number, incarnation: number): Promise<AsyncTransferSession>;
	sealFrame(
		frameType: number,
		fileId: number,
		chunkIndex: bigint,
		flags: number,
		plaintext: Uint8Array
	): Promise<Uint8Array>;
	sealFrameBatch(items: SealBatchItem[]): Promise<Uint8Array[]>;
	/** Returns a retainable plaintext view. Only opt in to detaching single-use wire buffers. */
	openFrame(
		wire: Uint8Array,
		options?: { transferOwnership: boolean }
	): Promise<{ header: OpenedFrameHeader; plaintext: Uint8Array }>;
	sealRekeyAndRatchet(): Promise<Uint8Array>;
	free(): Promise<void>;
}

export interface AsyncHostHandshake {
	readonly serverHelloJson: string;
	finish(clientConfirmJson: string): Promise<AsyncTransferSession>;
	free(): Promise<void>;
}

export interface AsyncReceiverHandshake {
	readonly clientHelloJson: string;
	finish(
		serverHelloJson: string
	): Promise<{ clientConfirmJson: string; session: AsyncTransferSession }>;
	free(): Promise<void>;
}

export interface AsyncCryptoEngine {
	readonly isWorkerBacked: boolean;
	validateManifestJson(json: string): Promise<void>;
	computeResumeProof(ticket: string, sessionIdHex: string): Promise<string>;
	verifyResumeProof(ticket: string, sessionIdHex: string, candidateHex: string): Promise<boolean>;
	createSha256(): Promise<AsyncSha256Handle>;
	hostHandshakeRespond(
		roomId: string,
		hostPeerId: string,
		receiverPeerId: string,
		pin: string,
		clientHelloJson: string
	): Promise<AsyncHostHandshake>;
	receiverHandshakeStart(
		roomId: string,
		hostPeerId: string,
		receiverPeerId: string,
		pin: string
	): Promise<AsyncReceiverHandshake>;
	terminate(): void;
}

function copyToExactBuffer(bytes: Uint8Array): ArrayBuffer {
	const copy = new Uint8Array(bytes.byteLength);
	copy.set(bytes);
	return copy.buffer;
}

interface PendingSeal {
	item: SealFrameRequest;
	resolve: (value: SealFrameResult) => void;
	reject: (error: Error) => void;
}

class WorkerBackedCryptoEngine implements AsyncCryptoEngine {
	readonly isWorkerBacked = true;
	private worker: Worker;
	private nextReqId = 1;
	private queuedSeals: PendingSeal[] = [];
	private flushScheduled = false;
	private terminalError: Error | null = null;
	private onTerminalFailure?: () => void;
	private pending = new Map<
		number,
		{ resolve: (v: unknown) => void; reject: (e: Error) => void }
	>();

	constructor(worker: Worker, onTerminalFailure?: () => void) {
		this.worker = worker;
		this.onTerminalFailure = onTerminalFailure;
		this.worker.onmessage = (ev: MessageEvent) => {
			const msg = ev.data as { id: number; ok: boolean; result?: unknown; error?: string };
			const entry = this.pending.get(msg.id);
			if (!entry) return;
			this.pending.delete(msg.id);
			if (msg.ok) entry.resolve(msg.result);
			else entry.reject(new Error(msg.error || 'Crypto worker operation failed.'));
		};
		this.worker.onerror = (ev) => {
			this.failAll(ev.message || 'Crypto worker terminated unexpectedly.');
		};
		this.worker.onmessageerror = () => {
			this.failAll('Crypto worker message deserialization error.');
		};
	}

	private failAll(reason: string): void {
		if (this.terminalError) return;
		this.terminalError = new Error(reason);
		for (const seal of this.queuedSeals) seal.reject(this.terminalError);
		this.queuedSeals = [];
		for (const entry of this.pending.values()) entry.reject(this.terminalError);
		this.pending.clear();
		try {
			this.worker.terminate();
		} catch {
			// Ignore terminate errors
		}
		this.onTerminalFailure?.();
	}

	private post<T>(
		payload: Record<string, unknown>,
		transfer: Transferable[],
		resolve: (value: T) => void,
		reject: (error: Error) => void
	): void {
		if (this.terminalError) {
			reject(this.terminalError);
			return;
		}
		const id = this.nextReqId++;
		this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
		try {
			this.worker.postMessage({ ...payload, id }, transfer);
		} catch (err) {
			this.pending.delete(id);
			reject(err instanceof Error ? err : new Error(String(err)));
		}
	}

	private call<T>(payload: Record<string, unknown>, transfer: Transferable[] = []): Promise<T> {
		// A control frame, rekey, explicit batch or free must never overtake a data seal.
		this.flushSeals();
		return new Promise<T>((resolve, reject) => this.post<T>(payload, transfer, resolve, reject));
	}

	private seal(item: SealFrameRequest): Promise<SealFrameResult> {
		if (item.frameType !== FRAME_FILE_CHUNK || item.plaintext.byteLength > CHUNK_PAYLOAD_BYTES) {
			return this.call({ op: 'session_seal_frame', ...item }, [item.plaintext]);
		}
		if (this.terminalError) return Promise.reject(this.terminalError);
		if (this.queuedSeals.some((seal) => seal.item.sessionHandle === item.sessionHandle)) {
			this.flushSeals();
		}
		return new Promise((resolve, reject) => {
			this.queuedSeals.push({ item, resolve, reject });
			// At most one normal chunk per bulk lane, with no timer or wait for a full batch.
			if (this.queuedSeals.length === MAX_SECONDARY_LANE_ID) {
				this.flushSeals();
			} else if (!this.flushScheduled) {
				this.flushScheduled = true;
				queueMicrotask(() => {
					this.flushScheduled = false;
					this.flushSeals();
				});
			}
		});
	}

	private flushSeals(): void {
		const seals = this.queuedSeals;
		if (!seals.length) return;
		this.queuedSeals = [];
		if (seals.length === 1) {
			const { item, resolve, reject } = seals[0];
			this.post({ op: 'session_seal_frame', ...item }, [item.plaintext], resolve, reject);
			return;
		}
		const rejectAll = (error: Error) => {
			for (const seal of seals) seal.reject(error);
		};
		this.post<SealFrameOutcome[]>(
			{ op: 'sessions_seal_frames', items: seals.map(({ item }) => item) },
			seals.map(({ item }) => item.plaintext),
			(results) => {
				if (!Array.isArray(results) || results.length !== seals.length) {
					rejectAll(new Error('Invalid crypto worker batch response.'));
					return;
				}
				for (const [i, seal] of seals.entries()) {
					const result = results[i];
					if (!result || typeof result !== 'object') {
						seal.reject(new Error('Invalid crypto worker seal result.'));
					} else if ('error' in result) {
						seal.reject(new Error(result.error || 'Crypto worker operation failed.'));
					} else if (!(result.wireBuf instanceof ArrayBuffer)) {
						seal.reject(new Error('Missing crypto worker wire buffer.'));
					} else {
						seal.resolve(result);
					}
				}
			},
			rejectAll
		);
	}

	async init(): Promise<void> {
		// Leave the fallback its 20 seconds inside the receiver's 30-second join.
		const timer = setTimeout(() => this.terminate(), 9_000);
		try {
			await this.call({ op: 'init' });
		} finally {
			clearTimeout(timer);
		}
	}

	async validateManifestJson(json: string): Promise<void> {
		await this.call({ op: 'validate_manifest', json });
	}

	computeResumeProof(ticket: string, sessionIdHex: string): Promise<string> {
		return this.call<string>({ op: 'compute_resume_proof', ticket, sessionIdHex });
	}

	verifyResumeProof(
		ticket: string,
		sessionIdHex: string,
		candidateHex: string
	): Promise<boolean> {
		return this.call<boolean>({ op: 'verify_resume_proof', ticket, sessionIdHex, candidateHex });
	}

	async createSha256(): Promise<AsyncSha256Handle> {
		const handle = await this.call<number>({ op: 'sha256_new' });
		let freed = false;
		return {
			update: async (data: Uint8Array) => {
				if (freed) return;
				const buf = copyToExactBuffer(data);
				await this.call({ op: 'sha256_update', handle, data: buf }, [buf]);
			},
			snapshotHex: () => this.call<string>({ op: 'sha256_snapshot', handle }),
			free: async () => {
				if (freed) return;
				freed = true;
				await this.call({ op: 'sha256_free', handle }).catch(() => {});
			}
		};
	}

	private wrapSession(
		sessionHandle: number,
		sasCode: string,
		sessionIdHex: string
	): AsyncTransferSession {
		let txSeq = 0n;
		let txCtrlSeq = 0n;
		let freed = false;
		return {
			sasCode,
			sessionIdHex,
			getTxDataSeq: () => txSeq,
			getTxControlSeq: () => txCtrlSeq,
			deriveLane: async (laneId: number, incarnation: number) => {
				const res = await this.call<{
					sessionHandle: number;
					sasCode: string;
					sessionIdHex: string;
				}>({ op: 'session_derive_lane', sessionHandle, laneId, incarnation });
				return this.wrapSession(res.sessionHandle, res.sasCode, res.sessionIdHex);
			},
			sealFrame: async (frameType, fileId, chunkIndex, flags, plaintext) => {
				const res = await this.seal({
					sessionHandle,
					frameType,
					fileId,
					chunkIndex: chunkIndex.toString(),
					flags,
					plaintext: copyToExactBuffer(plaintext)
				});
				txSeq = BigInt(res.txDataSeq);
				if (res.txControlSeq !== undefined) txCtrlSeq = BigInt(res.txControlSeq);
				return new Uint8Array(res.wireBuf);
			},
			sealFrameBatch: async (items) => {
				if (items.length === 0) return [];
				const transfers: Transferable[] = [];
				const packed = items.map((item) => {
					const buf = copyToExactBuffer(item.plaintext);
					transfers.push(buf);
					return {
						frameType: item.frameType,
						fileId: item.fileId,
						chunkIndex: item.chunkIndex.toString(),
						flags: item.flags,
						plaintext: buf
					};
				});
				const res = await this.call<{
					wireBufs: ArrayBuffer[];
					txDataSeq: string;
					txControlSeq?: string;
				}>({ op: 'session_seal_batch', sessionHandle, items: packed }, transfers);
				txSeq = BigInt(res.txDataSeq);
				if (res.txControlSeq !== undefined) txCtrlSeq = BigInt(res.txControlSeq);
				return res.wireBufs.map((b) => new Uint8Array(b));
			},
			openFrame: (wire, options) => {
				const buf = options?.transferOwnership ? toExactArrayBuffer(wire) : copyToExactBuffer(wire);
				return this.call<{ header: OpenedFrameHeader; plaintext: Uint8Array }>(
					{ op: 'session_open_frame', sessionHandle, wire: buf },
					[buf]
				);
			},
			sealRekeyAndRatchet: async () => {
				const wireBuf = await this.call<ArrayBuffer>({ op: 'session_rekey', sessionHandle });
				txSeq = 0n;
				txCtrlSeq = 0n;
				return new Uint8Array(wireBuf);
			},
			free: async () => {
				if (freed) return;
				freed = true;
				await this.call({ op: 'session_free', sessionHandle }).catch(() => {});
			}
		};
	}

	async hostHandshakeRespond(
		roomId: string,
		hostPeerId: string,
		receiverPeerId: string,
		pin: string,
		clientHelloJson: string
	): Promise<AsyncHostHandshake> {
		const res = await this.call<{ handle: number; serverHelloJson: string }>({
			op: 'host_hs_respond',
			roomId,
			hostPeerId,
			receiverPeerId,
			pin,
			clientHelloJson
		});
		let consumed = false;
		return {
			serverHelloJson: res.serverHelloJson,
			finish: async (clientConfirmJson: string) => {
				consumed = true;
				const fin = await this.call<{
					sessionHandle: number;
					sasCode: string;
					sessionIdHex: string;
				}>({ op: 'host_hs_finish', handle: res.handle, clientConfirmJson });
				return this.wrapSession(fin.sessionHandle, fin.sasCode, fin.sessionIdHex);
			},
			free: async () => {
				if (consumed) return;
				consumed = true;
				await this.call({ op: 'host_hs_free', handle: res.handle }).catch(() => {});
			}
		};
	}

	async receiverHandshakeStart(
		roomId: string,
		hostPeerId: string,
		receiverPeerId: string,
		pin: string
	): Promise<AsyncReceiverHandshake> {
		const res = await this.call<{ handle: number; clientHelloJson: string }>({
			op: 'recv_hs_start',
			roomId,
			hostPeerId,
			receiverPeerId,
			pin
		});
		let consumed = false;
		return {
			clientHelloJson: res.clientHelloJson,
			finish: async (serverHelloJson: string) => {
				consumed = true;
				const fin = await this.call<{
					sessionHandle: number;
					clientConfirmJson: string;
					sasCode: string;
					sessionIdHex: string;
				}>({ op: 'recv_hs_finish', handle: res.handle, serverHelloJson });
				return {
					clientConfirmJson: fin.clientConfirmJson,
					session: this.wrapSession(fin.sessionHandle, fin.sasCode, fin.sessionIdHex)
				};
			},
			free: async () => {
				if (consumed) return;
				consumed = true;
				await this.call({ op: 'recv_hs_free', handle: res.handle }).catch(() => {});
			}
		};
	}

	terminate(): void {
		this.failAll('Crypto worker terminated.');
	}
}

class MainThreadCryptoEngine implements AsyncCryptoEngine {
	readonly isWorkerBacked = false;
	constructor(private mod: WasmCryptoModule) {}

	async validateManifestJson(json: string): Promise<void> {
		this.mod.wasm_validate_manifest_json(json);
	}

	async computeResumeProof(ticket: string, sessionIdHex: string): Promise<string> {
		return this.mod.wasm_compute_resume_proof(ticket, sessionIdHex);
	}

	async verifyResumeProof(
		ticket: string,
		sessionIdHex: string,
		candidateHex: string
	): Promise<boolean> {
		return this.mod.wasm_verify_resume_proof(ticket, sessionIdHex, candidateHex);
	}

	async createSha256(): Promise<AsyncSha256Handle> {
		const h: WasmSha256Instance = new this.mod.WasmSha256();
		let freed = false;
		return {
			update: async (data) => {
				if (!freed) h.update(data);
			},
			snapshotHex: async () => h.snapshot_hex(),
			free: async () => {
				if (!freed) {
					freed = true;
					h.free();
				}
			}
		};
	}

	private wrapSession(sess: WasmTransferSessionInstance): AsyncTransferSession {
		const sasCode = sess.sas_code();
		const sessionIdHex = sess.session_id_hex();
		let freed = false;
		return {
			sasCode,
			sessionIdHex,
			getTxDataSeq: () => (freed ? 0n : sess.tx_data_seq()),
			getTxControlSeq: () =>
				freed ? 0n : sess.tx_control_seq ? sess.tx_control_seq() : 0n,
			deriveLane: async (laneId, incarnation) =>
				this.wrapSession(sess.derive_lane(laneId, incarnation)),
			sealFrame: async (frameType, fileId, chunkIndex, flags, plaintext) =>
				sess.seal_frame(frameType, fileId, chunkIndex, flags, plaintext),
			sealFrameBatch: async (items) =>
				items.map((item) =>
					sess.seal_frame(
						item.frameType,
						item.fileId,
						item.chunkIndex,
						item.flags,
						item.plaintext
					)
				),
			openFrame: async (wire) => openSessionFrame(sess, wire),
			sealRekeyAndRatchet: async () => sess.seal_rekey_and_ratchet(),
			free: async () => {
				if (!freed) {
					freed = true;
					sess.free();
				}
			}
		};
	}

	async hostHandshakeRespond(
		roomId: string,
		hostPeerId: string,
		receiverPeerId: string,
		pin: string,
		clientHelloJson: string
	): Promise<AsyncHostHandshake> {
		const hs: WasmHostHandshakeInstance = this.mod.WasmHostHandshake.respond(
			roomId,
			hostPeerId,
			receiverPeerId,
			pin,
			clientHelloJson
		);
		let consumed = false;
		return {
			serverHelloJson: hs.server_hello_json(),
			finish: async (clientConfirmJson) => {
				consumed = true;
				try {
					const sess = hs.finish(clientConfirmJson);
					hs.free();
					return this.wrapSession(sess);
				} catch (err) {
					hs.free();
					throw err;
				}
			},
			free: async () => {
				if (!consumed) {
					consumed = true;
					hs.free();
				}
			}
		};
	}

	async receiverHandshakeStart(
		roomId: string,
		hostPeerId: string,
		receiverPeerId: string,
		pin: string
	): Promise<AsyncReceiverHandshake> {
		const hs: WasmReceiverHandshakeInstance = new this.mod.WasmReceiverHandshake(
			roomId,
			hostPeerId,
			receiverPeerId,
			pin
		);
		let consumed = false;
		return {
			clientHelloJson: hs.client_hello_json(),
			finish: async (serverHelloJson) => {
				consumed = true;
				try {
					const fin = hs.finish(serverHelloJson);
					const clientConfirmJson = fin.client_confirm_json();
					const sess = fin.take_session();
					fin.free();
					hs.free();
					if (!sess) throw new Error('Missing transfer session after receiver handshake.');
					return { clientConfirmJson, session: this.wrapSession(sess) };
				} catch (err) {
					hs.free();
					throw err;
				}
			},
			free: async () => {
				if (!consumed) {
					consumed = true;
					hs.free();
				}
			}
		};
	}

	terminate(): void {}
}

let cachedEngine: Promise<AsyncCryptoEngine> | null = null;

/**
 * Load Post-Quantum WASM crypto inside a dedicated Web Worker (off main thread).
 * Automatically falls back to main-thread WASM if module Workers are unsupported.
 */
export async function loadAsyncCryptoEngine(): Promise<AsyncCryptoEngine> {
	if (!cachedEngine) {
		cachedEngine = (async () => {
			if (typeof Worker !== 'undefined') {
				let eng: WorkerBackedCryptoEngine | undefined;
				try {
					const worker = new Worker(new URL('@lib/workers/crypto.worker.ts', import.meta.url), {
						type: 'module'
					});
					// Failure during init still has a pending main-thread fallback.
					// Only an already published worker may invalidate the cache.
					let initialized = false;
					eng = new WorkerBackedCryptoEngine(worker, () => {
						if (initialized) {
							initialized = false;
							cachedEngine = null;
						}
					});
					await eng.init();
					initialized = true;
					return eng;
				} catch {
					eng?.terminate();
					// Graceful fallback to main-thread WASM (e.g., strict CSP/old browser)
				}
			}
			const mod = await loadP2pCryptoWasm();
			return new MainThreadCryptoEngine(mod);
		})().catch((err) => {
			cachedEngine = null;
			throw err;
		});
	}
	return cachedEngine;
}
