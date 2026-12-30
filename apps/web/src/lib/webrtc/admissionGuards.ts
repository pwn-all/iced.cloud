/**
 * Independent client-side security & memory admission guards for iced.cloud P2P transfers.
 *
 * - `HostPakeBudget`: enforces an independent host-side cap on online PAKE attempts even against
 *   a malicious signaling server, reserving budget synchronously BEFORE sending `ServerHello` and
 *   refunding ONLY after cryptographically verified `ClientConfirm` in the same unlock epoch.
 * - `createOrderedDcMessageQueue`: normalizes DataChannel `ArrayBuffer` / `ArrayBufferView` / `Blob`
 *   payloads in strict FIFO order with synchronous byte/count admission limits BEFORE `Blob.arrayBuffer()`
 *   conversion, proper fast-path recovery, and terminal error propagation.
 * - `createBoundedSerialQueue`: bounds queued frames & bytes for serialized host control handlers.
 */

import { unthrottledClearTimeout, unthrottledSetTimeout } from './unthrottledTimer';

export const MAX_HOST_PAKE_ATTEMPTS = 12;
export const DEFAULT_DC_MAX_FRAME_BYTES = 256 * 1024;
export const DEFAULT_DC_STAGING_MAX_BYTES = 2 * 1024 * 1024;
export const DEFAULT_DC_STAGING_MAX_FRAMES = 256;
export const DEFAULT_HOST_CTRL_MAX_BYTES = 1024 * 1024;
export const DEFAULT_HOST_CTRL_MAX_FRAMES = 256;

export interface PakeReservation {
	allowed: boolean;
	epoch: number;
	used: number;
}

export class HostPakeBudget {
	private used = 0;
	private epoch = 0;
	private activeReservations = new Map<string, number>();
	private readonly maxAttempts: number;

	constructor(maxAttempts = MAX_HOST_PAKE_ATTEMPTS) {
		this.maxAttempts = Math.max(1, maxAttempts);
	}

	get count(): number {
		return this.used;
	}

	get currentEpoch(): number {
		return this.epoch;
	}

	get exhausted(): boolean {
		return this.used >= this.maxAttempts;
	}

	/**
	 * Reserve one online PAKE attempt synchronously BEFORE the first `await` and BEFORE sending `ServerHello`.
	 * Abandoned, disconnected, or superseded handshakes NEVER refund this reservation.
	 */
	reserve(peerId: string): PakeReservation {
		if (this.used >= this.maxAttempts) {
			return { allowed: false, epoch: this.epoch, used: this.used };
		}
		this.used += 1;
		this.activeReservations.set(peerId, this.epoch);
		return { allowed: true, epoch: this.epoch, used: this.used };
	}

	/**
	 * Refund a reservation ONLY after cryptographically valid `ClientConfirm` completes in the same unlock epoch.
	 */
	refundConfirmed(peerId: string, reservedEpoch: number): boolean {
		if (reservedEpoch !== this.epoch) {
			return false;
		}
		const recordedEpoch = this.activeReservations.get(peerId);
		if (recordedEpoch !== this.epoch) {
			return false;
		}
		this.activeReservations.delete(peerId);
		this.used = Math.max(0, this.used - 1);
		return true;
	}

	/**
	 * Drop tracking for a peer whose handshake failed or closed WITHOUT refunding its attempt budget.
	 */
	forgetPeer(peerId: string): void {
		this.activeReservations.delete(peerId);
	}

	/**
	 * Start a fresh unlock epoch (manual host unlock). Any in-flight handshake from an older epoch
	 * cannot decrement the new epoch's counter.
	 */
	unlock(): void {
		this.epoch += 1;
		this.used = 0;
		this.activeReservations.clear();
	}
}

export interface OrderedDcQueueOptions {
	maxFrameBytes?: number;
	maxQueuedBytes?: number;
	maxQueuedFrames?: number;
	onError?: (err: Error) => void;
}

function measureDcPayloadBytes(data: unknown): number | null {
	if (data instanceof ArrayBuffer) return data.byteLength;
	if (ArrayBuffer.isView(data)) return data.byteLength;
	if (typeof Blob !== 'undefined' && data instanceof Blob) return data.size;
	return null;
}

/**
 * Safely normalize WebRTC DataChannel binary payloads (`ArrayBuffer`, `ArrayBufferView`, or `Blob`)
 * in strict FIFO order with synchronous pre-conversion byte & frame limits.
 *
 * - Enforces single-frame max size and cumulative queued bytes/frames BEFORE `Blob.arrayBuffer()`.
 * - Restores the synchronous zero-overhead `ArrayBuffer` fast path as soon as the queue drains.
 * - Propagates conversion or callback failures terminally to `onError` and rejects further frames.
 */
export function createOrderedDcMessageQueue(
	onBytes: (bytes: Uint8Array) => void,
	options: OrderedDcQueueOptions = {}
): (data: unknown) => void {
	const maxFrameBytes = options.maxFrameBytes ?? DEFAULT_DC_MAX_FRAME_BYTES;
	const maxQueuedBytes = options.maxQueuedBytes ?? DEFAULT_DC_STAGING_MAX_BYTES;
	const maxQueuedFrames = options.maxQueuedFrames ?? DEFAULT_DC_STAGING_MAX_FRAMES;
	const onError = options.onError;

	let pending: Promise<void> | null = null;
	let queuedBytes = 0;
	let queuedFrames = 0;
	let failed = false;

	const failTerminally = (err: unknown) => {
		if (failed) return;
		failed = true;
		pending = null;
		queuedBytes = 0;
		queuedFrames = 0;
		const error = err instanceof Error ? err : new Error(String(err));
		onError?.(error);
	};

	return (data: unknown) => {
		if (failed) return;

		const size = measureDcPayloadBytes(data);
		if (size === null) {
			return;
		}
		if (size > maxFrameBytes) {
			failTerminally(
				new Error(`Incoming DataChannel payload (${size} B) exceeds hard maximum (${maxFrameBytes} B).`)
			);
			return;
		}

		// Zero-overhead synchronous fast path when no async Blob conversion is in flight
		if (!pending && data instanceof ArrayBuffer) {
			try {
				onBytes(new Uint8Array(data));
			} catch (err) {
				failTerminally(err);
			}
			return;
		}
		if (!pending && ArrayBuffer.isView(data)) {
			try {
				onBytes(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
			} catch (err) {
				failTerminally(err);
			}
			return;
		}

		// Enforce cumulative pre-conversion staging budget synchronously before retaining payload
		if (queuedFrames + 1 > maxQueuedFrames || queuedBytes + size > maxQueuedBytes) {
			failTerminally(
				new Error(
					`Incoming DataChannel staging queue exceeded limit (${queuedFrames + 1}/${maxQueuedFrames} frames, ${queuedBytes + size}/${maxQueuedBytes} B).`
				)
			);
			return;
		}

		queuedFrames += 1;
		queuedBytes += size;

		const prev = pending ?? Promise.resolve();
		const run = prev.then(async () => {
			try {
				if (failed) return;
				let bytes: Uint8Array;
				if (data instanceof ArrayBuffer) {
					bytes = new Uint8Array(data);
				} else if (ArrayBuffer.isView(data)) {
					bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
				} else if (typeof Blob !== 'undefined' && data instanceof Blob) {
					bytes = new Uint8Array(await data.arrayBuffer());
				} else {
					return;
				}
				if (bytes.byteLength > maxFrameBytes) {
					throw new Error(
						`Converted DataChannel Blob (${bytes.byteLength} B) exceeds hard maximum (${maxFrameBytes} B).`
					);
				}
				if (!failed) {
					onBytes(bytes);
				}
			} catch (err) {
				failTerminally(err);
			} finally {
				queuedFrames = Math.max(0, queuedFrames - 1);
				queuedBytes = Math.max(0, queuedBytes - size);
			}
		});

		const tail = run.finally(() => {
			if (pending === tail) {
				pending = null;
			}
		});
		pending = tail;
	};
}

/**
 * Bounded serial queue for async frame handlers (e.g. Host receiver control frame decryption).
 * Checks byte and frame budgets synchronously BEFORE retaining each payload in a Promise chain.
 */
export function createBoundedSerialQueue(
	handler: (bytes: Uint8Array) => Promise<void>,
	options: {
		maxFrameBytes?: number;
		maxQueuedBytes?: number;
		maxQueuedFrames?: number;
		onError: (err: Error) => void;
	}
) {
	const maxFrameBytes = options.maxFrameBytes ?? DEFAULT_DC_MAX_FRAME_BYTES;
	const maxQueuedBytes = options.maxQueuedBytes ?? DEFAULT_HOST_CTRL_MAX_BYTES;
	const maxQueuedFrames = options.maxQueuedFrames ?? DEFAULT_HOST_CTRL_MAX_FRAMES;

	let tail: Promise<void> = Promise.resolve();
	let queuedBytes = 0;
	let queuedFrames = 0;
	let failed = false;

	const fail = (err: unknown) => {
		if (failed) return;
		failed = true;
		queuedBytes = 0;
		queuedFrames = 0;
		options.onError(err instanceof Error ? err : new Error(String(err)));
	};

	let draining: Promise<void> | undefined;
	const enqueue = (bytes: Uint8Array) => {
		if (failed || draining) return;
		const size = bytes.byteLength;
		if (size > maxFrameBytes) {
			fail(new Error(`Control frame (${size} B) exceeds maximum (${maxFrameBytes} B).`));
			return;
		}
		if (queuedFrames + 1 > maxQueuedFrames || queuedBytes + size > maxQueuedBytes) {
			fail(
				new Error(
					`Control queue exceeded limit (${queuedFrames + 1}/${maxQueuedFrames} frames, ${queuedBytes + size}/${maxQueuedBytes} B).`
				)
			);
			return;
		}
		queuedFrames += 1;
		queuedBytes += size;

		tail = tail.then(async () => {
			try {
				if (!failed) {
					await handler(bytes);
				}
			} catch (err) {
				fail(err);
			} finally {
				queuedFrames = Math.max(0, queuedFrames - 1);
				queuedBytes = Math.max(0, queuedBytes - size);
			}
		});
	};

	// Close and the completion waiters share one deadline even if a worker hangs.
	const drain = () => draining ??= new Promise<void>((resolve) => {
		const timer = unthrottledSetTimeout(resolve, 2_000);
		void tail.then(() => {
			unthrottledClearTimeout(timer);
			resolve();
		});
	});
	return Object.assign(enqueue, { drain, pending: () => queuedFrames > 0 });
}
