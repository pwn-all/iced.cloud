import {
	RELAY_TCP_MAX_HIGH_WATER,
	RELAY_TCP_MIN_HIGH_WATER
} from './protocolFrames';

export const SLOW_RELAY_QUEUE_BYTES = 32 * 1024;
export const LONG_RELAY_RTT_MS = 250;
export const RELAY_QUEUE_ACK_SAMPLES = 8;

// Local RTCDataChannel backlog is additional to data already in the transport.
// Limit it in units of one wire frame. The floor allows a short burst after a
// bufferedamountlow event even when measured goodput is below one frame/RTT.
export function tcpQueueCeiling(
	rateBytesPerSec: number,
	baseRttMs: number,
	cleanPeakBytesPerSec = rateBytesPerSec,
	previousCeiling = RELAY_TCP_MIN_HIGH_WATER
): number {
	const targetMs = Math.max(100, Math.min(200, baseRttMs / 2));
	const quantum = 16 * 1024;
	// On slow long-haul lanes three wire frames can sit in the browser
	// longer than the entire queue budget. Keep two available for refill.
	// A decaying peak filters short dips. Require a 20% rebound to leave
	// this mode so ACK bursts around the boundary do not toggle it.
	const slowLimit = previousCeiling <= SLOW_RELAY_QUEUE_BYTES ? 240 : 200;
	if (baseRttMs >= LONG_RELAY_RTT_MS && rateBytesPerSec > 0 &&
		Math.max(rateBytesPerSec, cleanPeakBytesPerSec * 0.75) <= slowLimit * 1024) {
		return SLOW_RELAY_QUEUE_BYTES;
	}
	const target = Math.ceil((rateBytesPerSec * targetMs) / (1000 * quantum)) * quantum;
	return Math.max(RELAY_TCP_MIN_HIGH_WATER, Math.min(RELAY_TCP_MAX_HIGH_WATER, target));
}

// The first outstanding frame sets the deadline. A later packet can only
// shorten it. Keep short paths responsive and cap high-RTT waits at 40 ms.
export function tcpFeedbackDelay(rttMs: number | null): number {
	return rttMs && rttMs > 0 ? Math.max(12, Math.min(40, Math.round(rttMs / 5))) : 40;
}

// Each read is aligned to complete wire payloads except the final slice.
// Keep one look-ahead read in addition to the block being sent. Wrap a
// speculative rejection immediately in case the transfer is cancelled.
export function relayFileReader(blob: Blob, payloadBytes: number) {
	const size = 16 * payloadBytes;
	let offset = 0;
	let cancelled = false;
	const next = async () => {
		const start = offset;
		offset = Math.min(start + size, blob.size);
		const expected = offset - start;
		try {
			const value = new Uint8Array(await blob.slice(start, offset).arrayBuffer());
			if (value.byteLength !== expected) throw new Error('Incomplete file slice.');
			return { value };
		} catch (error) {
			return { error };
		}
	};
	let pending: ReturnType<typeof next> | undefined;
	return {
		async cancel() {
			cancelled = true;
			pending = undefined;
		},
		async read() {
			if (cancelled || (!pending && offset === blob.size)) return { done: true, value: undefined };
			const block = await (pending ?? next());
			if (cancelled) return { done: true, value: undefined };
			if ('error' in block) throw block.error;
			pending = offset < blob.size ? next() : undefined;
			return { done: false, value: block.value };
		}
	};
}
