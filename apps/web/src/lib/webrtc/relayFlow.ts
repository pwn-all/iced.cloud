import {
	RELAY_TCP_MAX_HIGH_WATER,
	RELAY_TCP_MIN_HIGH_WATER
} from './protocolFrames';

// Local RTCDataChannel backlog is additional to data already in the transport.
// Limit it in units of one wire frame. The floor allows a short burst after a
// bufferedamountlow event even when measured goodput is below one frame/RTT.
export function tcpQueueCeiling(rateBytesPerSec: number, baseRttMs: number): number {
	const targetMs = Math.max(100, Math.min(200, baseRttMs / 2));
	const quantum = 16 * 1024;
	const target = Math.ceil((rateBytesPerSec * targetMs) / (1000 * quantum)) * quantum;
	return Math.max(RELAY_TCP_MIN_HIGH_WATER, Math.min(RELAY_TCP_MAX_HIGH_WATER, target));
}
