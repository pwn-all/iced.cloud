import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { decodeRxReceipt, FRAME_FILE_CHUNK, FRAME_WIRE_OVERHEAD_BYTES as overhead, openRttEcho } from './protocolFrames';
import { HostFileSender, ReceiverFileSaver } from './transferEngine';

const MIB = 1024 * 1024;
const SIZE = 48 * MIB;
const LANES = [1, 2, 3, 4];
/** A new lane needs this long for ICE, DTLS and SCTP. */
const RECONNECT_MS = 300;

type Route = 'direct' | 'relay' | 'relay-control';
interface Scenario {
	route: Route;
	/** The disk of the receiver blocks for this long after 16 MiB. */
	stallMs?: number;
	slowOpen?: boolean;
	/** These lanes lose everything after the first burst. Only relay sockets close. */
	deadLanes?: number[];
	/** A receiver that never opened the probe channel sends no receipts. */
	receipts?: boolean;
}

const session = {
	sasCode: '', sessionIdHex: '',
	getTxControlSeq: () => 0n, getTxDataSeq: () => 0n,
	free: async () => {},
	async sealFrame(type: number, fileId: number, index: bigint, flags: number, plaintext: Uint8Array) {
		const wire = new Uint8Array(overhead + plaintext.length);
		const view = new DataView(wire.buffer);
		view.setUint8(0, type);
		view.setUint32(1, fileId);
		view.setUint32(5, Number(index));
		view.setUint16(9, flags);
		wire.set(plaintext, overhead);
		return wire;
	},
	async sealFrameBatch(items: Array<{ frameType: number; fileId: number; chunkIndex: bigint; flags: number; plaintext: Uint8Array }>) {
		return Promise.all(items.map((i) => session.sealFrame(i.frameType, i.fileId, i.chunkIndex, i.flags, i.plaintext)));
	},
	async openFrame(wire: Uint8Array) {
		const view = new DataView(wire.buffer, wire.byteOffset);
		return {
			header: { frame_type: view.getUint8(0), file_id: view.getUint32(1), chunk_index: view.getUint32(5), flags: view.getUint16(9), seq: 0 },
			plaintext: wire.subarray(overhead)
		};
	}
};
const crypto = session as unknown as AsyncTransferSession;

/** Real sender and receiver over simulated lanes, in virtual time. */
async function transfer({ route, stallMs = 0, slowOpen = false, deadLanes = [], receipts = true }: Scenario) {
	vi.useFakeTimers();
	const payload = new Uint8Array(SIZE);
	for (let i = 0; i < SIZE; i += 4096) payload[i] = i / 4096;
	const rttMs = route === 'direct' ? 20 : 60;
	const relayControl = route === 'relay-control';
	const pc = (relayControl ? {
		connectionState: 'failed', iceConnectionState: 'failed', getStats: async () => new Map()
	} : {
		connectionState: 'connected', iceConnectionState: 'connected', sctp: { maxMessageSize: 262144 },
		getStats: async () => new Map<string, Record<string, unknown>>([
			['t', { type: 'transport', selectedCandidatePairId: 'p' }],
			['p', { id: 'p', type: 'candidate-pair', state: 'succeeded', currentRoundTripTime: rttMs / 1000, localCandidateId: 'l', remoteCandidateId: 'r' }],
			['l', route === 'direct' ? { candidateType: 'host', protocol: 'udp' } : { candidateType: 'relay', protocol: 'udp', relayProtocol: 'tls' }],
			['r', { candidateType: route === 'direct' ? 'host' : 'relay', protocol: 'udp' }]
		])
	}) as unknown as RTCPeerConnection;

	let written = 0;
	let intact = true;
	let stalled = false;
	const saver = new ReceiverFileSaver({
		getFileHandle: async (_name: string, { create }: { create: boolean }) => {
			if (!create) throw new DOMException('No such file', 'NotFoundError');
			if (slowOpen) await new Promise(resolve => setTimeout(resolve, 30_000));
			return { createWritable: async () => ({
				async write(bytes: Uint8Array) {
					if (stallMs && !stalled && written >= 16 * MIB) {
						stalled = true;
						await new Promise((resolve) => setTimeout(resolve, stallMs));
					}
					for (let i = (4096 - (written % 4096)) % 4096; i < bytes.length; i += 4096) {
						if (bytes[i] !== payload[written + i]) intact = false;
					}
					written += bytes.length;
				},
				close: async () => {}, abort: async () => {}
			}) };
		}
	} as unknown as FileSystemDirectoryHandle, {
		onRelayOffer: relayControl ? ({ lane }) => replaceLane(lane) : undefined
	});

	const sender = new HostFileSender();
	const errors: string[] = [];
	const jobs: Promise<unknown>[] = [];
	const channel = (send: (wire: Uint8Array) => void) => Object.assign(new EventTarget(), {
		readyState: 'open', bufferedAmount: 0, bufferedAmountLowThreshold: 0, send, close: () => {}
	}) as unknown as RTCDataChannel & { bufferedAmount: number };

	let controlReceipts = 0;
	const feedback = channel((wire) => {
		if (JSON.parse(new TextDecoder().decode(wire.subarray(overhead))).type === 'rx_receipt') controlReceipts++;
		setTimeout(() => jobs.push(sender.handleReceiverControlFrame(crypto, wire).catch((e) => errors.push(String(e)))), rttMs / 2);
	});
	const hostProbe = channel(() => {});
	const probe = channel((data) => setTimeout(() => hostProbe.onmessage?.({ data } as unknown as MessageEvent), rttMs / 2));
	if (relayControl) {
		Object.assign(probe, { readyState: 'connecting' });
		sender.useRelayRoute();
		saver.useRelayRoute();
	}
	const echo = openRttEcho({ createDataChannel: () => probe } as unknown as RTCPeerConnection,
		(totals) => saver.sendRelayReceipt(totals));

	let duplicateBytes = 0;
	const seen = new Set<number>();
	const laneRate = 10 * MIB / 1000; // bytes per ms
	const replaced: number[] = [];
	function lane(id: number, dead: boolean) {
		let sent = 0;
		let busyUntil = 0;
		if (relayControl && dead) setTimeout(() => sender.detachLane(id), 220);
		const dc = channel((wire) => {
			sent += wire.length;
			const lost = dead && sent > 4 * MIB / LANES.length;
			dc.bufferedAmount += wire.length;
			if (lost) return;
			busyUntil = Math.max(busyUntil, performance.now()) + wire.length / laneRate;
			setTimeout(() => {
				dc.bufferedAmount -= wire.length;
				if (dc.bufferedAmount <= dc.bufferedAmountLowThreshold) dc.dispatchEvent(new Event('bufferedamountlow'));
			}, busyUntil - performance.now());
			setTimeout(() => {
				if (receipts) echo.noteLaneBytes(id, wire.length);
				if (wire[0] === FRAME_FILE_CHUNK) {
					const index = new DataView(wire.buffer).getUint32(5);
					if (seen.has(index)) duplicateBytes += wire.length;
					seen.add(index);
				}
				jobs.push(saver.enqueueEncryptedFrame(pc, feedback, crypto, crypto, wire, async () => {}, () => {}, () => {}, id)
					.catch((e) => { errors.push(e.message); sender.cancel(); }));
			}, busyUntil - performance.now() + rttMs / 2);
		});
		return dc;
	}
	function replaceLane(id: number) {
		setTimeout(() => {
			if (done) return;
			pairing.delete(id);
			echo.resetLane(id);
			sender.attachLane(id, pc, lane(id, false), crypto, relayControl);
		}, RECONNECT_MS);
	}
	for (const id of relayControl ? [1, 2] : LANES) sender.attachLane(id, pc, lane(id, deadLanes.includes(id)), crypto, relayControl);
	if (relayControl) await saver.enableRelayLimits(feedback, crypto);

	const file = {
		stream: () => new ReadableStream<Uint8Array>({
			start(controller) {
				for (let i = 0; i < SIZE; i += MIB) controller.enqueue(payload.subarray(i, i + MIB));
				controller.close();
			}
		}),
		slice: (from: number, to: number) => ({ arrayBuffer: async () => payload.slice(from, to).buffer })
	} as unknown as File;
	const started = performance.now();
	let done = 0;
	const pairing = new Set<number>();
	const sending = sender.sendFiles(pc, lane(0, false), crypto,
		[{ fileId: 1, relativePath: 'big.bin', file, size: SIZE, mimeType: '' }], () => {}, {
			dedicatedControlLane: true, rttChannel: relayControl ? null : hostProbe,
			onRequestLaneReplacement: (id) => {
				if (relayControl) {
					if (pairing.has(id)) return false;
					pairing.add(id);
					sender.detachLane(id);
				}
				replaced.push(id);
				if (relayControl) void sender.sendRelayOffer({ lane: id, incarnation: replaced.length + 1, ticket: 'ab'.repeat(32) });
				else replaceLane(id);
				return true;
			}
		}).catch((e) => errors.push(e.message)).then(() => { done = performance.now(); });
	while (!done && performance.now() - started < 120_000) await vi.advanceTimersByTimeAsync(20);
	await sending;
	return { errors, intact, written, duplicateBytes, replaced, controlReceipts };
}

afterEach(() => vi.useRealTimers());

it('sends receipts on arrival despite a late timer and flushes the last frame once', () => {
	vi.useFakeTimers();
	const totals: number[] = [];
	const channel = {
		readyState: 'open', bufferedAmount: 0,
		send: (data: ArrayBuffer) => totals.push(decodeRxReceipt(data)!.get(1)!)
	};
	const echo = openRttEcho({ createDataChannel: () => channel } as unknown as RTCPeerConnection);
	echo.noteLaneBytes(1, 100);
	echo.noteLaneBytes(1, 100);
	const clock = vi.spyOn(performance, 'now').mockReturnValue(10);
	echo.noteLaneBytes(1, 100);
	echo.noteLaneBytes(1, 100);
	clock.mockRestore();
	expect(totals).toEqual([100, 300]);
	vi.advanceTimersByTime(20);
	expect(totals).toEqual([100, 300, 400]);
});

it('waits out a 15 s disk stall with control and both bulk lanes on the WebSocket relay', async () => {
	const result = await transfer({ route: 'relay-control', stallMs: 15_000 });
	expect(result).toMatchObject({ errors: [], intact: true, written: SIZE, replaced: [], duplicateBytes: 0 });
});

it('survives repeated relay replacements while opening the destination takes 30 s', async () => {
	const result = await transfer({ route: 'relay-control', slowOpen: true, deadLanes: [1, 2] });
	expect(result).toMatchObject({ errors: [], intact: true, written: SIZE });
	expect(result.replaced.length).toBeGreaterThan(2);
	expect(result.duplicateBytes).toBeGreaterThan(0);
});

it('leaves the host ACK queue free of control receipts when the disk keeps up', async () => {
	const result = await transfer({ route: 'relay-control' });
	expect(result).toMatchObject({ errors: [], written: SIZE, controlReceipts: 0 });
});

describe.each(['direct', 'relay'] as const)('receiver disk on a %s path', (route) => {
	it.each([4_000, 10_000])('continues after the disk blocked for %i ms and repeats nothing', async (stallMs) => {
		const result = await transfer({ route, stallMs });
		expect(result).toMatchObject({ errors: [], intact: true, written: SIZE, replaced: [] });
		expect(result.duplicateBytes).toBe(0);
	});

	it('has room for one repeated window of a sender that knows no receipts', async () => {
		expect(await transfer({ route, stallMs: 6_000, receipts: false })).toMatchObject({ errors: [], intact: true, written: SIZE });
	});

	it('still replaces lanes that lost data', async () => {
		const one = await transfer({ route, deadLanes: [2] });
		expect(one).toMatchObject({ errors: [], intact: true, written: SIZE });
		const all = await transfer({ route, deadLanes: LANES });
		expect(all).toMatchObject({ errors: [], intact: true, written: SIZE });
	});
});
