// @vitest-environment node
import { createHash } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import {
	encodeManifest, FLAG_FINAL_CHUNK, FRAME_CONTROL, FRAME_FILE_CHUNK, FRAME_FILE_COMPLETE, FRAME_MANIFEST, MAX_MANIFEST_BYTES,
	type SelectedFileItem, type TransferTelemetry
} from './protocolFrames';
import { HostFileSender, ReceiverFileSaver } from './transferEngine';
import { StreamSender, StreamReceiver, type StreamLane } from './relayStream';

function selection(...parts: Uint8Array<ArrayBuffer>[]): SelectedFileItem[] {
	return parts.map((bytes, i) => {
		const file = new File([bytes], `file-${i}`);
		return { fileId: i + 1, relativePath: file.name, size: file.size, file, mimeType: '' };
	});
}

const createSha256 = async () => {
	const hash = createHash('sha256');
	return {
		update: async (bytes: Uint8Array) => { hash.update(bytes); },
		snapshotHex: async () => hash.copy().digest('hex'), free: validate
	};
};

function disk(opts?: ConstructorParameters<typeof ReceiverFileSaver>[1]) {
	const files = new Map<string, Blob>();
	const close = vi.fn(async () => {});
	const abort = vi.fn(async () => {});
	const saver = new ReceiverFileSaver({
		async getFileHandle(name: string, { create }: { create: boolean }) {
			if (!create) throw new DOMException('', 'NotFoundError');
			const chunks: BlobPart[] = [];
			return {
				getFile: async () => new Blob(),
				createWritable: async () => ({
					write: async (bytes: BlobPart) => { chunks.push(bytes); },
					close: async () => {
						await close();
						files.set(name, new Blob(chunks));
					},
					abort
				})
			};
		},
		removeEntry: async () => {}
	} as unknown as FileSystemDirectoryHandle, opts);
	return { files, saver, close, abort };
}

function prefix(files: SelectedFileItem[]) {
	const list = encodeManifest(files);
	const bytes = new Uint8Array(4 + list.length);
	new DataView(bytes.buffer).setUint32(0, list.length);
	bytes.set(list, 4);
	return bytes;
}

const validate = async () => {};
const noop = () => {};

describe('stream saver', () => {
	it('accepts a split length and list, closes empty files and resumes a partial file', async () => {
		const { saver, files } = disk();
		const header = prefix(selection(new Uint8Array(), new Uint8Array(2), new Uint8Array()));
		const manifest = vi.fn();
		for (const b of header) await saver.acceptStream(Uint8Array.of(b), validate, manifest);
		expect(manifest).toHaveBeenCalledOnce();
		expect(files.size).toBe(1);
		await saver.acceptStream(Uint8Array.of(7), validate, manifest);
		expect(saver.streamPosition).toBe(header.length + 1);
		expect(await saver.suspendForReconnect()).toMatchObject({ byteOffset: 1, completedFileIds: [1] });
		expect(saver.isSuspended()).toBe(true);
		await saver.acceptStream(Uint8Array.of(8), validate, manifest);
		expect(saver.isSuspended()).toBe(false);
		expect(files.size).toBe(3);
		expect(await files.get('file-1')!.bytes()).toEqual(Uint8Array.of(7, 8));
		expect(await saver.suspendForReconnect()).toBeNull();
	});

	it.each([16_320, 65_472])('continues a stream prefix over WebRTC with %i byte chunks', async payload => {
		const { saver, files } = disk({ createSha256 });
		const data = Uint8Array.from({ length: 150_000 }, (_, i) => i % 251);
		const items = selection(data, new Uint8Array());
		const header = prefix(items);
		const start = 70_000;
		const stream = new Uint8Array(header.length + start);
		stream.set(header);
		stream.set(data.subarray(0, start), header.length);
		const step = payload === 16_320 ? 12_000 : 30_000;
		for (let i = 0; i < stream.length; i += step) {
			await saver.acceptStream(stream.subarray(i, i + step), validate, noop);
		}
		expect(await saver.suspendForReconnect()).toMatchObject({ byteOffset: start });

		const sender = new HostFileSender();
		const pc = { sctp: { maxMessageSize: 65536 }, getStats: async () => new Map() } as unknown as RTCPeerConnection;
		const crypto = Object.assign(session(), { getTxDataSeq: () => 0n, getTxControlSeq: () => 0n });
		const peer = { readyState: 'open', send: (wire: Uint8Array) => sender.handleReceiverControlFrame(control, wire) } as unknown as RTCDataChannel;
		const sent: Uint8Array[] = [];
		const host = Object.assign(new EventTarget(), {
			readyState: 'open', bufferedAmount: 0,
			send(wire: Uint8Array) {
				sent.push(wire);
				return saver.enqueueEncryptedFrame(pc, peer, crypto, control, wire, validate, noop, noop);
			}
		}) as unknown as RTCDataChannel;
		await saver.sendResumeRequest(peer, control);
		const done = sender.sendFiles(pc, host, crypto, items, noop, { expectResumeRequest: true, createSha256 });
		await vi.advanceTimersByTimeAsync(500);
		expect(JSON.parse(decoder.decode(sent[0].subarray(18))).type).toBe('resume_accepted');
		expect(offset(sent[1])).toBe(Math.ceil(start / payload));
		expect(sent[1].length - 18).toBe(payload);
		await done;
		expect(Buffer.compare(await files.get('file-0')!.bytes(), data)).toBe(0);
		expect(files.get('file-1')?.size).toBe(0);
	});

	it('reports a background close error even if the host pauses before the next frame', async () => {
		const p = receive();
		const gate = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => gate.promise);
		const list = prefix(selection(new Uint8Array(1), new Uint8Array(2)));
		await p.push(0, list);
		await p.push(list.length, Uint8Array.of(1, 2));
		expect(p.saver.streamBytes).toBe(2);
		gate.reject(new Error('disk'));
		await vi.advanceTimersByTimeAsync(0);
		expect(p.onError).toHaveBeenCalledWith(new Error('disk'));
		expect(p.saver.streamSaved).toBe(0);
	});

	it('writes the next files while an earlier one is still closing', async () => {
		const p = receive();
		const first = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => first.promise);
		const list = prefix(selection(...Array.from({ length: 3 }, () => new Uint8Array(20))));
		await p.push(0, list);
		for (let i = 0; i < 3; i++) await p.push(list.length + 20 * i, new Uint8Array(20).fill(i));
		expect([...p.files.keys()]).toEqual(['file-1', 'file-2']);
		expect(p.receiver.complete).toBe(true);
		expect(p.socket.controls().at(-1)).toMatchObject({ saved: 0 });
		expect(p.onProgress.mock.lastCall![0].state).toBe('transferring');
		first.resolve();
		await vi.advanceTimersByTimeAsync(0);
		expect(await p.files.get('file-0')!.bytes()).toEqual(new Uint8Array(20));
		expect(p.socket.controls().at(-1)).toMatchObject({ saved: 3 });
		expect(p.onProgress.mock.lastCall![0].state).toBe('completed');
	});

	it('bounds concurrent closes and reports only the saved prefix', async () => {
		const p = receive();
		const first = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => first.promise);
		const list = prefix(selection(...Array.from({ length: 5 }, () => new Uint8Array(1))));
		await p.push(0, list);
		await p.push(list.length, Uint8Array.of(0, 1, 2, 3, 4));
		expect(p.close).toHaveBeenCalledTimes(4);
		expect(p.files.size).toBe(3);
		expect(p.saver.streamSaved).toBe(0);
		expect(p.socket.controls().at(-1).saved).toBe(0);
		first.resolve();
		await vi.advanceTimersByTimeAsync(0);
		expect(p.onError).not.toHaveBeenCalled();
		expect(p.socket.controls().filter(c => c.saved).map(c => c.saved)).toEqual([1, 2, 3, 4, 5]);
		expect(p.files.size).toBe(5);
		expect(p.onProgress.mock.lastCall![0].state).toBe('completed');
	});

	it('keeps new stream frames out of a checkpoint while suspension drains the sink', async () => {
		const { saver, files } = disk();
		await saver.acceptStream(prefix(selection(new Uint8Array(1))), validate, noop);
		const checkpoint = saver.suspendForReconnect();
		await saver.acceptStream(Uint8Array.of(1), validate, noop);
		expect(await checkpoint).toMatchObject({ byteOffset: 0, transferredBytes: 0 });
		expect(files.size).toBe(0);
	});

	it('waits for the saved prefix before checkpointing the next open writer', async () => {
		const { saver, close } = disk();
		const first = Promise.withResolvers<void>();
		close.mockImplementationOnce(() => first.promise);
		await saver.acceptStream(prefix(selection(new Uint8Array(1), new Uint8Array(2))), validate, noop);
		const writing = saver.acceptStream(Uint8Array.of(1, 2), validate, noop);
		await vi.advanceTimersByTimeAsync(0);
		expect(saver.streamBytes).toBe(2);
		expect(saver.streamSaved).toBe(0);
		const suspended = vi.fn();
		const checkpoint = saver.suspendForReconnect().then(cp => { suspended(); return cp; });
		await vi.advanceTimersByTimeAsync(0);
		expect(suspended).not.toHaveBeenCalled();
		first.resolve();
		await writing;
		expect(await checkpoint).toMatchObject({ completedFileIds: [1], currentFileId: 2, byteOffset: 1 });
	});

	it('does not confirm a later save past a failed close', async () => {
		const p = receive();
		const first = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => first.promise);
		const list = prefix(selection(new Uint8Array(1), new Uint8Array(1)));
		await p.push(0, list);
		await p.push(list.length, Uint8Array.of(1, 2));
		expect(p.files.size).toBe(1);
		first.reject(new Error('disk'));
		await vi.advanceTimersByTimeAsync(0);
		expect(p.onError).toHaveBeenCalledWith(new Error('disk'));
		expect(p.saver.streamSaved).toBe(0);
		expect(p.socket.controls().at(-1)).toEqual({ type: 'cancel' });
	});

	it('continues a WebRTC checkpoint with the same open writer', async () => {
		const { saver, files } = disk();
		const list = encodeManifest(selection(new Uint8Array(3)));
		const receive = direct(saver);
		await receive(FRAME_MANIFEST, list);
		await receive(FRAME_FILE_CHUNK, Uint8Array.of(1, 2));
		await saver.suspendForReconnect();
		expect(saver.streamPosition).toBe(4 + list.length + 2);
		await saver.acceptStream(Uint8Array.of(3), validate, noop);
		expect(await files.get('file-0')!.bytes()).toEqual(Uint8Array.of(1, 2, 3));
	});

	it.each([0, MAX_MANIFEST_BYTES + 1])('rejects list length %i before saving', async (length) => {
		const header = new Uint8Array(4);
		new DataView(header.buffer).setUint32(0, length);
		await expect(disk().saver.acceptStream(header, validate, noop)).rejects.toThrow(/manifest/i);
	});
});

const MiB = 1024 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const control = {
	getTxControlSeq: () => 0n, sealFrame: async (...args: unknown[]) => args[4],
	openFrame: async (plaintext: Uint8Array) => ({ header: { frame_type: FRAME_CONTROL }, plaintext })
} as unknown as AsyncTransferSession;

function session() {
	let tx = 0, rx = 0;
	const sealFrame = async (type: number, file: number, offset: bigint, flags: number, bytes: Uint8Array) => {
		const wire = new Uint8Array(18 + bytes.length);
		const view = new DataView(wire.buffer);
		wire[0] = type;
		wire[1] = flags;
		view.setUint32(2, file);
		view.setUint32(6, tx++);
		view.setFloat64(10, Number(offset));
		wire.set(bytes, 18);
		return wire;
	};
	return {
		sealFrame,
		async sealFrameBatch(items) {
			return Promise.all(items.map((i) => sealFrame(i.frameType, i.fileId, i.chunkIndex, i.flags, i.plaintext)));
		},
		async openFrame(wire, options) {
			const view = new DataView(wire.buffer);
			const seq = view.getUint32(6);
			if (seq !== rx++ || !options?.transferOwnership) throw new Error('Bad sequence or ownership');
			const header = {
				frame_type: wire[0], flags: wire[1], file_id: view.getUint32(2), chunk_index: view.getFloat64(10), seq
			};
			return { header, plaintext: wire.subarray(18) };
		},
		free: vi.fn(async () => {})
	} satisfies Partial<AsyncTransferSession> as unknown as AsyncTransferSession;
}

class Socket extends EventTarget {
	onmessage: ((ev: { data: ArrayBufferLike }) => void) | null = null;
	onclose: (() => void) | null = null;
	closed = false;
	bufferedAmount = 0;
	bufferedAmountLowThreshold = 0;
	sent: Uint8Array[] = [];
	send(wire: Uint8Array) { this.sent.push(wire); }
	close() {
		if (this.closed) return;
		this.closed = true;
		this.onclose?.();
	}
	lane(id: number): StreamLane {
		return { id, channel: this as unknown as StreamLane['channel'], session: session() };
	}
	controls() {
		return this.sent.filter((w) => w[0] === FRAME_CONTROL).map((w) => JSON.parse(decoder.decode(w.subarray(18))));
	}
}

function receive(storage = disk()) {
	const options = {
		validateManifestJson: validate, onManifest: vi.fn(), onStart: vi.fn(), onTicket: vi.fn(),
		onProgress: vi.fn(), onEnd: vi.fn(), onError: vi.fn()
	};
	const receiver = new StreamReceiver(storage.saver, options);
	const socket = new Socket();
	const host = session();
	receiver.attach(socket.lane(1));
	const push = async (pos: number, bytes: Uint8Array, type = FRAME_FILE_CHUNK) => {
		const frame = await host.sealFrame(type, 0, BigInt(pos), 0, bytes);
		socket.onmessage?.({ data: frame.buffer });
		await vi.advanceTimersByTimeAsync(0);
	};
	return { ...storage, ...options, receiver, socket, push };
}

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

describe('stream receiver', () => {
	it('goes on saving what is here after the host has left', async () => {
		const p = receive();
		let saved = () => {};
		p.close.mockImplementationOnce(() => new Promise<void>((resolve) => (saved = resolve)));
		const head = prefix(selection(Uint8Array.of(1, 2), Uint8Array.of(3)));
		await p.push(0, head);
		await p.push(head.length, Uint8Array.of(1, 2));
		expect(p.receiver.complete).toBe(false);
		await p.push(head.length + 2, Uint8Array.of(3));
		expect(p.receiver.complete).toBe(true);
		await p.push(0, encoder.encode('{"type":"cancel"}'), FRAME_CONTROL);
		expect(p.onEnd).toHaveBeenCalledOnce();
		expect(p.abort).not.toHaveBeenCalled();
		saved();
		await vi.advanceTimersByTimeAsync(0);
		expect(p.files.size).toBe(2);
		expect(p.onProgress.mock.lastCall![0]).toMatchObject({ state: 'completed', filesCompleted: 2 });
	});

	it('drops an incomplete transfer when the host cancels', async () => {
		const p = receive();
		const head = prefix(selection(Uint8Array.of(1, 2)));
		await p.push(0, head);
		await p.push(head.length, Uint8Array.of(1));
		await p.push(0, encoder.encode('{"type":"cancel"}'), FRAME_CONTROL);
		expect(p.onEnd).toHaveBeenCalledOnce();
		expect(p.abort).toHaveBeenCalledOnce();
	});

	it('does not forget an announced pause when another lane delivers its last frame', async () => {
		const p = receive();
		await p.push(0, prefix(selection(new Uint8Array(9))));
		await p.push(0, encoder.encode('{"type":"keepalive","next":20000}'), FRAME_CONTROL);
		await p.push(prefix(selection(new Uint8Array(9))).length, new Uint8Array(4));
		await vi.advanceTimersByTimeAsync(15_000);
		expect(p.receiver.silence()).toBeLessThan(0);
		await p.push(0, encoder.encode('{"type":"keepalive","next":2000}'), FRAME_CONTROL);
		await vi.advanceTimersByTimeAsync(3_000);
		expect(p.receiver.silence()).toBeGreaterThan(0);
	});

	it('announces the chosen route on the ticket even when data waits for Resume', async () => {
		const p = receive();
		await p.push(0, encoder.encode(JSON.stringify({ type: 'ticket', version: 1, ticket: 'a'.repeat(43) })), FRAME_CONTROL);
		expect(p.onStart).toHaveBeenCalledOnce();
		expect(p.receiver.started).toBe(true);
		await p.push(0, prefix(selection(new Uint8Array())));
		expect(p.onStart).toHaveBeenCalledOnce();
		expect(p.files.size).toBe(1);
	});

	it('reports the host goodbye immediately after the final save', async () => {
		const p = receive();
		await p.push(0, prefix(selection(new Uint8Array())));
		await p.push(0, encoder.encode('{"type":"cancel"}'), FRAME_CONTROL);
		expect(p.onEnd).toHaveBeenCalledOnce();
		expect(p.files.size).toBe(1);
	});

	it('stays quiet until data, reports held ranges on a new lane and drops exact repeats', async () => {
		const { socket, receiver, push, onStart, onProgress, files } = receive();
		await push(0, encoder.encode('{"type":"keepalive","next":2000}'), FRAME_CONTROL);
		await vi.advanceTimersByTimeAsync(500);
		expect(receiver.silence()).toBe(-1500);
		expect(socket.sent).toHaveLength(0);
		const header = prefix(selection(new Uint8Array(3)));
		await push(header.length, Uint8Array.of(1, 2));
		expect(socket.controls()).toEqual([{ type: 'ack', at: 0, rx: 1, saved: 0, win: 16 * MiB }]);
		await push(header.length, Uint8Array.of(1, 2));
		await push(header.length + 2, Uint8Array.of(3));
		await vi.advanceTimersByTimeAsync(25);
		expect(socket.controls().at(-1)).toMatchObject({ rx: 3 });
		const other = new Socket();
		receiver.attach(other.lane(2));
		await push(0, header);
		expect(other.controls()[0].have).toEqual([[header.length, header.length + 3]]);
		expect(onStart).toHaveBeenCalledOnce();
		expect(await files.get('file-0')!.bytes()).toEqual(Uint8Array.of(1, 2, 3));
		expect(onProgress.mock.lastCall![0]).toMatchObject({ state: 'completed', activeLanes: 2 });
		for (const lane of [socket, other]) expect(lane.controls().at(-1)).toMatchObject({ saved: 1 });
		receiver.close();
		expect(receiver.laneCount).toBe(0);
	});

	it.each([
		[[16 * MiB, 1]], [[20, 10], [19, 2]], [[20, 10], [20, 8]], [[1, 1], [0, 2]],
		[[0, 0]], [[0, 65_473]], [[0, 4]]
	])('ends on invalid data %j', async (...frames) => {
		const { push, onError, socket } = receive();
		for (const [pos, size] of frames) await push(pos, new Uint8Array(size));
		expect(onError).toHaveBeenCalledOnce();
		expect(socket.closed).toBe(true);
	});

	it('authenticates the last queued frame before freeing a closed session', async () => {
		const { onError, receiver } = receive();
		const socket = new Socket();
		const lane = socket.lane(1);
		receiver.attach(lane);
		const bad = new Uint8Array(18);
		bad[9] = 4;
		socket.onmessage!({ data: bad.buffer });
		socket.close();
		expect(lane.session.free).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(0);
		expect(onError.mock.calls[0][0].message).toContain('Bad sequence');
		expect(lane.session.free).toHaveBeenCalledOnce();
	});
});

function connect(from: Socket, to: Socket, delay: number, rate: number) {
	let ready = 0;
	from.send = (wire) => {
		from.sent.push(wire);
		const now = performance.now();
		ready = Math.max(now, ready) + wire.length / rate;
		from.bufferedAmount += wire.length;
		setTimeout(() => {
			from.bufferedAmount -= wire.length;
			if (from.bufferedAmount <= from.bufferedAmountLowThreshold) from.dispatchEvent(new Event('bufferedamountlow'));
		}, ready - now);
		setTimeout(() => {
			if (!to.closed) to.onmessage?.({ data: wire.buffer });
		}, ready - now + delay);
	};
}

function pair(files: SelectedFileItem[], storage = disk()) {
	const rx = receive(storage);
	rx.socket.close();
	const progress = vi.fn();
	const sender = new StreamSender(files, progress);
	const lanes: { host: Socket; peer: Socket; peerSession: AsyncTransferSession }[] = [];
	function attach(id: number, delay = 40, rate = 20000) {
		const host = new Socket(), peer = new Socket();
		const link = peer.lane(id);
		lanes.push({ host, peer, peerSession: link.session });
		connect(host, peer, delay, rate);
		connect(peer, host, delay, rate);
		rx.receiver.attach(link);
		sender.attach(host.lane(id));
		return { host, peer };
	}
	return { ...rx, sender, progress, attach, lanes };
}

function random(seed: number) {
	return () => {
		seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
		return seed / 2 ** 32;
	};
}

function sent(socket: Socket) {
	return socket.sent.filter((w) => w[0] === FRAME_FILE_CHUNK);
}
function payload(socket: Socket) {
	return sent(socket).reduce((sum, w) => sum + w.length - 18, 0);
}

describe('stream sender', () => {
	it('does not undo a rotation when another lane delivers the old ticket late', async () => {
		const p = pair(selection(new Uint8Array(1)));
		p.attach(1, 10);
		p.attach(2, 200);
		const ticket = 'x'.repeat(43);
		p.sender.setTicket(ticket, 'abcdefg');
		await vi.advanceTimersByTimeAsync(100);
		p.sender.setTicket(ticket, 'hijkmnp');
		await vi.advanceTimersByTimeAsync(150);
		expect(p.onTicket).toHaveBeenLastCalledWith(ticket, 'hijkmnp');
		p.sender.close();
		p.receiver.close();
	});

	it.each([1, 2, 3])('writes the original bytes with %i lanes and a fragmented list', async (count) => {
		const rand = random(count);
		const parts = [new Uint8Array(), Uint8Array.of(7), new Uint8Array(2 * MiB + 3),
			...Array.from({ length: 205 }, () => new Uint8Array(Math.floor(rand() * 200)))];
		for (const part of parts) for (let i = 0; i < part.length; i++) part[i] = rand() * 256;
		const items = selection(...parts);
		const p = pair(items);
		for (let i = 1; i <= count; i++) p.attach(i, 10 + Math.floor(rand() * 70), 10000 + rand() * 5000);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(3000);
		expect(p.onError).not.toHaveBeenCalled();
		expect(p.files.size).toBe(items.length);
		expect(await result).toBe('completed');
		expect(p.sender.heard).toBe(true);
		expect(p.progress.mock.lastCall![0]).toMatchObject({
			state: 'completed', filesCompleted: items.length, progressPercent: 100,
			connectionType: 'Secure Relay', transportDetail: 'WebSocket', rttMs: expect.any(Number)
		});
		for (const [i, part] of parts.entries()) {
			expect(Buffer.compare(await p.files.get(items[i].relativePath)!.bytes(), part)).toBe(0);
		}
	});

	describe('before the click', () => {
		/** Sizes of the texts in KB. The server answers each after `answer` ms, the click comes at `click`. */
		async function filler(userAgent: string, rtt: number, answer: number, click = Infinity, pointer: number[] = []) {
			vi.stubGlobal('navigator', { userAgent });
			const sender = new StreamSender(selection(new Uint8Array(1)), noop);
			const socket = Object.assign(new Socket(), { rttMs: [rtt, 0], ontext: () => {} });
			const texts: number[] = [];
			socket.send = (data: Uint8Array | string) => {
				if (typeof data !== 'string') return;
				texts.push(data.length / 1024);
				setTimeout(() => socket.ontext(), answer);
			};
			sender.attach(socket.lane(1));
			for (let ms = 0; ms < 2000; ms += 10) {
				if (pointer.includes(ms)) sender.expectClick();
				if (ms === click) void sender.start(true);
				await vi.advanceTimersByTimeAsync(10);
			}
			sender.close();
			return texts;
		}
		const windows = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)';

		it('opens the window of a distant Windows host in steps', async () => {
			expect(await filler(windows, 90, 120)).toEqual([14, 28, 56, 112]);
		});

		it('stops on a slow line, with the click, and where it would not help', async () => {
			expect(await filler(windows, 90, 190)).toEqual([14]);
			expect(await filler(windows, 90, 100, 150)).toEqual([14, 28]);
			expect(await filler(windows, 20, 25)).toEqual([]);
		});

		it('waits for the pointer where the system forgets the window', async () => {
			const mac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)';
			expect(await filler(mac, 90, 120)).toEqual([]);
			expect(await filler(mac, 90, 120, Infinity, [100, 200])).toEqual([14, 28, 56, 112]);
			expect(await filler(mac, 90, 170, Infinity, [0, 1200])).toEqual([14, 28, 56, 112, 14, 28, 56, 112]);
			expect(await filler(windows, 90, 120, Infinity, [1200])).toEqual([14, 28, 56, 112]);
		});
	});

	it('spreads 200 KB before any answer', async () => {
		const p = pair(selection(new Uint8Array(200000)));
		for (let i = 1; i <= 3; i++) p.attach(i);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(35);
		expect(p.sender.heard).toBe(false);
		for (const { host } of p.lanes) {
			expect(payload(host)).toBeGreaterThan(48000);
			expect(sent(host).every((w) => w.length <= 16320 + 18)).toBe(true);
		}
		await vi.advanceTimersByTimeAsync(300);
		expect(await result).toBe('completed');
	});

	it('limits a late connection to 64 KiB, pauses with a long heartbeat and resumes', async () => {
		const p = pair(selection(new Uint8Array(4 * MiB)));
		const result = p.sender.start(true);
		const { host } = p.attach(1);
		await vi.advanceTimersByTimeAsync(35);
		const first = payload(host);
		expect(first).toBeGreaterThan(0);
		expect(first).toBeLessThanOrEqual(65536);
		p.sender.pause();
		await vi.advanceTimersByTimeAsync(20500);
		expect(host.controls().at(-1)).toEqual({ type: 'keepalive', next: 20000 });
		expect(payload(host)).toBe(first);
		expect(p.receiver.silence()).toBeLessThan(0);
		p.sender.resume();
		expect(p.receiver.silence()).toBeLessThan(-10_000);
		await vi.advanceTimersByTimeAsync(100);
		expect(p.receiver.silence()).toBeGreaterThan(-2000);
		await vi.advanceTimersByTimeAsync(3000);
		expect(p.files.size).toBe(1);
		expect(await result).toBe('completed');
	});

	it.each([0, 3, 5])('starts from a checkpoint with %i bytes saved', async (n) => {
		const items = selection(Uint8Array.of(1, 2, 3), Uint8Array.of(4, 5, 6));
		const storage = disk();
		const list = prefix(items);
		await storage.saver.acceptStream(list, validate, noop);
		await storage.saver.acceptStream(Uint8Array.of(1, 2, 3, 4, 5).subarray(0, n), validate, noop);
		await storage.saver.suspendForReconnect();
		const p = pair(items, storage);
		const { host } = p.attach(1);
		await vi.advanceTimersByTimeAsync(100);
		const result = p.sender.start(false);
		await vi.advanceTimersByTimeAsync(300);
		expect(payload(host)).toBe(6 - n);
		expect(await result).toBe('completed');
		expect(await p.files.get('file-1')!.bytes()).toEqual(Uint8Array.of(4, 5, 6));
	});

	it('starts fresh despite a suspended writer and an early checkpoint', async () => {
		const storage = disk();
		const items = selection(Uint8Array.of(4, 5, 6));
		await storage.saver.acceptStream(prefix(items), validate, noop);
		await storage.saver.acceptStream(Uint8Array.of(1), validate, noop);
		await storage.saver.suspendForReconnect();
		const p = pair(items, storage);
		p.attach(1);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(300);
		expect(storage.abort).toHaveBeenCalledOnce();
		expect(await result).toBe('completed');
		expect(await p.files.get('file-0')!.bytes()).toEqual(Uint8Array.of(4, 5, 6));
	});

	it.each(['sender', 'receiver'] as const)('cancels from the %s on every lane', async (side) => {
		const p = pair(selection(new Uint8Array(MiB)));
		p.attach(1);
		p.attach(2);
		const result = p.sender.start(true);
		p[side].cancel();
		await vi.advanceTimersByTimeAsync(200);
		expect(await result).toBe('cancelled');
		for (const { host, peer } of p.lanes) {
			const socket = side === 'sender' ? host : peer;
			expect(socket.controls()).toContainEqual({ type: 'cancel' });
			expect(socket.closed).toBe(true);
		}
		expect(p.onEnd).toHaveBeenCalledTimes(side === 'sender' ? 1 : 0);
	});

	it('rejects on a read error and tells the receiver', async () => {
		const items = selection(new Uint8Array(MiB));
		vi.spyOn(items[0].file, 'slice').mockImplementation(() => { throw new Error('gone'); });
		const p = pair(items);
		p.attach(1);
		await expect(p.sender.start(true)).rejects.toThrow('gone');
		await vi.advanceTimersByTimeAsync(100);
		expect(p.onEnd).toHaveBeenCalledOnce();
	});

	it('ends on a failed disk close without claiming success', async () => {
		const p = pair(selection(Uint8Array.of(1)));
		p.close.mockRejectedValueOnce(new Error('disk'));
		p.attach(1);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(200);
		expect(p.onError).toHaveBeenCalledWith(new Error('disk'));
		expect(p.files.size).toBe(0);
		p.sender.close();
		expect(await result).toBe('cancelled');
	});
});

function disconnect(lane: { host: Socket; peer: Socket }) {
	lane.host.close();
	lane.peer.close();
}

function offset(w: Uint8Array) { return new DataView(w.buffer).getFloat64(10); }

describe('relay recovery', () => {
	it('keeps its lanes on a line of 9 KB/s', async () => {
		const p = pair(selection(new Uint8Array(600_000)));
		for (let i = 1; i <= 3; i++) p.attach(i, 100, 3);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(55_000);
		expect(p.lanes.every(({ host }) => !host.closed)).toBe(true);
		expect(p.progress.mock.lastCall![0].transferredBytes).toBeGreaterThan(400_000);
		await vi.advanceTimersByTimeAsync(25_000);
		expect(await result).toBe('completed');
	});

	it('notices a lane whose frames get lost although reports still come back on it', async () => {
		const p = pair(selection(new Uint8Array(48 * MiB)));
		const { host, peer } = p.attach(1, 40, 2000);
		p.attach(2, 40, 1000);
		const failed = vi.fn();
		p.sender.start(true).catch(failed);
		await vi.advanceTimersByTimeAsync(1000);
		host.send = () => {};
		await vi.advanceTimersByTimeAsync(2000); // What is on the way still arrives.
		const { rx } = peer.controls().at(-1);
		for (let s = 0; s < 8 && !host.closed; s++) {
			peer.send(await p.lanes[0].peerSession.sealFrame(FRAME_CONTROL, 0, 0n, 0,
				encoder.encode(JSON.stringify({ type: 'ack', rx, at: 0, win: 16 * MiB, saved: 0 }))));
			await vi.advanceTimersByTimeAsync(1000);
		}
		expect(failed).not.toHaveBeenCalled();
		expect(host.closed).toBe(true);
		expect(p.lanes[1].host.closed).toBe(false);
		p.sender.close();
	});

	it('notices a dead lane soon although its first megabyte took long', async () => {
		const p = pair(selection(new Uint8Array(16 * MiB)));
		for (let i = 1; i <= 3; i++) p.attach(i, 50, 60);
		void p.sender.start(true);
		await vi.advanceTimersByTimeAsync(25_000);
		const [{ host, peer }, other] = p.lanes;
		peer.send = () => {};
		await vi.advanceTimersByTimeAsync(10_000);
		expect(host.closed).toBe(true);
		expect(other.host.closed).toBe(false);
		p.sender.close();
	});

	it('does not send a photo twice on an ordinary line', async () => {
		const p = pair(selection(new Uint8Array(3 * MiB)));
		for (let i = 1; i <= 3; i++) p.attach(i, 40, 300);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(6_000);
		expect(await result).toBe('completed');
		expect(p.lanes.reduce((sum, { host }) => sum + payload(host), 0)).toBeLessThan(3.5 * MiB);
	});

	it('notices a dead connection when only a heartbeat waits for its answer', async () => {
		const p = pair(selection(new Uint8Array(1000)));
		let saved = () => {};
		p.close.mockImplementationOnce(() => new Promise<void>((resolve) => (saved = resolve)));
		const { host } = p.attach(1);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(10_000);
		expect(p.receiver.complete).toBe(true);
		expect(host.closed).toBe(false);
		host.send = () => {};
		await vi.advanceTimersByTimeAsync(8_000);
		expect(host.closed).toBe(true);
		p.attach(1);
		saved();
		await vi.advanceTimersByTimeAsync(200);
		expect(await result).toBe('completed');
	});

	it('replaces a new connection that is dead from the start while the last file closes', async () => {
		const p = pair(selection(new Uint8Array(1000)));
		p.close.mockImplementationOnce(() => new Promise(() => {}));
		const { host } = p.attach(1);
		void p.sender.start(true);
		await vi.advanceTimersByTimeAsync(1000);
		host.close();
		const next = new Socket();
		p.sender.attach(next.lane(1));
		await vi.advanceTimersByTimeAsync(9000);
		expect(next.closed).toBe(true);
		p.sender.close();
	});

	it('gives the next connection of a silent lane more time until one answers', async () => {
		const p = pair(selection(new Uint8Array(100_000)));
		const result = p.sender.start(true);
		async function lifetime() {
			const { host } = p.attach(1);
			host.send = () => {};
			await vi.advanceTimersByTimeAsync(0);
			for (let s = 1; ; s++) {
				await vi.advanceTimersByTimeAsync(1_000);
				if (host.closed) return s;
			}
		}
		expect(await lifetime()).toBe(6);
		expect(await lifetime()).toBe(11);
		expect(await lifetime()).toBe(21);
		p.attach(1);
		await vi.advanceTimersByTimeAsync(500);
		expect(await result).toBe('completed');
	});

	it('recovers random losses, including a complete outage, with the original frame bounds', async () => {
		const rand = random(75);
		const bytes = new Uint8Array(12 * MiB);
		for (let i = 0; i < bytes.length; i += 133) bytes[i] = rand() * 256;
		const p = pair(selection(bytes));
		const active = [1, 2, 3].map((id) => p.attach(id, 50 * id));
		const result = p.sender.start(true);
		for (let i = 0; i < 6; i++) {
			await vi.advanceTimersByTimeAsync(30 + Math.floor(rand() * 60));
			const n = Math.floor(rand() * 3);
			disconnect(active[n]);
			active[n] = p.attach(n + 1);
		}
		active.forEach(disconnect);
		expect(p.sender.laneCount).toBe(0);
		await vi.advanceTimersByTimeAsync(200);
		p.attach(1);
		p.attach(2);
		await vi.advanceTimersByTimeAsync(4000);
		expect(p.onError).not.toHaveBeenCalled();
		expect(p.files.size).toBe(1);
		expect(await result).toBe('completed');
		expect(Buffer.compare(await p.files.get('file-0')!.bytes(), bytes)).toBe(0);
		const bounds = new Map<number, number>();
		for (const { host } of p.lanes) for (const w of sent(host)) {
			expect(bounds.get(offset(w)) ?? w.length).toBe(w.length);
			bounds.set(offset(w), w.length);
		}
	});

	it('rescues a swallowed tail on the other lanes within 700 ms and one round trip', async () => {
		const items = selection(new Uint8Array(3 * MiB - 4096));
		const p = pair(items);
		const slow = p.attach(1);
		p.attach(2);
		p.attach(3);
		slow.host.send = (w) => { slow.host.sent.push(w); };
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(780);
		expect(payload(slow.host)).toBeGreaterThan(900000);
		expect(p.files.size).toBe(1);
		expect(await result).toBe('completed');
		const total = p.lanes.reduce((sum, { host }) => sum + payload(host), 0);
		expect(total - items[0].size - prefix(items).length).toBeLessThanOrEqual(2 * MiB);
	});

	it('repeats the missing head of a full window and retires a silent socket', async () => {
		const p = pair(selection(new Uint8Array(20 * MiB)));
		const slow = p.attach(1, 20, 100000);
		slow.host.send = (w) => { slow.host.sent.push(w); };
		const fast = p.attach(2, 20, 100000);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(699);
		expect(sent(fast.host).filter((w) => offset(w) === 0)).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(51);
		expect(sent(fast.host).filter((w) => offset(w) === 0)).toHaveLength(1);
		await vi.advanceTimersByTimeAsync(5500);
		expect(slow.host.closed).toBe(true);
		expect(p.files.size).toBe(1);
		expect(await result).toBe('completed');
	});

	it('never exceeds the disk window, keeps idle lanes alive and waits 30 s for close', async () => {
		// Four files may wait for their close. The fourth one stops the writing.
		const items = selection(...Array.from({ length: 4 }, () => Uint8Array.of(1)), new Uint8Array(18 * MiB));
		const p = pair(items);
		p.close.mockImplementationOnce(() => new Promise((resolve) => setTimeout(resolve, 30000)));
		const { host, peer } = p.attach(1);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(29800);
		expect(payload(host)).toBeGreaterThan(15 * MiB);
		expect(payload(host)).toBeLessThanOrEqual(16 * MiB + prefix(items).length + 4);
		expect(peer.controls().at(-1).saved).toBe(0);
		expect(host.controls().at(-1)).toEqual({ type: 'keepalive', next: 2000 });
		expect(p.receiver.silence()).toBeLessThan(0);
		await vi.advanceTimersByTimeAsync(3000);
		expect(p.files.size).toBe(5);
		expect(await result).toBe('completed');
	});
});

function direct(saver: ReceiverFileSaver, sent: Record<string, unknown>[] = [], progress: (t: TransferTelemetry) => void = noop) {
	return async function(frame_type: number, plaintext: Uint8Array, file_id = 1, chunk_index = 0) {
		const session = {
			openFrame: async () => ({
				header: { frame_type, file_id, chunk_index, flags: FLAG_FINAL_CHUNK }, plaintext
			}),
			getTxControlSeq: () => 0n, sealFrame: async (...frame: unknown[]) => {
				sent.push(JSON.parse(decoder.decode(frame[4] as Uint8Array)));
				return new Uint8Array();
			}
		} as unknown as AsyncTransferSession;
		await saver.enqueueEncryptedFrame(
			{ getStats: async () => new Map() } as unknown as RTCPeerConnection,
			{ readyState: 'open', send: noop } as unknown as RTCDataChannel,
			session, session, Uint8Array.of(1), validate, noop, progress
		);
	}
}

describe('direct bulk folders', () => {
	const photos = (n: number) => selection(...Array.from({ length: n }, (_, i) => new Uint8Array(2 * MiB).fill(i + 1)));

	function send(items: SelectedFileItem[], storage = disk({ createSha256 }), loseTail = false) {
		const { saver } = storage;
		const sender = new HostFileSender();
		const pc = { sctp: { maxMessageSize: 65536 }, getStats: async () => new Map<string, object>([
			['p', { id: 'p', type: 'candidate-pair', state: 'succeeded', nominated: true,
				currentRoundTripTime: 0.02, localCandidateId: 'l', remoteCandidateId: 'r' }],
			['l', { candidateType: 'host', protocol: 'udp' }], ['r', { candidateType: 'host' }]
		]) } as unknown as RTCPeerConnection;
		const acks: number[] = [], receipts: number[] = [], started: number[] = [];
		const errors: string[] = [];
		const peer = {
			readyState: 'open',
			send(wire: Uint8Array) {
				const msg = JSON.parse(decoder.decode(wire));
				if (msg.type === 'file_complete_ack') acks.push(msg.file_id);
				if (msg.type === 'file_received') receipts.push(msg.file_id);
				setTimeout(() => {
					if (peer.readyState === 'open') void sender.handleReceiverControlFrame(control, wire);
				}, 10);
			}
		};
		const feedback = peer as unknown as RTCDataChannel;
		let late: (() => void) | undefined;
		let lateAt = 0;
		let tails = 0;
		function lane(id: number) {
			const crypto = Object.assign(session(), { getTxDataSeq: () => 0n, getTxControlSeq: () => 0n });
			const dc = Object.assign(new EventTarget(), {
				readyState: 'open', bufferedAmount: 0,
				send(wire: Uint8Array) {
					const deliver = () => {
						if (peer.readyState !== 'open') return;
						void saver.enqueueEncryptedFrame(pc, feedback, crypto, control, wire, validate, noop, noop, id)
							.catch(err => { errors.push(err.message); disconnect(); });
					};
					if (wire[0] === FRAME_FILE_CHUNK) {
						const file = new DataView(wire.buffer).getUint32(2);
						if (!offset(wire)) started.push(file);
						if (file === 2 && !offset(wire) && late) {
							setTimeout(deliver, 10);
							setTimeout(late, 10);
							return;
						}
						if (loseTail && file === 1 && wire[1] && ++tails === 1) {
							dc.bufferedAmount = 8 * MiB;
							late = () => { lateAt = saver.streamBytes; deliver(); };
							return;
						}
					}
					setTimeout(deliver, 10);
				}
			});
			if (id) sender.attachLane(id, pc, dc as RTCDataChannel, crypto);
			return { dc, crypto };
		}
		const { dc, crypto } = lane(0);
		function disconnect() {
			peer.readyState = dc.readyState = 'closed';
			dc.dispatchEvent(new Event('close'));
		}
		for (let id = 1; id <= 4; id++) lane(id);
		const resume = saver.isSuspended();
		if (resume) void saver.sendResumeRequest(feedback, control);
		const progress: TransferTelemetry[] = [];
		const done = sender.sendFiles(pc, dc as RTCDataChannel, crypto, items, t => progress.push(t), {
			dedicatedControlLane: true, expectResumeRequest: resume, createSha256
		}).then(() => performance.now(), err => err.message);
		return { ...storage, sender, progress, done, disconnect, errors, acks, receipts, started,
			get lateAt() { return lateAt; }, get tails() { return tails; } };
	}

	it('overlaps 100 ms closes across 20 photos at 20 ms RTT', async () => {
		const p = send(photos(20));
		let closing = 0, peak = 0;
		p.close.mockImplementation(async () => {
			peak = Math.max(peak, ++closing);
			await new Promise(resolve => setTimeout(resolve, 100));
			closing--;
		});
		await vi.advanceTimersByTimeAsync(5000);
		expect(p.errors).toEqual([]);
		expect(await p.done).toBeLessThan(1800);
		expect(peak).toBeGreaterThan(1);
		expect(peak).toBeLessThanOrEqual(4);
		expect(p.acks).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
		expect(p.receipts).toEqual(p.acks.slice(0, -1));
		expect(p.progress.at(-1)).toMatchObject({ state: 'completed', filesCompleted: 20 });
	});

	it('holds the fifth file until a close frees a slot and confirms saves in order', async () => {
		const p = send(photos(5));
		const first = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => first.promise);
		await vi.advanceTimersByTimeAsync(1500);
		expect(p.started).toEqual([1, 2, 3, 4]);
		expect(p.receipts).toEqual([1, 2, 3]);
		expect(p.acks).toEqual([]);
		expect(p.sender['completedFileAckSet'].size).toBe(0);
		expect(p.progress.every(t => !t.filesCompleted)).toBe(true);
		first.resolve();
		await vi.advanceTimersByTimeAsync(1000);
		expect(p.acks).toEqual([1, 2, 3, 4, 5]);
		expect(await p.done).toBeLessThan(2500);
	});

	it('leaves room for three pending save acknowledgements in the next ordered run', async () => {
		const items = selection(...Array(3).fill(new Uint8Array(2 * MiB)), ...Array(126).fill(new Uint8Array()));
		const p = send(items);
		const first = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => first.promise);
		await vi.advanceTimersByTimeAsync(1500);
		expect(p.receipts).toEqual([1, 2, 3]);
		expect(p.started).toHaveLength(3 + 125);
		first.resolve();
		await vi.advanceTimersByTimeAsync(1000);
		expect(await p.done).toBeLessThan(2500);
		expect(p.receipts).toEqual([1, 2, 3]);
		expect(p.acks).toHaveLength(items.length);
	});

	it('recovers the missing tail before advancing and ignores its late copy during the next file', async () => {
		const items = photos(4);
		const p = send(items, undefined, true);
		const first = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => first.promise);
		await vi.advanceTimersByTimeAsync(800);
		expect(p.started).toEqual([1]);
		expect(p.receipts).toEqual([]);
		const lastProgress = p.sender['lastContiguousAt'];
		await p.sender.handleReceiverControlFrame(control, encoder.encode('{"type":"file_received","file_id":2}'));
		expect(p.sender['lastContiguousAt']).toBe(lastProgress);
		await vi.advanceTimersByTimeAsync(4000);
		expect(p.tails).toBe(2);
		expect(p.started).toEqual([1, 2, 3, 4]);
		expect(p.lateAt).toBeGreaterThan(2 * MiB);
		expect(p.lateAt).toBeLessThan(4 * MiB);
		first.resolve();
		await vi.advanceTimersByTimeAsync(1000);
		expect(p.errors).toEqual([]);
		expect(await p.done).toBeLessThan(5800);
		expect(Buffer.compare(await p.files.get('file-0')!.bytes(), await items[0].file.bytes())).toBe(0);
	});

	it('fails both ends when the first close fails after handoff', async () => {
		const p = send(photos(3));
		const first = Promise.withResolvers<void>(), second = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => first.promise).mockImplementationOnce(() => second.promise);
		await vi.advanceTimersByTimeAsync(1000);
		expect(p.started).toEqual([1, 2, 3]);
		first.reject(new Error('disk full'));
		await vi.advanceTimersByTimeAsync(100);
		expect(p.errors).toEqual(['disk full']);
		second.resolve();
		expect(await p.done).toBe('Primary DataChannel closed while confirming file completion.');
		expect(p.acks).toEqual([]);
		expect(p.progress.some(t => t.state === 'completed')).toBe(false);
		expect(await p.saver.getResumeCheckpoint()).toBeNull();
	});

	it('drains two closes on disconnect and resumes the third photo at its written prefix', async () => {
		const items = photos(4);
		const p = send(items);
		const first = Promise.withResolvers<void>(), second = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => first.promise).mockImplementationOnce(() => second.promise);
		for (let ms = 0; ms < 1500 && p.saver.streamBytes <= 4 * MiB; ms++) await vi.advanceTimersByTimeAsync(1);
		expect(p.close).toHaveBeenCalledTimes(2);
		expect(p.saver.streamBytes).toBeGreaterThan(4 * MiB);
		expect(p.saver.streamBytes).toBeLessThan(6 * MiB);
		expect(p.acks).toEqual([]);
		p.disconnect();
		const checkpoint = p.saver.suspendForReconnect();
		first.resolve();
		await vi.advanceTimersByTimeAsync(100);
		expect(p.saver.isSuspended()).toBe(false);
		second.resolve();
		expect(await checkpoint).toMatchObject({ completedFileIds: [1, 2], currentFileId: 3,
			byteOffset: p.saver.streamBytes - 4 * MiB, transferredBytes: p.saver.streamBytes });
		const resumed = send(items, p);
		await vi.advanceTimersByTimeAsync(1500);
		expect(resumed.errors).toEqual([]);
		expect(resumed.started).toEqual([4]);
		expect(resumed.acks).toEqual([3, 4]);
		expect(resumed.progress.at(-1)?.state).toBe('completed');
		for (const item of items) {
			expect(Buffer.compare(await p.files.get(item.relativePath)!.bytes(), await item.file.bytes())).toBe(0);
		}
	});
});

describe('WebRTC folder closes', () => {
	async function folder(...sizes: number[]) {
		const storage = disk();
		const first = Promise.withResolvers<void>();
		storage.close.mockImplementationOnce(() => first.promise);
		const sent: Record<string, unknown>[] = [];
		const progress: TransferTelemetry[] = [];
		const receive = direct(storage.saver, sent, t => progress.push(t));
		await receive(FRAME_MANIFEST, encodeManifest(selection(...sizes.map(size => new Uint8Array(size)))));
		const chunk = (id: number, index = 0) => receive(FRAME_FILE_CHUNK, Uint8Array.of(id), id, index);
		const finish = (id: number) => receive(FRAME_FILE_COMPLETE, new Uint8Array(), id);
		const acks = () => sent.filter(m => String(m.type).endsWith('_ack')).map(m => m.file_id ?? m.type);
		return { ...storage, first, sent, progress, receive, chunk, finish, acks };
	}

	it('returns credit during close but confirms and reports saves in order', async () => {
		const rx = await folder(1, 1, 1);
		await rx.chunk(1);
		const first = rx.finish(1);
		await vi.advanceTimersByTimeAsync(300);
		const done = Promise.all([first, rx.chunk(2), rx.finish(2), rx.chunk(3), rx.finish(3)]);
		await vi.advanceTimersByTimeAsync(1000);
		expect([...rx.files.keys()]).toEqual(['file-1', 'file-2']);
		expect(rx.sent.filter(m => m.type === 'credit').reduce((n, m) => n + Number(m.bytes), 0)).toBe(3);
		expect(rx.acks()).toEqual([]);
		expect(rx.saver.streamSaved).toBe(0);
		expect(rx.progress.every(t => !t.filesCompleted && t.currentFileName === 'file-0')).toBe(true);
		rx.first.resolve();
		await done;
		expect(rx.acks()).toEqual([1, 2, 3, 'transfer_complete_ack']);
		expect(rx.progress.filter(t => t.filesCompleted).map(t => [t.currentFileName, t.filesCompleted, t.state]))
			.toEqual([['file-0', 1, 'transferring'], ['file-1', 2, 'transferring'], ['file-2', 3, 'completed']]);
	});

	it('limits pending closes to four', async () => {
		const rx = await folder(1, 1, 1, 1, 1);
		const done = Promise.all([1, 2, 3, 4, 5].flatMap(id => [rx.chunk(id), rx.finish(id)]));
		await vi.advanceTimersByTimeAsync(0);
		expect(rx.close).toHaveBeenCalledTimes(4);
		rx.first.resolve();
		await done;
		expect(rx.files.size).toBe(5);
	});

	it.each([FRAME_FILE_COMPLETE, FRAME_FILE_CHUNK])('ignores a retry of frame %i while closing', async type => {
		const rx = await folder(1, 1);
		await rx.chunk(1);
		const first = rx.finish(1);
		const next = rx.chunk(2);
		await vi.advanceTimersByTimeAsync(0);
		expect(rx.saver.streamBytes).toBe(2);
		await next;
		const retry = type === FRAME_FILE_COMPLETE ? rx.finish(1) : rx.chunk(1);
		await vi.advanceTimersByTimeAsync(0);
		expect(rx.acks()).toEqual([]);
		rx.first.resolve();
		await Promise.all([first, retry]);
		await rx.finish(2);
		expect(rx.acks()).toEqual([1, 2, 'transfer_complete_ack']);
		expect(rx.saver.streamBytes).toBe(2);
	});

	it('rejects the original frame and stops at a failed background close', async () => {
		const rx = await folder(1, 2);
		await rx.chunk(1);
		const saved = rx.finish(1);
		const writing = rx.chunk(2);
		await vi.advanceTimersByTimeAsync(0);
		expect(rx.saver.streamBytes).toBe(2);
		rx.first.reject(new Error('disk full'));
		await expect(saved).rejects.toThrow('disk full');
		await writing;
		expect(rx.abort).toHaveBeenCalledTimes(2);
		expect(await rx.saver.getResumeCheckpoint()).toBeNull();
		expect(rx.acks()).toEqual([]);
	});

	it.each([4, 5])('reports a fourth close failure with the first still pending (%i files)', async count => {
		const rx = await folder(...Array(count).fill(1));
		rx.close.mockResolvedValueOnce().mockResolvedValueOnce().mockRejectedValueOnce(new Error('disk full'));
		const failed = vi.fn();
		const done = Promise.all([1, 2, 3, 4].flatMap(id => [rx.chunk(id), rx.finish(id)])).catch(failed);
		await vi.advanceTimersByTimeAsync(0);
		expect(failed).toHaveBeenCalledWith(new Error('disk full'));
		rx.first.resolve();
		await done;
		expect(rx.acks()).toEqual([]);
	});

	it('drains closes before suspending and resumes the next writer', async () => {
		const rx = await folder(1, 2);
		const writing = Promise.all([rx.chunk(1), rx.finish(1), rx.chunk(2)]);
		await vi.advanceTimersByTimeAsync(0);
		expect(rx.saver.streamBytes).toBe(2);
		const checkpoint = rx.saver.suspendForReconnect();
		await vi.advanceTimersByTimeAsync(0);
		expect(rx.saver.isSuspended()).toBe(false);
		rx.first.resolve();
		await writing;
		expect(await checkpoint).toMatchObject({ completedFileIds: [1], currentFileId: 2, byteOffset: 1, transferredBytes: 2 });
		await rx.receive(FRAME_CONTROL, encoder.encode('{"type":"resume_accepted"}'));
		await rx.chunk(2, 1);
		await rx.finish(2);
		expect(await rx.files.get('file-1')!.bytes()).toEqual(Uint8Array.of(2, 2));
		expect(rx.acks()).toEqual([1, 2, 'transfer_complete_ack']);
	});

	it.each([true, false])('keeps feedback on a large file until close (last = %s)', async last => {
		const rx = await folder(1, 16 * MiB, ...(last ? [] : [1]));
		const first = rx.chunk(1);
		const saved = rx.finish(1);
		const large = Promise.withResolvers<void>();
		rx.close.mockImplementationOnce(() => large.promise);
		const bytes = new Uint8Array(65_472);
		let index = 0;
		const chunks = [];
		for (let i = 0; i < 16 * MiB; i += bytes.length) {
			chunks.push(rx.receive(FRAME_FILE_CHUNK, bytes.subarray(0, 16 * MiB - i), 2, index++));
		}
		const done = rx.finish(2);
		await vi.advanceTimersByTimeAsync(0);
		expect(rx.close).toHaveBeenCalledTimes(2);
		rx.first.resolve();
		await Promise.all([first, saved, ...chunks]);
		await vi.advanceTimersByTimeAsync(1000);
		expect(rx.sent.filter(m => 'current_file_id' in m).at(-1)).toMatchObject({ current_file_id: 2, contiguous_chunk_index: index });
		expect(rx.acks()).toEqual([1]);
		large.resolve();
		await done;
		expect(rx.acks()).toEqual(last ? [1, 2, 'transfer_complete_ack'] : [1, 2]);
	});
});

it('reports about a WebRTC file until it is closed, so that the host allows for a slow close', async () => {
	const { saver, close } = disk();
	const gate = Promise.withResolvers<void>();
	close.mockImplementationOnce(() => gate.promise);
	const sent: Record<string, unknown>[] = [];
	const receive = direct(saver, sent);
	await receive(FRAME_MANIFEST, encodeManifest(selection(new Uint8Array(2))));
	void receive(FRAME_FILE_COMPLETE, new Uint8Array());
	void receive(FRAME_FILE_CHUNK, Uint8Array.of(1, 2));
	await vi.advanceTimersByTimeAsync(1000);
	expect(close).toHaveBeenCalled();
	expect(sent.filter((m) => 'current_file_id' in m).at(-1)).toMatchObject({ current_file_id: 1, contiguous_chunk_index: 1 });
	gate.resolve();
	await vi.advanceTimersByTimeAsync(0);
	expect(sent.at(-1)).toMatchObject({ type: 'transfer_complete_ack' });
});

describe('checkpoint races', () => {
	it.each([0, 16320, 200000])('restarts on a faster second lane with an old checkpoint at %i', async (pos) => {
		const storage = disk();
		const data = new Uint8Array(512000).fill(42);
		const items = selection(data);
		const header = prefix(items);
		await storage.saver.acceptStream(header, validate, noop);
		if (pos) await storage.saver.acceptStream(new Uint8Array(pos - header.length), validate, noop);
		await storage.saver.suspendForReconnect();
		const p = pair(items, storage);
		p.attach(1, 150);
		p.attach(2, 10);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(1500);
		expect(p.onError).not.toHaveBeenCalled();
		expect(p.files.size).toBe(1);
		expect(await result).toBe('completed');
		expect(Buffer.compare(await p.files.get('file-0')!.bytes(), data)).toBe(0);
	});

	it('starts fresh although it is paused before the receiver has forgotten its checkpoint', async () => {
		const storage = disk();
		const items = selection(new Uint8Array(512000).fill(42));
		await storage.saver.acceptStream(prefix(items), validate, noop);
		await storage.saver.acceptStream(new Uint8Array(200000), validate, noop);
		await storage.saver.suspendForReconnect();
		const p = pair(items, storage);
		p.attach(1, 100, 20);
		const failed = vi.fn();
		const result = p.sender.start(true).catch(failed);
		p.sender.pause();
		await vi.advanceTimersByTimeAsync(2000);
		p.sender.resume();
		await vi.advanceTimersByTimeAsync(30_000);
		expect(failed).not.toHaveBeenCalled();
		expect(await result).toBe('completed');
	});

	it('closes the last WebRTC writer even if only FileComplete was lost', async () => {
		const storage = disk();
		const items = selection(Uint8Array.of(7), new Uint8Array());
		const receive = direct(storage.saver);
		await receive(FRAME_MANIFEST, encodeManifest(items));
		await receive(FRAME_FILE_CHUNK, Uint8Array.of(7));
		await storage.saver.suspendForReconnect();
		const p = pair(items, storage);
		p.attach(1);
		const result = p.sender.start(false);
		await vi.advanceTimersByTimeAsync(500);
		expect(p.files.size).toBe(2);
		expect(await result).toBe('completed');
		expect(await p.files.get('file-0')!.bytes()).toEqual(Uint8Array.of(7));
	});

	it('drops a file of which only the end is unconfirmed when the host cancels before resuming', async () => {
		const storage = disk();
		const receive_ = direct(storage.saver);
		await receive_(FRAME_MANIFEST, encodeManifest(selection(Uint8Array.of(7), new Uint8Array())));
		await receive_(FRAME_FILE_CHUNK, Uint8Array.of(7));
		await storage.saver.suspendForReconnect();
		const p = receive(storage);
		expect(p.receiver.complete).toBe(false);
		const abort = vi.spyOn(storage.saver, 'abort');
		await p.push(0, encoder.encode('{"type":"cancel"}'), FRAME_CONTROL);
		expect(abort).toHaveBeenCalled();
		expect(p.onEnd).toHaveBeenCalledOnce();
	});

	it('finishes from a completed checkpoint which arrived before start', async () => {
		const storage = disk();
		const items = selection(new Uint8Array());
		await storage.saver.acceptStream(prefix(items), validate, noop);
		const p = pair(items, storage);
		p.attach(1);
		await vi.advanceTimersByTimeAsync(100);
		const result = p.sender.start(false);
		await vi.advanceTimersByTimeAsync(100);
		expect(p.progress.mock.lastCall![0].state).toBe('completed');
		expect(await result).toBe('completed');
	});
});

describe('stream boundaries', () => {
	it('does not save frames waiting behind the write being suspended', async () => {
		const p = receive();
		const gate = Promise.withResolvers<void>();
		p.close.mockImplementationOnce(() => gate.promise);
		// The fourth file waits for the close of the first one.
		const list = prefix(selection(...Array.from({ length: 5 }, () => new Uint8Array(1))));
		await p.push(0, list);
		for (let i = 0; i < 5; i++) await p.push(list.length + i, Uint8Array.of(i));
		const saved = p.saver.suspendForReconnect();
		gate.resolve();
		expect(await saved).toMatchObject({ transferredBytes: 4 });
		await vi.advanceTimersByTimeAsync(0);
		expect(p.files.size).toBe(4);
		expect(p.saver.isSuspended()).toBe(true);
	});

	it.each(['abort', 'resetForFreshTransfer'] as const)('waits for detached writers on %s', async method => {
		const { saver, close } = disk();
		const gate = Promise.withResolvers<void>();
		close.mockImplementationOnce(() => gate.promise);
		await saver.acceptStream(prefix(selection(new Uint8Array(1), new Uint8Array(1))), validate, noop);
		const writing = saver.acceptStream(Uint8Array.of(1), validate, noop);
		await vi.advanceTimersByTimeAsync(0);
		const stopped = vi.fn();
		const stop = saver[method]().then(stopped);
		await vi.advanceTimersByTimeAsync(0);
		expect(stopped).not.toHaveBeenCalled();
		gate.resolve();
		await Promise.all([writing, stop]);
		expect(saver.streamSaved).toBe(0);
	});

	it('rejects a separate frame beyond the manifest, even if it arrived before the list', async () => {
		const p = receive();
		const list = prefix(selection(new Uint8Array()));
		await p.push(list.length + 1, Uint8Array.of(8));
		await p.push(0, list);
		expect(p.onError).toHaveBeenCalledOnce();
		expect(p.files.size).toBe(0);
		expect(p.socket.controls().at(-1)).toEqual({ type: 'cancel' });
	});

	it('rejects another data frame past a completed stream', async () => {
		const p = receive();
		const list = prefix(selection(new Uint8Array()));
		await p.push(0, list);
		await p.push(list.length, Uint8Array.of(1));
		expect(p.onError).toHaveBeenCalledOnce();
	});

	it('announces the longer deadline when pausing, before the next heartbeat is owed', async () => {
		const p = pair(selection(new Uint8Array(1)));
		p.close.mockImplementationOnce(() => new Promise((resolve) => setTimeout(resolve, 30000)));
		p.attach(1);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(2500);
		p.sender.pause();
		await vi.advanceTimersByTimeAsync(5000);
		expect(p.receiver.silence()).toBeLessThan(0);
		p.sender.cancel();
		expect(await result).toBe('cancelled');
	});

	it('bounds the number of short out-of-order frames as well as their total bytes', async () => {
		const p = receive();
		for (let i = 0; i < 4097; i++) await p.push(i + 1, Uint8Array.of(1));
		expect(p.onError).toHaveBeenCalledOnce();
	});
});

describe('ordered lane lifetime', () => {
	it('seals concurrently but sends in sequence, even if the second batch finishes first', async () => {
		const p = pair(selection(new Uint8Array(200000)));
		const socket = new Socket();
		const lane = socket.lane(1);
		const seal = lane.session.sealFrameBatch;
		const first = Promise.withResolvers<void>();
		let calls = 0;
		lane.session.sealFrameBatch = async (items) => {
			const frames = await seal(items);
			if (++calls === 1) await first.promise;
			return frames;
		};
		p.sender.attach(lane);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(1);
		expect(calls).toBeGreaterThan(1);
		expect(socket.sent).toHaveLength(0);
		first.resolve();
		await vi.advanceTimersByTimeAsync(2000);
		socket.sent.forEach((w, i) => expect(new DataView(w.buffer).getUint32(6)).toBe(i));
		expect(socket.controls()).toContainEqual({ type: 'keepalive', next: 2000 });
		p.sender.close();
		expect(await result).toBe('cancelled');
	});

	it('keeps the session until a slow batch settles even if a later seal fails', async () => {
		const sender = new StreamSender(selection(new Uint8Array(200000)), noop);
		const socket = new Socket(), lane = socket.lane(1);
		const first = Promise.withResolvers<Uint8Array[]>();
		lane.session.sealFrameBatch = vi.fn().mockReturnValueOnce(first.promise).mockRejectedValue(new Error('seal'));
		sender.attach(lane);
		const result = sender.start(true);
		await vi.advanceTimersByTimeAsync(10);
		expect(socket.closed).toBe(true);
		expect(lane.session.free).not.toHaveBeenCalled();
		first.resolve([]);
		await vi.advanceTimersByTimeAsync(10);
		expect(lane.session.free).toHaveBeenCalledOnce();
		sender.close();
		expect(await result).toBe('cancelled');
	});

	it('discards an early checkpoint from a larger, abandoned transfer', async () => {
		const storage = disk();
		await storage.saver.acceptStream(prefix(selection(new Uint8Array(MiB))), validate, noop);
		await storage.saver.acceptStream(new Uint8Array(80000), validate, noop);
		await storage.saver.suspendForReconnect();
		const p = pair(selection(Uint8Array.of(9)), storage);
		p.attach(1);
		await vi.advanceTimersByTimeAsync(100);
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(300);
		expect(await result).toBe('completed');
		expect(await p.files.get('file-0')!.bytes()).toEqual(Uint8Array.of(9));
	});

	it('accepts a final ack on a replacement after every earlier ack was lost', async () => {
		const p = pair(selection(new Uint8Array(100000)));
		const first = p.attach(1);
		first.peer.send = noop;
		const result = p.sender.start(true);
		await vi.advanceTimersByTimeAsync(150);
		disconnect(first);
		const next = p.attach(1);
		next.host.send = noop;
		await vi.advanceTimersByTimeAsync(150);
		expect(p.progress.mock.lastCall![0].state).toBe('completed');
		expect(await result).toBe('completed');
	});
});

it('accepts a later save on a replacement with no more bytes to send', async () => {
	const p = pair(selection(new Uint8Array(100000)));
	p.close.mockImplementationOnce(() => new Promise((resolve) => setTimeout(resolve, 500)));
	const first = p.attach(1);
	const result = p.sender.start(true);
	await vi.advanceTimersByTimeAsync(250);
	disconnect(first);
	const other = p.attach(1);
	await vi.advanceTimersByTimeAsync(1000);
	expect(payload(other.host)).toBe(0);
	expect(other.peer.controls().at(-1)).toMatchObject({ rx: 0, saved: 1 });
	expect(p.progress.mock.lastCall![0].state).toBe('completed');
	expect(await result).toBe('completed');
});

it('limits sequential reads and strips the view from each batch item once sealed', async () => {
	const items = selection(new Uint8Array(8 * MiB));
	const read = vi.spyOn(items[0].file, 'slice');
	const sender = new StreamSender(items, noop);
	const host = new Socket(), lane = host.lane(1);
	const seal = vi.spyOn(lane.session, 'sealFrameBatch');
	sender.attach(lane);
	const result = sender.start(true);
	await vi.advanceTimersByTimeAsync(100);
	const bytes = payload(host);
	expect(bytes).toBeLessThanOrEqual(MiB);
	expect(read.mock.calls.at(-1)![1]).toBeLessThanOrEqual(bytes + 4 * MiB);
	for (const [batch] of seal.mock.calls) {
		for (const frame of batch) expect(frame.plaintext.buffer.byteLength).toBe(0);
	}
	sender.cancel();
	expect(await result).toBe('cancelled');
});

it('keeps the long deadline while a paused checkpoint gets a new connection', async () => {
	const storage = disk();
	const items = selection(new Uint8Array(100000));
	await storage.saver.acceptStream(prefix(items), validate, noop);
	await storage.saver.suspendForReconnect();
	const p = pair(items, storage);
	const old = p.attach(1);
	const result = p.sender.start(false);
	p.sender.pause();
	await vi.advanceTimersByTimeAsync(5000);
	expect(p.receiver.silence()).toBeLessThan(0);
	disconnect(old);
	const other = p.attach(1);
	await vi.advanceTimersByTimeAsync(5000);
	expect(payload(other.host)).toBe(0);
	expect(p.receiver.silence()).toBeLessThan(0);
	p.sender.resume();
	await vi.advanceTimersByTimeAsync(1000);
	expect(storage.files.size).toBe(1);
	expect(await result).toBe('completed');
});

it('accepts a final save as the very first answer on an unused lane', async () => {
	const p = pair(selection(new Uint8Array(100000)));
	p.close.mockImplementationOnce(() => new Promise((resolve) => setTimeout(resolve, 500)));
	const first = p.attach(1);
	const peer = new Socket(), host = new Socket();
	connect(host, peer, 40, 20000);
	connect(peer, host, 40, 20000);
	p.receiver.attach(peer.lane(2));
	const result = p.sender.start(true);
	await vi.advanceTimersByTimeAsync(250);
	p.sender.attach(host.lane(2));
	disconnect(first);
	await vi.advanceTimersByTimeAsync(500);
	expect(peer.controls()[0]).toMatchObject({ rx: 0, saved: 1 });
	expect(p.progress.mock.lastCall![0].state).toBe('completed');
	expect(await result).toBe('completed');
});
