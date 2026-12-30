import type { AsyncTransferSession, OpenedFrameHeader, SealBatchItem } from '@lib/crypto/cryptoWorkerClient';
import { isValidPublicId } from '@lib/crypto/p2pCrypto';
import {
	FRAME_CONTROL, FRAME_FILE_CHUNK, FRAME_CRYPTO_OVERHEAD_BYTES, encodeManifest,
	type FileManifest, type SelectedFileItem, type TransferTelemetry
} from './protocolFrames';
import type { RelayChannel } from './relayLane';
import type { ReceiverFileSaver } from './transferEngine';
import { unthrottledClearInterval, unthrottledSetInterval, unthrottledClearTimeout, unthrottledSetTimeout, type UnthrottledTimerHandle } from './unthrottledTimer';

const MiB = 1024 * 1024;
const MAX_FRAMES = 4096;
const WINDOW = 16 * MiB;
const BATCH = MiB / 4;
const LARGE = 65536 - FRAME_CRYPTO_OVERHEAD_BYTES;
/** What the server's memory allows for each pair of sockets when a receiver is slower than its host. */
const MAX_LANE = 6 * MiB;
/** Fits the ten packets of a cold connection behind the ticket, and keeps a slow line answering. */
const SMALL = 12 * 1024;
/** Systems that keep the congestion window of an idle connection. */
const KEEPS_WINDOW = /Windows/;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface StreamLane {
	id: number;
	channel: RelayChannel;
	session: AsyncTransferSession;
}

class Lane {
	input = Promise.resolve();
	output = Promise.resolve();
	closed = false;
	rx = 0;

	constructor(readonly link: StreamLane) {}

	send(sealed: Promise<Uint8Array[]>) {
		// Start sealing immediately. Only delivery waits for earlier batches.
		const ready = sealed.catch(() => {
			this.link.channel.close();
			return [];
		});
		this.output = Promise.all([this.output, ready]).then(([, frames]) => {
			if (!this.closed) for (const wire of frames) this.link.channel.send(wire);
		}).catch(() => this.link.channel.close());
	}

	control(msg: object) {
		this.send(this.link.session.sealFrame(FRAME_CONTROL, 0, 0n, 0,
			encoder.encode(JSON.stringify(msg))).then((wire) => [wire]));
	}
}

abstract class Endpoint<L extends Lane> {
	protected lanes = new Map<number, L>();
	protected stopped = false;
	private queuedBytes = 0;
	private queuedFrames = 0;
	private samples: { time: number; bytes: number }[] = [];
	private since = 0;
	private initial = 0;
	protected last = performance.now();

	get laneCount() { return this.lanes.size; }
	/** Milliseconds since the other side was heard, or since the time it announced for its next sign. */
	silence() { return performance.now() - this.last; }

	protected abstract frame(lane: L, header: OpenedFrameHeader, data: Uint8Array): void;
	protected abstract fail(err: Error): void;
	protected abstract lost(lane: L): void;

	protected connect(lane: L) {
		const { channel, id, session } = lane.link;
		if (this.stopped) {
			channel.close();
			void session.free();
			return;
		}
		const old = this.lanes.get(id);
		if (old) this.drop(old);
		this.lanes.set(id, lane);
		this.last = Math.max(this.last, performance.now());
		channel.onclose = () => this.drop(lane);
		channel.onmessage = ({ data }) => {
			const wire = new Uint8Array(data);
			const size = wire.length;
			this.queuedBytes += size;
			if (size > 65536 || this.queuedBytes > 2 * WINDOW + MiB || ++this.queuedFrames > MAX_FRAMES) {
				return this.fail(new Error('Relay input exceeds memory budget.'));
			}
			lane.input = lane.input.then(async () => {
				try {
					if (this.stopped) return;
					const { header, plaintext } = await session.openFrame(wire, { transferOwnership: true });
					if (this.stopped) return;
					if (header.file_id || header.flags || !Number.isSafeInteger(header.chunk_index) ||
						header.chunk_index < 0 || (header.frame_type === FRAME_CONTROL && header.chunk_index)) {
						throw new Error('Invalid relay header.');
					}
					this.frame(lane, header, plaintext);
				} catch (err) {
					this.fail(err instanceof Error ? err : new Error(String(err)));
				} finally {
					this.queuedFrames--;
					this.queuedBytes -= size;
				}
			});
		};
	}

	protected drop(lane: L) {
		if (lane.closed) return;
		lane.closed = true;
		const { id, channel, session } = lane.link;
		this.lanes.delete(id);
		channel.onclose = channel.onmessage = null;
		channel.close();
		void Promise.all([lane.input, lane.output]).then(() => session.free());
		this.lost(lane);
	}

	protected stop(cancel = false) {
		if (this.stopped) return;
		this.stopped = true;
		for (const lane of this.lanes.values()) {
			if (cancel) {
				lane.control({ type: 'cancel' });
				void lane.output.then(() => this.drop(lane));
			} else this.drop(lane);
		}
	}

	protected begin(bytes: number) {
		this.since = performance.now();
		this.initial = bytes;
		this.samples.push({ time: this.since, bytes });
	}

	protected progress(
		state: TransferTelemetry['state'], bytes: number, total: number, saved: number,
		count: number, name: string, rttMs: number | null, backlog: number
	): TransferTelemetry {
		const time = performance.now();
		this.samples.push({ time, bytes });
		while (this.samples.length > 2 && time - this.samples[0].time > 3000) this.samples.shift();
		const first = this.samples[0];
		const speed = state === 'transferring' ? (bytes - first.bytes) * 1000 / Math.max(250, time - first.time) : 0;
		return {
			state, transferredBytes: bytes, totalBytes: total, filesCompleted: saved, totalFiles: count,
			currentFileName: name, progressPercent: total ? 100 * bytes / total : saved === count ? 100 : 0,
			currentSpeedBps: speed, averageSpeedBps: (bytes - this.initial) * 1000 / Math.max(1, time - this.since),
			etaSeconds: speed ? (total - bytes) / speed : 0,
			connectionType: 'Secure Relay', transportDetail: 'WebSocket', postQuantumActive: true,
			activeLanes: this.laneCount, rttMs, receiverBacklogBytes: backlog
		};
	}
}

class ReceiveLane extends Lane {
	pending = 0;
	reported = false;
	timer?: UnthrottledTimerHandle;
}

export class StreamReceiver extends Endpoint<ReceiveLane> {
	private at: number;
	private accepted: number;
	private win: number;
	private highest = 0;
	private held = new Map<number, Uint8Array>();
	private writing = false;
	private reporting = -Infinity;
	private active = false;
	private resuming = false;
	private resetting = false;
	private ticketVersion = 0;

	constructor(private saver: ReceiverFileSaver, private options: {
		validateManifestJson: (json: string) => Promise<void>;
		onStart: () => void;
		/** Lets this receiver back in without a click if the lanes do not come back. */
		onTicket: (ticket: string, roomId: string | null) => void;
		onManifest: (m: FileManifest) => void;
		onProgress: (t: TransferTelemetry) => void;
		onEnd: () => void;
		onError: (err: Error) => void;
	}) {
		super();
		this.at = this.accepted = saver.streamPosition;
		this.win = this.at + WINDOW;
	}

	// A paused host can choose this route long before the first byte decides whether to resume.
	started = false;
	/** The longest recent wait for data: how silent this line can be without being dead. */
	gap = 0;

	private start() {
		if (this.started) return;
		this.started = true;
		this.options.onStart();
	}

	private get end() {
		const m = !this.resetting && this.saver.streamManifest;
		return m ? this.saver.streamPosition + m.total_bytes - this.saver.streamBytes : Infinity;
	}

	/** Everything has arrived, though the disk may still be busy. The host can leave. */
	get complete() { return this.active && this.at === this.end; }

	attach(link: StreamLane) {
		const lane = new ReceiveLane(link);
		this.connect(lane);
		if (this.active || this.at) this.ack(lane);
	}

	protected lost(lane: ReceiveLane) {
		unthrottledClearTimeout(lane.timer);
	}

	private ack(lane: ReceiveLane) {
		if (this.stopped || lane.closed) return;
		unthrottledClearTimeout(lane.timer);
		lane.timer = undefined;
		lane.pending = 0;
		this.win = (this.resetting ? 0 : this.saver.streamPosition) + WINDOW;
		let have: number[][] | undefined;
		if (this.active && !lane.rx && !lane.reported) {
			lane.reported = true;
			have = [];
			for (const from of [...this.held.keys()].sort((a, b) => a - b)) {
				if (from < this.at) continue;
				const to = from + this.held.get(from)!.length;
				const last = have.at(-1);
				if (last?.[1] === from) last[1] = to;
				else have.push([from, to]);
			}
		}
		lane.control({ type: 'ack', rx: lane.rx, at: this.at, win: this.win,
			saved: this.resetting ? 0 : this.saver.streamSaved, have });
	}

	protected frame(lane: ReceiveLane, header: OpenedFrameHeader, bytes: Uint8Array) {
		const silent = this.silence();
		// A late frame does not shorten a pause that another lane has announced.
		this.last = Math.max(this.last, performance.now());
		if (header.frame_type === FRAME_CONTROL) {
			const msg = JSON.parse(decoder.decode(bytes));
			if (msg.type === 'cancel') {
				if (!this.complete) {
					this.close();
					void this.saver.abort();
				}
				return this.options.onEnd();
			}
			if (msg.type === 'ticket' && typeof msg.ticket === 'string' && msg.ticket.length >= 32) {
				if (!Number.isSafeInteger(msg.version) || msg.version <= this.ticketVersion) return;
				this.ticketVersion = msg.version;
				this.start();
				return this.options.onTicket(msg.ticket, isValidPublicId(String(msg.room_id)) ? msg.room_id : null);
			}
			if (msg.type !== 'keepalive' || !Number.isInteger(msg.next) || msg.next < 0 || msg.next > 20000) {
				throw new Error('Invalid relay keepalive.');
			}
			this.last = performance.now() + msg.next;
			if (this.active || this.at) this.ack(lane);
			if (!this.active && this.at && msg.next === 2000) {
				this.resuming = true;
				const m = this.saver.streamManifest!;
				if (this.saver.streamBytes === m.total_bytes) {
					// WebRTC may have lost FileComplete after the very last byte.
					this.active = true;
					this.begin(m.total_bytes);
					this.start();
					void this.saver.acceptStream(new Uint8Array(), this.options.validateManifestJson,
						this.options.onManifest, this.saved).catch((err) => this.fail(err));
				}
			}
			return;
		}
		this.gap = Math.max(silent, this.gap * 0.9);
		const from = header.chunk_index;
		const end = from + bytes.length;
		if (header.frame_type !== FRAME_FILE_CHUNK || !bytes.length || bytes.length > LARGE || end > this.win) {
			throw new Error('Invalid relay frame or window exceeded.');
		}
		if (!this.active) {
			this.active = true;
			this.start();
			if (this.at && (!this.resuming || !from)) {
				this.at = this.accepted = 0;
				this.win = WINDOW;
				this.writing = this.resetting = true;
				void this.saver.resetForFreshTransfer().then(() => {
					this.resetting = false;
					return this.drain();
				}).catch((err) => this.fail(err));
			}
			this.begin(this.at ? this.saver.streamBytes : 0);
		}
		const limit = this.end;
		if (end > limit || end > this.win) throw new Error('Relay frame past stream end.');
		if (end > this.at) {
			const repeat = this.held.get(from);
			if (from < this.at || (repeat && repeat.length !== bytes.length)) throw new Error('Overlapping relay frames.');
			if (!repeat) {
				if (this.held.size >= MAX_FRAMES) throw new Error('Too many queued relay frames.');
				if (from < this.highest) for (const pos of this.held.keys()) {
					if (pos >= this.at && pos < end && pos + this.held.get(pos)!.length > from) {
						throw new Error('Overlapping relay frames.');
					}
				}
				this.highest = Math.max(this.highest, end);
				this.held.set(from, bytes);
				while (this.held.has(this.at)) this.at += this.held.get(this.at)!.length;
				if (!this.writing && this.accepted < this.at) void this.drain();
			}
		}
		lane.pending += bytes.length;
		if (++lane.rx === 1 || lane.pending >= BATCH || this.at === limit) this.ack(lane);
		else lane.timer ??= unthrottledSetTimeout(() => this.ack(lane), 25);
	}

	private report = (saved = false) => {
		const m = !this.resetting && this.saver.streamManifest;
		if (!m || this.stopped) return;
		const count = this.saver.streamSaved;
		const done = count === m.total_files;
		const now = performance.now();
		if (saved || now - this.reporting >= 250) {
			this.reporting = now;
			this.options.onProgress(this.progress(done ? 'completed' : 'transferring', this.saver.streamBytes,
				m.total_bytes, count, m.total_files, m.entries[count]?.relative_path ?? '', null,
				this.at - this.saver.streamPosition));
		}
		if (saved || this.saver.streamPosition + WINDOW - this.win >= 2 * MiB) {
			for (const lane of this.lanes.values()) {
				this.ack(lane);
				if (!done) break;
			}
		}
	};

	private manifest = (m: FileManifest) => {
		if (this.highest > this.saver.streamPosition + m.total_bytes) throw new Error('Relay frame past stream end.');
		if (!this.stopped) this.options.onManifest(m);
	};

	private saved = (err?: Error) => err ? this.fail(err) : this.report(true);

	private async drain() {
		this.writing = true;
		try {
			while (!this.stopped && this.accepted < this.at) {
				const bytes = this.held.get(this.accepted)!;
				this.held.delete(this.accepted);
				await this.saver.acceptStream(bytes, this.options.validateManifestJson, this.manifest, this.saved);
				if (this.saver.streamSuspending || this.saver.isSuspended()) return this.close();
				this.accepted += bytes.length;
				this.report();
			}
		} catch (err) {
			this.fail(err as Error);
		} finally {
			this.writing = false;
		}
	}

	protected fail(err: Error) {
		if (this.stopped) return;
		this.cancel();
		this.options.onError(err);
	}

	cancel() {
		this.stop(true);
		this.held.clear();
		void this.saver.abort();
	}

	close() {
		this.stop();
		this.held.clear();
	}
}

class Source {
	readonly header: Uint8Array<ArrayBuffer>;
	readonly length: number;
	private ends: number[] = [];

	constructor(readonly files: SelectedFileItem[]) {
		const list = encodeManifest(files);
		this.header = new Uint8Array(4 + list.length);
		new DataView(this.header.buffer).setUint32(0, list.length);
		this.header.set(list, 4);
		this.length = this.header.length;
		for (const file of files) this.ends.push(this.length += file.size);
	}

	async read(from: number, to: number) {
		const parts: BlobPart[] = [];
		if (from < this.header.length) parts.push(this.header.subarray(from, to));
		let lo = 0, hi = this.ends.length;
		while (lo < hi) {
			const mid = (lo + hi) >>> 1;
			if (this.ends[mid] <= from) lo = mid + 1;
			else hi = mid;
		}
		for (let i = lo; i < this.files.length; i++) {
			const { file, size } = this.files[i];
			const start = this.ends[i] - size;
			if (start >= to) break;
			if (size) parts.push(file.slice(Math.max(0, from - start), Math.min(to - start, size)));
		}
		const blob = parts.length === 1 && parts[0] instanceof Blob ? parts[0] : new Blob(parts);
		const bytes = new Uint8Array(await blob.arrayBuffer());
		if (bytes.length !== to - from) throw new Error('Short read from selected file.');
		return bytes;
	}
}

interface Ack {
	type: 'ack';
	rx: number;
	at: number;
	win: number;
	saved: number;
	have?: [number, number][];
}

const empty = new Uint8Array();

class Span implements SealBatchItem {
	readonly frameType = FRAME_FILE_CHUNK;
	readonly fileId = 0;
	readonly flags = 0;
	readonly chunkIndex: bigint;
	plaintext: Uint8Array = empty;
	repeated = false;

	constructor(readonly from: number, readonly to: number, readonly time: number) {
		this.chunkIndex = BigInt(from);
	}
}

class SendLane extends Lane {
	pending: Span[] = [];
	bytes = 0;
	sealing = 0;
	reading = false;
	answered = false;
	last = performance.now();
	/** Since when the receiver owes an answer: the first message without one, or the last answer before it. */
	asked?: number;
	private samples: { time: number; bytes: number }[] = [];
	rate = 0;

	constructor(link: StreamLane, private base: number) { super(link); }

	confirmed(now: number, bytes: number) {
		this.bytes -= bytes;
		this.rate += bytes;
		this.samples.push({ time: now, bytes });
	}

	room(now: number) {
		while (this.samples.length && now - this.samples[0].time >= 1000) this.rate -= this.samples.shift()!.bytes;
		return Math.min(this.base + 2 * this.rate - this.bytes, MAX_LANE - this.bytes,
			MiB - this.link.channel.bufferedAmount - this.sealing);
	}
}

type Result = 'completed' | 'cancelled';

export class StreamSender extends Endpoint<SendLane> {
	private source: Source;
	private blocks: { from: number; data?: Uint8Array }[] = [];
	private next = 0;
	private readTo = 0;
	private at = 0;
	private win = 4 * MiB;
	private saved = 0;
	private early?: Ack;
	private ticket?: object;
	private ticketVersion = 0;
	private resumed = false;
	private answered = false;
	private waiting = true;
	private paused = false;
	private timer?: UnthrottledTimerHandle;
	private rtt: number | null = null;
	private reported = -Infinity;
	private missing = new Set<number>();
	private retry: Span[] = [];
	private tailBytes = 0;
	private usual = 0;
	/** The longest that a lane has recently taken for an answer. */
	private slowest = 0;
	/** Per lane ID: how much longer than usual the next connection may take for its first answer. */
	private patience = new Map<number, number>();
	private warmed = -Infinity;
	private resolve?: (result: Result) => void;
	private reject?: (err: Error) => void;

	constructor(files: SelectedFileItem[], private onProgress: (t: TransferTelemetry) => void) {
		super();
		this.source = new Source(files);
	}

	get heard() { return this.answered; }
	/** Milliseconds since an answer to a heartbeat is late. */
	silence() { return super.silence() - (this.paused ? 20_000 : 2_000); }
	get started() { return !!this.resolve; }

	/** Again when the invitation, and with it the ID of the room, changes. */
	setTicket(ticket: string, room_id: string) {
		this.ticket = { type: 'ticket', ticket, room_id, version: ++this.ticketVersion };
		for (const lane of this.lanes.values()) lane.control(this.ticket);
	}

	attach(link: StreamLane) {
		const lane = new SendLane(link, this.resolve ? 65536 : MiB);
		this.connect(lane);
		if (this.stopped) return;
		if (this.ticket) lane.control(this.ticket);
		if (this.resumed || (this.resolve && this.paused)) this.heartbeat(lane);
		link.channel.bufferedAmountLowThreshold = MiB / 2;
		link.channel.addEventListener('bufferedamountlow', this.pump);
		if (KEEPS_WINDOW.test(navigator.userAgent)) this.warmUp(lane);
		this.pump();
	}

	/**
	 * Opens the window of a distant connection before the click, so that the first files leave in one
	 * flight. For the way to the receiver the server does the same.
	 */
	private warmUp({ link: { channel } }: SendLane) {
		const rtt = channel.rttMs[0];
		if (rtt < 30) return;
		let kb = 14;
		let asked = Infinity;
		const step = () => {
			const now = performance.now();
			// More would keep the files of a slow line waiting.
			if (this.resolve || kb > 112 || now - asked > 2 * rtt) return;
			asked = now;
			channel.send('-'.repeat(kb * 1024));
			kb *= 2;
		};
		channel.ontext = step;
		step();
	}

	/** The pointer is on the button. Systems other than Windows forget the window within a second. */
	expectClick() {
		const now = performance.now();
		if (KEEPS_WINDOW.test(navigator.userAgent) || now - this.warmed < 1000) return;
		this.warmed = now;
		for (const lane of this.lanes.values()) this.warmUp(lane);
	}

	start(fresh: boolean): Promise<Result> {
		if (this.stopped) return Promise.resolve('cancelled');
		return new Promise((resolve, reject) => {
			this.resolve = resolve;
			this.reject = reject;
			this.timer = unthrottledSetInterval(() => this.tick(), 25);
			this.last = performance.now();
			for (const lane of this.lanes.values()) lane.last = this.last;
			if (fresh) this.beginAt(0);
			else if (this.early) this.resumeAt(this.early);
			this.pump();
		});
	}

	private beginAt(at: number) {
		this.waiting = false;
		this.at = this.next = this.readTo = at;
		this.begin(Math.max(0, at - this.source.header.length));
		this.report();
	}

	private resumeAt(ack: Ack) {
		if (!this.validPosition(ack)) return this.fail(new Error('Invalid relay checkpoint.'));
		this.answered = this.resumed = true;
		this.win = ack.win;
		this.saved = ack.saved;
		this.beginAt(ack.at);
		if (this.saved === this.source.files.length) {
			this.report('completed');
			this.finish('completed', true);
			return;
		}
		// Commit to the checkpoint on each ordered lane. A fresh offset zero can lose the race.
		for (const lane of this.lanes.values()) this.heartbeat(lane);
	}

	private fill() {
		while (this.blocks.length < 4 && this.readTo < this.source.length) {
			const block: (typeof this.blocks)[number] = { from: this.readTo };
			this.blocks.push(block);
			this.readTo = Math.min(this.source.length, this.readTo + MiB);
			void this.source.read(block.from, this.readTo).then((data) => {
				block.data = data;
				this.pump();
			}).catch((err) => this.fail(err));
		}
	}

	private best(size: number, now: number, except?: SendLane) {
		let choice: SendLane | undefined;
		let score = Infinity;
		for (const lane of this.lanes.values()) {
			if (lane === except || lane.reading || lane.room(now) < size) continue;
			const cost = lane.rate ? (lane.bytes + BATCH) / lane.rate : lane.bytes;
			if (cost < score) {
				score = cost;
				choice = lane;
			}
		}
		return choice;
	}

	private pump = () => {
		if (this.stopped || this.paused || this.waiting || !this.laneCount) return;
		this.fill();
		const now = performance.now();
		let rate = 0;
		for (const lane of this.lanes.values()) {
			lane.room(now);
			rate += lane.rate;
		}
		const size = () => this.next < BATCH || rate < 3 * LARGE ? SMALL : LARGE;
		while (this.retry.length) {
			const first = this.retry[0];
			if (!this.needed(first)) {
				this.retry.shift();
				continue;
			}
			const lane = this.best(first.to - first.from, now);
			if (!lane) return;
			this.repeat(lane, this.retry, BATCH, now);
		}
		while (this.next < this.source.length) {
			const { data, from } = this.blocks[0];
			if (!data) return;
			const limit = from + data.length;
			const first = Math.min(size(), limit - this.next);
			if (this.next + first > this.win) return;
			const lane = this.best(first, now);
			if (!lane) return;
			const start = this.next;
			const edge = Math.min(this.win, start + (lane.rate ? Math.min(BATCH, lane.room(now)) : first));
			const items: Span[] = [];
			while (this.next < limit) {
				const to = Math.min(limit, this.next + size());
				if (to > edge) break;
				this.missing.add(this.next);
				const span = new Span(this.next, to, now);
				span.plaintext = data.subarray(this.next - from, to - from);
				lane.pending.push(span);
				items.push(span);
				this.next = to;
			}
			this.seal(lane, items, this.next - start, now);
			if (this.next === limit) {
				this.blocks.shift();
				this.fill();
			}
		}
		if (this.tailBytes < 2 * MiB) {
			for (const lane of this.lanes.values()) {
				if (!lane.bytes) this.rescueTail(lane, now);
			}
		}
	};

	private seal(lane: SendLane, items: Span[], bytes: number, now: number) {
		lane.bytes += bytes;
		lane.sealing += bytes;
		lane.last = now;
		lane.asked ??= now;
		lane.send(lane.link.session.sealFrameBatch(items).finally(() => {
			// The receipt queue reuses the worker's batch items, without pinning read-ahead blocks.
			for (const item of items) item.plaintext = empty;
		}));
		void lane.output.then(() => {
			lane.sealing -= bytes;
			this.pump();
		});
	}

	private needed(span: Span) {
		return span.from >= this.at && this.missing.has(span.from);
	}

	private repeat(lane: SendLane, spans: Span[], budget: number, now: number) {
		let room = Math.min(budget, lane.room(now));
		const batch: Span[] = [];
		while (spans.length) {
			const span = spans[0];
			const size = span.to - span.from;
			if (size > room) break;
			spans.shift();
			if (!this.needed(span)) continue;
			const copy = new Span(span.from, span.to, now);
			copy.repeated = span.repeated = spans !== this.retry;
			batch.push(copy);
			room -= size;
		}
		if (!batch.length) return 0;
		lane.reading = true;
		lane.pending.push(...batch);
		const bytes = batch.reduce((sum, s) => sum + s.to - s.from, 0);
		lane.bytes += bytes;
		void Promise.all(batch.map((s) => this.source.read(s.from, s.to))).then((data) => {
			if (lane.closed || this.stopped) return;
			lane.reading = false;
			lane.bytes -= bytes;
			for (let i = 0; i < batch.length;) {
				const items: Span[] = [];
				let count = 0;
				while (i < batch.length && count + data[i].length <= BATCH) {
					batch[i].plaintext = data[i];
					items.push(batch[i]);
					count += data[i++].length;
				}
				this.seal(lane, items, count, now);
			}
			this.pump();
		}).catch((err) => this.fail(err));
		return bytes;
	}

	private rescueTail(idle: SendLane, now: number) {
		let slow: SendLane | undefined;
		for (const lane of this.lanes.values()) {
			if (!lane.pending.some((s) => !s.repeated && this.needed(s))) continue;
			if (!slow || lane.bytes / (lane.rate || 1) > slow.bytes / (slow.rate || 1)) slow = lane;
		}
		if (slow) {
			const tail = slow.pending.filter((s) => !s.repeated && this.needed(s)).reverse();
			this.tailBytes += this.repeat(idle, tail, 2 * MiB - this.tailBytes, now);
		}
	}

	private validPosition({ saved, at }: Ack) {
		return at <= this.source.length && (saved < this.source.files.length ||
			(saved === this.source.files.length && at === this.source.length));
	}

	protected frame(lane: SendLane, header: OpenedFrameHeader, data: Uint8Array) {
		this.last = performance.now();
		if (header.frame_type !== FRAME_CONTROL) throw new Error('Expected relay control.');
		const msg = JSON.parse(decoder.decode(data));
		if (msg.type === 'cancel') return this.close();
		const ack: Ack = msg;
		const { rx, at, win, saved } = ack;
		if (ack.type !== 'ack' || ![rx, at, win, saved].every(Number.isSafeInteger) ||
			rx < lane.rx || rx > lane.rx + lane.pending.length || at < 0 ||
			win < at || win - at > WINDOW || saved < 0) throw new Error('Invalid relay ack.');
		if (!this.resolve) {
			this.early = ack;
			return;
		}
		if (this.waiting) {
			this.resumeAt(ack);
			this.pump();
			return;
		}
		// A pre-start checkpoint can arrive after fresh data on another lane.
		// Replacement lanes always include have, even when there are no gaps.
		const first = !lane.answered;
		lane.answered = true;
		if (first && !rx && !this.resumed && !ack.have) return;
		if (at > this.next || !this.validPosition(ack)) throw new Error('Invalid relay position.');
		this.win = this.answered ? Math.max(this.win, win) : win;
		this.answered = true;
		this.at = Math.max(this.at, at);
		this.saved = Math.max(this.saved, saved);
		const now = performance.now();
		let bytes = 0;
		while (lane.rx < rx) {
			const frame = lane.pending.shift()!;
			this.missing.delete(frame.from);
			const delay = now - frame.time;
			this.rtt = Math.min(this.rtt ?? Infinity, delay);
			this.usual = this.usual ? this.usual * 0.9 + delay * 0.1 : delay;
			bytes += frame.to - frame.from;
			lane.rx++;
		}
		if (bytes) {
			lane.confirmed(now, bytes);
			this.slowest = Math.max(now - lane.asked!, this.slowest * 0.9);
			this.patience.delete(lane.link.id);
		}
		// A report about the disk alone does not show that the frames of this lane arrive.
		if (bytes || !lane.pending.length) lane.asked = lane.pending.length ? now : undefined;
		if (ack.have || this.missing.size > 512) {
			for (const pos of this.missing) {
				if (pos < this.at || ack.have?.some(([from, to]) => from <= pos && pos < to)) this.missing.delete(pos);
			}
		}
		if (this.saved === this.source.files.length) {
			this.report('completed');
			this.finish('completed', true);
			return;
		}
		if (now - this.reported >= 250) this.report();
		this.pump();
	}

	private report(state: TransferTelemetry['state'] = this.paused ? 'paused' : 'transferring') {
		this.reported = performance.now();
		const { files, header, length } = this.source;
		const t = this.progress(state, Math.max(0, this.at - header.length), length - header.length,
			this.saved, files.length, files[this.saved]?.relativePath ?? '', this.rtt && Math.round(this.rtt),
			Math.max(0, this.at + WINDOW - this.win));
		t.flowCreditBytes = this.win - this.next;
		t.senderBufferedBytes = 0;
		for (const lane of this.lanes.values()) t.senderBufferedBytes += lane.link.channel.bufferedAmount;
		this.onProgress(t);
	}

	private heartbeat(lane: SendLane) {
		lane.control({ type: 'keepalive', next: this.paused ? 20000 : 2000 });
		lane.last = performance.now();
		if (lane.answered || this.resumed) lane.asked ??= lane.last;
	}

	private tick() {
		const now = performance.now();
		const next = this.paused ? 20000 : 2000;
		for (const lane of this.lanes.values()) {
			const { id } = lane.link;
			const patience = this.patience.get(id) ?? 1;
			if (now - (lane.asked ?? now) > Math.max(5000, 3 * this.slowest) * patience) {
				// A very slow line may need longer than that for one frame.
				this.patience.set(id, Math.min(8, 2 * patience));
				this.drop(lane);
				continue;
			}
			if (!this.paused && (this.next === this.source.length || this.next + LARGE > this.win)) {
				const index = lane.pending.findIndex((s) => s.from === this.at && !s.repeated);
				const head = lane.pending[index];
				if (head && now - head.time >= Math.max(700, this.usual * 1.5)) {
					const other = this.best(head.to - head.from, now, lane);
					if (other) this.repeat(other, lane.pending.slice(index, index + 16).filter((s) => !s.repeated), MiB, now);
				}
			}
			if (now - lane.last >= next && (this.answered || this.paused || lane.pending.length)) {
				this.heartbeat(lane);
			}
		}
	}

	protected lost(lane: SendLane) {
		lane.link.channel.removeEventListener('bufferedamountlow', this.pump);
		if (this.stopped) return;
		for (const span of lane.pending) {
			if (!this.needed(span)) continue;
			let other: Span | undefined;
			for (const live of this.lanes.values()) {
				other = live.pending.find((s) => s.from === span.from);
				if (other) break;
			}
			if (other) other.repeated = false;
			else this.retry.push(span);
		}
		this.retry.sort((a, b) => a.from - b.from);
		this.pump();
	}

	pause() {
		if (this.paused || this.stopped) return;
		this.paused = true;
		if (this.resolve) for (const lane of this.lanes.values()) this.heartbeat(lane);
		if (!this.waiting) this.report();
	}

	resume() {
		if (!this.paused || this.stopped) return;
		this.paused = false;
		if (this.answered) for (const lane of this.lanes.values()) this.heartbeat(lane);
		if (!this.waiting) this.report();
		this.pump();
	}

	private finish(result: Result, cancel = false, err?: Error) {
		if (this.stopped) return;
		unthrottledClearInterval(this.timer);
		this.blocks.length = 0;
		this.stop(cancel);
		if (err) this.reject?.(err);
		else this.resolve?.(result);
	}

	protected fail(err: Error) { this.finish('cancelled', true, err); }
	close() { this.finish('cancelled'); }
	cancel() { this.finish('cancelled', true); }
}
