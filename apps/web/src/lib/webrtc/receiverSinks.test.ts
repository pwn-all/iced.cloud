import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { holdTempFile, sweepStaleTempFiles } from './opfsTemp';
import {
	FLAG_FINAL_CHUNK,
	FRAME_FILE_CHUNK,
	FRAME_FILE_COMPLETE,
	FRAME_MANIFEST,
	ReceiverFileSaver
} from './transferEngine';

const notFound = () => new DOMException('No such entry', 'NotFoundError');

/** A directory with the browser's rules: a handle creates an empty file, close() commits its data. */
class FakeDirectory {
	files = new Map<string, string>();
	dirs = new Map<string, FakeDirectory>();
	denied = false;

	async getDirectoryHandle(name: string, opts?: { create?: boolean }) {
		if (!this.dirs.has(name)) {
			if (!opts?.create) throw notFound();
			this.dirs.set(name, new FakeDirectory());
		}
		return this.dirs.get(name)!;
	}

	async getFileHandle(name: string, opts?: { create?: boolean }) {
		await new Promise((resolve) => setTimeout(resolve, 0));
		if (this.denied) throw new DOMException('Permission revoked', 'NotAllowedError');
		if (this.dirs.has(name)) throw new DOMException('Is a directory', 'TypeMismatchError');
		if (!this.files.has(name)) {
			if (!opts?.create) throw notFound();
			this.files.set(name, '');
		}
		return {
			getFile: async () => new File([this.files.get(name)!], name),
			createWritable: async () => {
				let data = '';
				return {
					write: async (part: Uint8Array) => { data += new TextDecoder().decode(part); },
					close: async () => { this.files.set(name, data); },
					abort: async () => {}
				};
			}
		};
	}

	async removeEntry(name: string) {
		if (!this.files.delete(name)) throw notFound();
	}

	async *keys() {
		yield* [...this.files.keys()];
	}
}

/** Web Locks shared by every "tab" of a test. */
function fakeLocks() {
	const held = new Map<string, Promise<unknown>>();
	return {
		held,
		async request(name: string, a: unknown, b?: unknown) {
			const opts = (b ? a : {}) as { ifAvailable?: boolean };
			const work = (b ?? a) as (lock: unknown) => unknown;
			if (opts.ifAvailable && held.has(name)) return work(null);
			while (held.has(name)) await held.get(name);
			const job = Promise.resolve(work({ name }));
			held.set(name, job.catch(() => {}));
			try {
				return await job;
			} finally {
				held.delete(name);
			}
		}
	};
}

const json = (data: unknown) => new TextEncoder().encode(JSON.stringify(data));

function receiver(dir: FakeDirectory | null, files: Record<string, string>) {
	const saver = new ReceiverFileSaver(dir as unknown as FileSystemDirectoryHandle | null);
	const pc = { getStats: async () => new Map() } as unknown as RTCPeerConnection;
	const dc = { readyState: 'open', send: () => {} } as unknown as RTCDataChannel;
	const receive = (frame_type: number, plaintext: Uint8Array, file_id = 0) => {
		const session = {
			openFrame: async () => ({
				header: { frame_type, file_id, chunk_index: 0, flags: FLAG_FINAL_CHUNK, seq: 0 },
				plaintext
			}),
			getTxControlSeq: () => 0n,
			sealFrame: async () => new Uint8Array()
		} as unknown as AsyncTransferSession;
		return saver.enqueueEncryptedFrame(
			pc, dc, session, session, new Uint8Array([1]), async () => {}, () => {}, () => {}
		);
	};
	const names = Object.keys(files);
	return {
		saver,
		start: () => receive(FRAME_MANIFEST, json({
			protocol_version: 1,
			total_files: names.length,
			total_bytes: Object.values(files).reduce((sum, data) => sum + data.length, 0),
			entries: names.map((name, i) => ({ file_id: i + 1, relative_path: name, size: files[name].length }))
		})),
		chunk: (id = 1) => receive(FRAME_FILE_CHUNK, new TextEncoder().encode(files[names[id - 1]]), id),
		finish: (id = 1) => receive(FRAME_FILE_COMPLETE, new Uint8Array(), id)
	};
}

const locks = fakeLocks();
let opfs: FakeDirectory;

beforeEach(() => {
	opfs = new FakeDirectory();
	vi.stubGlobal('navigator', { userAgent: 'desktop', locks, storage: { getDirectory: async () => opfs } });
	vi.stubGlobal('URL', { createObjectURL: () => 'blob:test', revokeObjectURL: vi.fn() });
	vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
});

afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	expect([...locks.held.keys()]).toEqual([]);
});

describe('saving into a chosen folder', () => {
	it('keeps both files when two receivers save the same name at the same time', async () => {
		const dir = new FakeDirectory();
		const a = receiver(dir, { 'report.pdf': 'from A' });
		const b = receiver(dir, { 'report.pdf': 'from B' });
		await Promise.all([a.start(), b.start()]);
		await Promise.all([a.chunk(), b.chunk()]);
		await Promise.all([a.finish(), b.finish()]);
		expect([...dir.files.values()].sort()).toEqual(['from A', 'from B']);
	});

	it('never overwrites an existing file, also when the first replacement name is taken', async () => {
		vi.spyOn(Date, 'now').mockReturnValue(1000);
		const dir = new FakeDirectory();
		dir.files.set('report.pdf', 'mine');
		dir.files.set('iced_1000_report.pdf', 'also mine');
		const rx = receiver(dir, { 'report.pdf': 'new' });
		await rx.start();
		await rx.chunk();
		await rx.finish();
		expect(dir.files.get('report.pdf')).toBe('mine');
		expect(dir.files.get('iced_1000_report.pdf')).toBe('also mine');
		expect([...dir.files.values()]).toContain('new');
	});

	it('reports a folder it may no longer read instead of treating the name as free', async () => {
		const dir = new FakeDirectory();
		const rx = receiver(dir, { 'report.pdf': 'new' });
		await rx.start();
		dir.denied = true;
		await expect(rx.chunk()).rejects.toThrow('Permission revoked');
	});

	it('leaves no empty file behind after a cancelled transfer', async () => {
		const dir = new FakeDirectory();
		const rx = receiver(dir, { 'docs/report.pdf': 'new' });
		await rx.start();
		await rx.chunk();
		const docs = dir.dirs.get('docs')!;
		expect([...docs.files.keys()]).toEqual(['report.pdf']);
		await rx.saver.abort();
		expect([...docs.files.keys()]).toEqual([]);
	});

	it('does not delete a file that someone else filled in the meantime', async () => {
		const dir = new FakeDirectory();
		const rx = receiver(dir, { 'report.pdf': 'new' });
		await rx.start();
		await rx.chunk();
		dir.files.set('report.pdf', 'written by another program');
		await rx.saver.abort();
		expect(dir.files.get('report.pdf')).toBe('written by another program');
	});

	it('cleans up when the transfer is cancelled while the file is being created', async () => {
		const dir = new FakeDirectory();
		const rx = receiver(dir, { 'report.pdf': 'new' });
		await rx.start();
		const open = dir.getFileHandle.bind(dir);
		vi.spyOn(dir, 'getFileHandle').mockImplementation(async (name, opts) => {
			const handle = await open(name, opts);
			if (opts?.create) await rx.saver.abort();
			return handle;
		});
		await rx.chunk();
		expect([...dir.files.keys()]).toEqual([]);
	});
});

describe('temporary files in browser storage', () => {
	it('removes leftovers of closed tabs but not the file another tab is receiving', async () => {
		const rx = receiver(null, { 'a.txt': 'secret' });
		await rx.start();
		await rx.chunk();
		const [live] = [...opfs.files.keys()];
		expect(live).toMatch(/^iced_rx_/);
		opfs.files.set('iced_rx_1_1', 'plaintext of a closed tab');
		opfs.files.set('iced_probe_1_x', '');
		opfs.files.set('unrelated', 'keep');
		await sweepStaleTempFiles();
		expect([...opfs.files.keys()].sort()).toEqual([live, 'unrelated'].sort());
		await rx.saver.abort();
	});

	it('protects an exported file until its download window has passed', async () => {
		const rx = receiver(null, { 'a.txt': 'secret' });
		await rx.start();
		await rx.chunk();
		vi.useFakeTimers({ toFake: ['setTimeout'] });
		const done = rx.finish();
		await vi.advanceTimersByTimeAsync(100);
		await done;
		await sweepStaleTempFiles();
		expect(opfs.files.size).toBe(1);
		await vi.advanceTimersByTimeAsync(60_000);
		expect(opfs.files.size).toBe(0);
	});

	it('does nothing without Web Locks, because it could not tell a live file from a leftover', async () => {
		vi.stubGlobal('navigator', { storage: { getDirectory: async () => opfs } });
		opfs.files.set('iced_rx_1_1', 'maybe live');
		await sweepStaleTempFiles();
		expect(opfs.files.size).toBe(1);
		(await holdTempFile('iced_rx_1_1'))();
	});
});
