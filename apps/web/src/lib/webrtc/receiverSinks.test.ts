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

/** Names that Chromium 161 refuses in a chosen folder, taken from a run of the real browser. */
const refused = [
	/["*:<>?\\|\p{Cc}\p{Cf}\p{Noncharacter_Code_Point}]/u,
	/^\.?[\p{White_Space}~]|^\.\.|[\p{White_Space}.~]$/u,
	/\.(lnk|url|scf|\{.*\})$|^(desktop\.ini|thumbs\.db)$/i
];

const bytes = (name: string) => new TextEncoder().encode(name).byteLength;
const taken = () => new DOMException('Is another kind of entry', 'TypeMismatchError');
/** The disk allows 255 bytes in a name, and Chromium adds ".crswap" to it while it writes. */
const tooLong = () => new DOMException('The state had changed', 'InvalidStateError');

/** A directory with the browser's rules: a handle creates an empty file, close() commits its data. */
class FakeDirectory {
	files = new Map<string, string>();
	dirs = new Map<string, FakeDirectory>();
	denied = false;

	async getDirectoryHandle(name: string, opts?: { create?: boolean }) {
		if (refused.some((rule) => rule.test(name))) throw new TypeError('Name is not allowed.');
		if (this.files.has(name)) throw taken();
		if (!this.dirs.has(name)) {
			if (!opts?.create) throw notFound();
			if (bytes(name) > 255) throw tooLong();
			this.dirs.set(name, new FakeDirectory());
		}
		return this.dirs.get(name)!;
	}

	async getFileHandle(name: string, opts?: { create?: boolean }) {
		await new Promise((resolve) => setTimeout(resolve, 0));
		if (this.denied) throw new DOMException('Permission revoked', 'NotAllowedError');
		if (refused.some((rule) => rule.test(name))) throw new TypeError('Name is not allowed.');
		if (this.dirs.has(name)) throw taken();
		if (!this.files.has(name)) {
			if (!opts?.create) throw notFound();
			if (bytes(name) > 255) throw tooLong();
			this.files.set(name, '');
		}
		return {
			getFile: async () => new File([this.files.get(name)!], name),
			createWritable: async () => {
				if (bytes(name) > 248) throw tooLong();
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

function receiver(
	dir: FakeDirectory | null, files: Record<string, string>,
	opts?: ConstructorParameters<typeof ReceiverFileSaver>[1]
) {
	const saver = new ReceiverFileSaver(dir as unknown as FileSystemDirectoryHandle | null, opts);
	const pc = { getStats: async () => new Map() } as unknown as RTCPeerConnection;
	const dc = { readyState: 'open', send: () => {} } as unknown as RTCDataChannel;
	const receive = (frame_type: number, plaintext: Uint8Array, file_id = 0, chunk_index = 0, flags = FLAG_FINAL_CHUNK) => {
		const session = {
			openFrame: async () => ({
				header: { frame_type, file_id, chunk_index, flags, seq: 0 },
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
		saver, receive,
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
	it('starts from zero when a suspended receiver gets a fresh fragmented manifest without resume_rejected', async () => {
		const dir = new FakeDirectory();
		const onResumeState = vi.fn();
		const rx = receiver(dir, { 'done.txt': 'done', 'next.txt': 'next' }, { onResumeState });
		await rx.start();
		await rx.chunk();
		await rx.finish();
		await rx.receive(FRAME_FILE_CHUNK, new TextEncoder().encode('ne'), 2);
		expect(await rx.saver.suspendForReconnect()).toMatchObject({ completedFileIds: [1], byteOffset: 2 });

		const manifest = json({
			protocol_version: 1, total_files: 1, total_bytes: 4,
			entries: [{ file_id: 1, relative_path: 'next.txt', size: 4 }]
		});
		await rx.receive(FRAME_MANIFEST, manifest.subarray(0, 20), 0, 0, 0);
		expect(rx.saver.isSuspended()).toBe(false);
		expect(dir.files.has('next.txt')).toBe(false);
		await rx.receive(FRAME_MANIFEST, manifest.subarray(20), 0, 1);
		expect(onResumeState.mock.calls).toEqual([[false, null]]);
		expect(await rx.saver.getResumeCheckpoint()).toMatchObject({ completedFileIds: [], transferredBytes: 0 });
		await rx.receive(FRAME_FILE_CHUNK, new TextEncoder().encode('full'), 1);
		await rx.finish();
		expect(dir.files.get('next.txt')).toBe('full');
		await expect(rx.start()).rejects.toThrow('Duplicate manifest');
	});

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

	it.each([
		['notes.txt~', 'notes.txt_'],
		['~$letter.docx', '_$letter.docx'],
		['..profile', '._profile'],
		['Really? "Yes" <b>*|.txt', 'Really_ _Yes_ _b___.txt'],
		['family \u{1F469}\u200D\u{1F467}.jpg', 'family \u{1F469}\u{1F467}.jpg'],
		['desktop.ini', 'desktop.ini_'],
		['Thumbs.db', 'Thumbs.db_'],
		['Example.URL', 'Example.URL_'],
		['Trash.{645FF040-5081-101B-9F08-00AA002F954E}', 'Trash.{645FF040-5081-101B-9F08-00AA002F954E}_'],
		['\u00AD', '_']
	])('saves "%s", which the browser refuses, as "%s"', async (name, saved) => {
		const dir = new FakeDirectory();
		const onRenamed = vi.fn();
		const rx = receiver(dir, { [`${name}/${name}`]: 'one', 'plain.txt': 'two' }, { onRenamed });
		await rx.start();
		await rx.chunk();
		await rx.finish();
		await rx.chunk(2);
		await rx.finish(2);
		expect([...dir.dirs.get(saved)!.files]).toEqual([[saved, 'one']]);
		expect([...dir.files]).toEqual([['plain.txt', 'two']]);
		expect(onRenamed.mock.calls).toEqual([[`${name}/${name}`, `${saved}/${saved}`]]);
	});

	it('keeps files apart whose names become the same, and names that are allowed', async () => {
		vi.spyOn(Date, 'now').mockReturnValue(1000);
		const dir = new FakeDirectory();
		const onRenamed = vi.fn();
		const files = { 'a?.txt': '1', 'a*.txt': '2', '.hidden': '3', 'a ~ b.txt': '4', 'a.lnk.txt': '5' };
		const rx = receiver(dir, files, { onRenamed });
		await rx.start();
		for (let id = 1; id <= 5; id++) {
			await rx.chunk(id);
			await rx.finish(id);
		}
		expect(Object.fromEntries(dir.files)).toEqual({
			'a_.txt': '1', 'iced_1001_a_.txt': '2', '.hidden': '3', 'a ~ b.txt': '4', 'a.lnk.txt': '5'
		});
		expect(onRenamed.mock.calls).toEqual([['a?.txt', 'a_.txt'], ['a*.txt', 'iced_1001_a_.txt']]);
	});

	/** Everything in the folder by its path. */
	const content = (dir: FakeDirectory, path = ''): Record<string, string> => Object.assign(
		Object.fromEntries([...dir.files].map(([name, data]) => [path + name, data])),
		...[...dir.dirs].map(([name, sub]) => content(sub, `${path}${name}/`))
	);
	async function save(dir: FakeDirectory, files: Record<string, string>) {
		let now = 1000;
		vi.spyOn(Date, 'now').mockImplementation(() => now++);
		const onRenamed = vi.fn();
		const rx = receiver(dir, files, { onRenamed });
		await rx.start();
		for (let id = 1; id <= Object.keys(files).length; id++) {
			await rx.chunk(id);
			await rx.finish(id);
		}
		return Object.fromEntries(onRenamed.mock.calls);
	}

	it('uses one other name for a shared folder whose name a file has already', async () => {
		const dir = new FakeDirectory();
		dir.files.set('backup', 'mine');
		const renamed = await save(dir, { 'backup/a': '1', 'b': '2', 'backup/sub/c': '3', 'backup/d': '4' });
		const [name] = dir.dirs.keys();
		expect(name).toMatch(/^iced_\d+_backup$/);
		expect(content(dir)).toEqual({ backup: 'mine', b: '2', [`${name}/a`]: '1', [`${name}/sub/c`]: '3', [`${name}/d`]: '4' });
		expect(renamed).toEqual({ 'backup/a': `${name}/a`, 'backup/sub/c': `${name}/sub/c`, 'backup/d': `${name}/d` });
	});

	it('does the same when only the savable name of the folder is taken', async () => {
		const dir = new FakeDirectory();
		await save(dir, { 'a*': '1', 'a?/x': '2', 'a?/y': '3' });
		const [name] = dir.dirs.keys();
		expect(content(dir)).toEqual({ a_: '1', [`${name}/x`]: '2', [`${name}/y`]: '3' });
	});

	it('shortens names that are too long for the disk, and keeps the file type', async () => {
		const dir = new FakeDirectory();
		const long = '\u{1F9CA}'.repeat(70);
		const files = { [`${long}/${long}1.jpeg`]: '1', [`${long}/${long}2.jpeg`]: '2' };
		const renamed = await save(dir, files);
		const [folder] = dir.dirs.keys();
		expect(folder).toBe('\u{1F9CA}'.repeat(55));
		const [one, two] = dir.dirs.get(folder)!.files.keys();
		expect(one).toBe(`${'\u{1F9CA}'.repeat(53)}.jpeg`);
		expect(two).toMatch(/^iced_\d+_\u{1F9CA}{53}\.jpeg$/u);
		expect(content(dir)).toEqual({ [`${folder}/${one}`]: '1', [`${folder}/${two}`]: '2' });
		expect(Object.keys(renamed)).toEqual(Object.keys(files));
	});

	it('shortens a name that fits only until the browser writes, and leaves no empty file', async () => {
		const dir = new FakeDirectory();
		await save(dir, { [`${'x'.repeat(250)}.txt`]: '1', [`${'y'.repeat(240)}.txt`]: '2' });
		expect(content(dir)).toEqual({ [`${'x'.repeat(216)}.txt`]: '1', [`${'y'.repeat(240)}.txt`]: '2' });
	});

	it('finds a free name for a long folder name that a file has', async () => {
		const dir = new FakeDirectory();
		dir.files.set('x'.repeat(250), 'mine');
		dir.files.set('x'.repeat(220), 'mine too');
		await save(dir, { [`${'x'.repeat(250)}/a`]: '1' });
		expect([...dir.dirs.keys()][0]).toMatch(/^iced_\d+_x{220}$/);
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

	const chromium = 'Mozilla/5.0 Chrome/160.0.0.0 Safari/537.36';
	it.each([[chromium, 1_000], ['Mozilla/5.0 Firefox/150.0', 0], ['Mozilla/5.0 Version/26.0 Safari/605.1.15', 0]])('spaces a folder of downloads only for Chromium: %s', async (userAgent, gap) => {
		vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(userAgent);
		const at: number[] = [];
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => { at.push(performance.now()); });
		vi.useFakeTimers();
		const rx = receiver(null, Object.fromEntries(Array.from({ length: 25 }, (_, i) => [`${i}.txt`, 'x'])));
		const all = (async () => {
			await rx.start();
			for (let id = 1; id <= 25; id++) await Promise.all([rx.chunk(id), rx.finish(id)]);
		})();
		await vi.advanceTimersByTimeAsync(5_000);
		await all;
		expect(at).toHaveLength(25);
		for (let i = 10; i < 25; i++) {
			if (gap) expect(at[i] - at[i - 10]).toBeGreaterThan(gap);
			else expect(at[i] - at[i - 10]).toBeLessThan(100);
		}
		await vi.advanceTimersByTimeAsync(60_000);
	});

	it('saves nothing when the user cancels during that pause', async () => {
		vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(chromium);
		vi.useFakeTimers();
		const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
		const rx = receiver(null, Object.fromEntries(Array.from({ length: 11 }, (_, i) => [`${i}.txt`, 'x'])));
		await vi.advanceTimersByTimeAsync(5_000);
		const all = (async () => {
			await rx.start();
			for (let id = 1; id <= 11; id++) await Promise.all([rx.chunk(id), rx.finish(id)]);
		})().catch(() => {});
		await vi.advanceTimersByTimeAsync(500);
		expect(click).toHaveBeenCalledTimes(10);
		void rx.saver.abort();
		await vi.advanceTimersByTimeAsync(60_000);
		await all;
		expect(click).toHaveBeenCalledTimes(10);
	});

	it('spaces concurrent downloads after a long gap between files', async () => {
		vi.stubGlobal('navigator', { userAgent: chromium });
		vi.useFakeTimers();
		const at: number[] = [];
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => { at.push(performance.now()); });
		const save = async () => {
			const rx = receiver(null, { 'a.txt': 'x' });
			await rx.start();
			await rx.chunk();
			await rx.finish();
		};
		await vi.advanceTimersByTimeAsync(5_000);
		await save();
		await vi.advanceTimersByTimeAsync(5_000);
		const done = Promise.all(Array.from({ length: 21 }, save));
		await vi.advanceTimersByTimeAsync(3_000);
		await done;
		expect(at).toHaveLength(22);
		for (let i = 10; i < at.length; i++) expect(at[i] - at[i - 10]).toBeGreaterThan(1_000);
	});

	it('does nothing without Web Locks, because it could not tell a live file from a leftover', async () => {
		vi.stubGlobal('navigator', { storage: { getDirectory: async () => opfs } });
		opfs.files.set('iced_rx_1_1', 'maybe live');
		await sweepStaleTempFiles();
		expect(opfs.files.size).toBe(1);
		(await holdTempFile('iced_rx_1_1'))();
	});
});
