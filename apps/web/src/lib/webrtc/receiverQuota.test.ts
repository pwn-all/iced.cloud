import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import {
	CHUNK_PAYLOAD_BYTES,
	FALLBACK_MAX_BYTES_DESKTOP,
	FALLBACK_MAX_BYTES_MOBILE,
	FLAG_FINAL_CHUNK,
	FRAME_CONTROL,
	FRAME_FILE_CHUNK,
	FRAME_FILE_COMPLETE,
	FRAME_MANIFEST,
	ReceiverFileSaver,
	warmOpfsSupport
} from './transferEngine';

function setup(destination: 'opfs' | 'directory' | 'memory' = 'opfs') {
	const estimate = vi.fn(async (): Promise<StorageEstimate> => ({ quota: 100, usage: 10 }));
	const probe = { close: vi.fn(async () => {}), abort: vi.fn(async () => {}) };
	const writer = {
		write: vi.fn(async () => {}),
		close: vi.fn(async () => {}),
		abort: vi.fn(async () => {})
	};
	const getFile = vi.fn(async () => new File([], 'file'));
	const root = {
		getFileHandle: vi.fn(async (name: string) => ({
			createWritable: async () => (name.startsWith('iced_probe_') ? probe : writer),
			getFile
		})),
		removeEntry: vi.fn(async (_name: string) => {})
	};
	const getDirectory = vi.fn(async () => root);
	vi.stubGlobal('navigator', {
		userAgent: 'desktop',
		storage: { estimate, getDirectory: destination === 'memory' ? undefined : getDirectory }
	});
	const saver = new ReceiverFileSaver(
		destination === 'directory' ? (root as unknown as FileSystemDirectoryHandle) : null
	);
	const pc = { getStats: async () => new Map() } as unknown as RTCPeerConnection;
	const sent: string[] = [];
	const dc = {
		readyState: 'open',
		send: (wire: Uint8Array) => sent.push(JSON.parse(new TextDecoder().decode(wire)).type)
	} as unknown as RTCDataChannel;
	const onManifest = vi.fn();
	const json = (data: unknown) => new TextEncoder().encode(JSON.stringify(data));
	function receive(frame_type: number, plaintext: Uint8Array, file_id = 1, chunk_index = 0) {
		const session = {
			openFrame: async () => ({
				header: { frame_type, file_id, chunk_index, flags: FLAG_FINAL_CHUNK, seq: 0 },
				plaintext
			}),
			getTxControlSeq: () => 0n,
			sealFrame: async (...args: unknown[]) => args[4]
		} as unknown as AsyncTransferSession;
		return saver.enqueueEncryptedFrame(
			pc, dc, session, session, new Uint8Array([1]), async () => {}, onManifest, () => {}
		);
	}
	const manifest = (...sizes: number[]) =>
		receive(FRAME_MANIFEST, json({
			protocol_version: 1,
			total_files: sizes.length,
			total_bytes: sizes.reduce((sum, size) => sum + size, 0),
			entries: sizes.map((size, i) => ({ file_id: i + 1, relative_path: `${i}.txt`, size }))
		}), 0);
	const chunk = (size: number, id = 1, index = 0) =>
		receive(FRAME_FILE_CHUNK, new Uint8Array(size), id, index);
	const finish = (id = 1) => receive(FRAME_FILE_COMPLETE, new Uint8Array(), id);
	const resume = () => receive(FRAME_CONTROL, json({ type: 'resume_accepted' }), 0);
	return {
		estimate, getDirectory, probe, writer, root, getFile, saver, sent, onManifest,
		manifest, chunk, finish, resume
	};
}

afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

describe('Receiver OPFS storage quota', () => {
	it('closes a finished file while the worker is still freeing its hasher', async () => {
		vi.useFakeTimers();
		const rx = setup('directory');
		rx.root.getFileHandle.mockRejectedValueOnce(new DOMException('', 'NotFoundError'));
		await rx.manifest(10);
		await rx.chunk(10);
		let release!: () => void;
		const free = vi.fn(() => new Promise<void>(resolve => { release = resolve; }));
		rx.saver['fileHasher'] = { free, update: async () => {}, snapshotHex: async () => '' };
		const done = rx.finish();
		await vi.advanceTimersByTimeAsync(0);
		expect(free).toHaveBeenCalledOnce();
		expect(rx.writer.close).toHaveBeenCalledOnce();
		release();
		await done;
	});

	const quotaError = new DOMException('Disk full', 'QuotaExceededError');
	const temporaryFile = expect.stringMatching(/^iced_rx_/);

	it('rejects before manifest_ready when the largest file exceeds available quota', async () => {
		const rx = setup();
		await expect(rx.manifest(10, 91)).rejects.toThrow(/storage quota.*91 bytes.*90 bytes/i);
		expect(rx.onManifest).not.toHaveBeenCalled();
		expect(rx.sent).toEqual([]);
		expect(rx.root.removeEntry).toHaveBeenCalledWith(expect.stringMatching(/^iced_probe_/));
	});

	it('allows a folder larger than quota, then rechecks free space before the next file', async () => {
		vi.useFakeTimers();
		vi.stubGlobal('URL', { createObjectURL: () => 'blob:test', revokeObjectURL: vi.fn() });
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
		const rx = setup();
		await rx.manifest(90, 40);
		await rx.chunk(90);
		await rx.finish();
		expect(rx.sent).toEqual(['manifest_ready', 'file_complete_ack', 'credit']);
		rx.estimate.mockResolvedValue({ quota: 100, usage: 100 });
		await expect(rx.chunk(40, 2)).rejects.toThrow(/storage quota/i);
		expect(rx.root.removeEntry).toHaveBeenCalledWith(temporaryFile);
		expect(rx.estimate).toHaveBeenCalledTimes(3);
	});

	it('exports concurrent stream closes in order and counts downloads only after the click', async () => {
		vi.useFakeTimers();
		vi.stubGlobal('URL', { createObjectURL: () => 'blob:test', revokeObjectURL: vi.fn() });
		const names: string[] = [];
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
			names.push(this.download);
		});
		const rx = setup();
		Object.assign(navigator, { userAgent: 'Chrome/160' });
		await rx.manifest(...Array(12).fill(1));
		const gate = Promise.withResolvers<void>();
		rx.writer.close.mockImplementationOnce(() => gate.promise);
		const done = rx.saver.acceptStream(new Uint8Array(12), async () => {}, () => {});
		await vi.advanceTimersByTimeAsync(0);
		expect(rx.writer.close).toHaveBeenCalledTimes(4);
		expect(names).toEqual([]);
		gate.resolve();
		await vi.advanceTimersByTimeAsync(500);
		expect(names).toHaveLength(10);
		expect(rx.saver.streamSaved).toBe(10);
		await vi.advanceTimersByTimeAsync(1000);
		await done;
		expect(rx.saver.streamSaved).toBe(12);
		expect(names).toEqual(Array.from({ length: 12 }, (_, i) => i + '.txt'));
		await vi.advanceTimersByTimeAsync(60_000);
	});

	it('reclaims only the oldest exported file when it makes room for the next one', async () => {
		vi.useFakeTimers();
		vi.stubGlobal('URL', { createObjectURL: () => 'blob:test', revokeObjectURL: vi.fn() });
		vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
		const rx = setup();
		await rx.manifest(50, 30, 40);
		await rx.chunk(50);
		await rx.finish();
		await rx.chunk(30, 2);
		await rx.finish(2);
		const first = rx.root.getFileHandle.mock.calls[1][0];
		const second = rx.root.getFileHandle.mock.calls[3][0];
		rx.estimate.mockImplementation(async () => ({
			quota: 100, usage: rx.root.removeEntry.mock.calls.some(([name]) => name === first) ? 40 : 90
		}));
		await rx.chunk(40, 3);
		expect(rx.root.removeEntry).toHaveBeenLastCalledWith(first);
		expect(URL.revokeObjectURL).toHaveBeenCalledOnce();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(rx.root.removeEntry.mock.calls.slice(1)).toEqual([[first], [second]]);
		expect(URL.revokeObjectURL).toHaveBeenCalledTimes(2);
	});

	it.each([{}, { quota: NaN, usage: 0 }, { quota: 20, usage: -1 }])(
		'ignores unusable estimates %j', async (estimate) => {
			const rx = setup();
			rx.estimate.mockResolvedValue(estimate);
			await rx.manifest(100);
			expect(rx.sent).toEqual(['manifest_ready']);
		}
	);

	it('reuses the approval-time probe and reports its quota failure only at the manifest', async () => {
		const getDirectory = vi.fn().mockRejectedValue(quotaError);
		vi.stubGlobal('navigator', { storage: { getDirectory } });
		warmOpfsSupport();
		expect(getDirectory).toHaveBeenCalledOnce();
		await Promise.resolve();
		const rx = setup();
		await expect(rx.manifest(1)).rejects.toThrow(/storage quota/i);
		expect(rx.sent).toEqual([]);
		expect(rx.getDirectory).not.toHaveBeenCalled();
		await setup().manifest(1);
	});

	it('shares the pending storage probe and reports an early quota error at the manifest', async () => {
		vi.useFakeTimers();
		const rx = setup();
		expect(rx.getDirectory).toHaveBeenCalledOnce();
		let fail!: (err: Error) => void;
		rx.probe.close.mockImplementation(() => new Promise<void>((_, reject) => { fail = reject; }));
		await vi.advanceTimersByTimeAsync(0);
		const pending = expect(rx.saver['ensureOpfsSupport']()).rejects.toThrow(/storage quota/i);
		fail(quotaError);
		await vi.advanceTimersByTimeAsync(0);
		await pending;
		await expect(rx.manifest(1)).rejects.toThrow(/storage quota/i);
		expect(rx.getDirectory).toHaveBeenCalledOnce();
		expect(rx.sent).toEqual([]);
	});

	it('reports a probe quota failure and cleans up even if close fails', async () => {
		const rx = setup();
		rx.probe.close.mockRejectedValue(quotaError);
		await expect(rx.manifest(1)).rejects.toThrow(/storage quota/i);
		expect(rx.sent).toEqual([]);
		expect(rx.probe.abort).toHaveBeenCalledOnce();
		expect(rx.root.removeEntry).toHaveBeenCalledWith(expect.stringMatching(/^iced_probe_/));
	});

	it.each(['write', 'close', 'export', 'suspend'] as const)(
		'aborts and removes temporary data on a quota failure during %s', async (stage) => {
			const rx = setup();
			rx.estimate.mockRejectedValue(new Error('No estimate'));
			await rx.manifest(2);
			await rx.chunk(2);
			if (stage === 'export') rx.getFile.mockRejectedValue(quotaError);
			else rx.writer[stage === 'suspend' ? 'write' : stage].mockRejectedValue(quotaError);
			const attempt = stage === 'suspend' ? rx.saver.suspendForReconnect() : rx.finish();
			await expect(attempt).rejects.toThrow(/storage quota.*free up space/i);
			expect(rx.writer.abort).toHaveBeenCalledTimes(stage === 'export' ? 0 : 1);
			expect(rx.root.removeEntry).toHaveBeenCalledWith(temporaryFile);
			expect(await rx.saver.getResumeCheckpoint()).toBeNull();
			expect(rx.sent).toEqual(['manifest_ready']);
		}
	);

	it('stops on a full disk batch mid-transfer even when the estimate was sufficient', async () => {
		const rx = setup();
		const size = 2 * 1024 * 1024;
		rx.estimate.mockResolvedValue({ quota: size, usage: 0 });
		await rx.manifest(size);
		rx.writer.write.mockRejectedValue(quotaError);
		const batchChunks = Math.ceil(1024 * 1024 / CHUNK_PAYLOAD_BYTES);
		for (let i = 0; i < batchChunks - 1; i++) {
			await rx.chunk(CHUNK_PAYLOAD_BYTES, 1, i);
		}
		await expect(rx.chunk(CHUNK_PAYLOAD_BYTES, 1, batchChunks - 1)).rejects.toThrow(/quota/i);
		expect(rx.writer.abort).toHaveBeenCalledOnce();
		expect(rx.writer.close).not.toHaveBeenCalled();
		expect(rx.root.removeEntry).toHaveBeenCalledWith(temporaryFile);
		expect(await rx.saver.getResumeCheckpoint()).toBeNull();
	});

	it('keeps the quota message when a WebRTC close fails in the background', async () => {
		const rx = setup();
		await rx.manifest(1, 1);
		await rx.chunk(1);
		rx.writer.close.mockRejectedValue(quotaError);
		await expect(rx.finish()).rejects.toThrow(/storage quota.*free up space/i);
		expect(await rx.saver.getResumeCheckpoint()).toBeNull();
	});

	it('preserves other disk errors', async () => {
		const rx = setup();
		const denied = new DOMException('Permission revoked', 'NotAllowedError');
		rx.writer.write.mockRejectedValue(denied);
		await rx.manifest(1);
		await rx.chunk(1);
		await expect(rx.finish()).rejects.toBe(denied);
		expect(rx.root.removeEntry).toHaveBeenCalledWith(temporaryFile);
	});

	it('checks only the remaining bytes of the current file on resume', async () => {
		const rx = setup();
		await rx.manifest(90);
		await rx.chunk(80);
		await rx.saver.suspendForReconnect();
		rx.estimate.mockResolvedValue({ quota: 100, usage: 90 });
		await rx.resume();
		expect(rx.saver.isSuspended()).toBe(false);
		await rx.saver.suspendForReconnect();
		rx.estimate.mockResolvedValue({ quota: 100, usage: 91 });
		await expect(rx.resume()).rejects.toThrow(/storage quota.*10 bytes.*9 bytes/i);
		expect(rx.writer.abort).toHaveBeenCalledOnce();
		expect(rx.root.removeEntry).toHaveBeenCalledWith(temporaryFile);
	});

	it('bypasses origin quota for a selected save folder and preserves memory limits', async () => {
		const direct = setup('directory');
		await direct.manifest(FALLBACK_MAX_BYTES_DESKTOP + 1);
		expect(direct.sent).toEqual(['manifest_ready']);
		expect(direct.getDirectory).not.toHaveBeenCalled();
		expect(direct.estimate).not.toHaveBeenCalled();

		const memory = setup('memory');
		await expect(memory.manifest(FALLBACK_MAX_BYTES_DESKTOP + 1)).rejects.toThrow(/in-memory/i);
		expect(memory.estimate).not.toHaveBeenCalled();
	});

	it('gives an iPad the mobile memory limit although Safari calls itself a Mac', async () => {
		const memory = setup('memory');
		Object.assign(navigator, {
			userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15',
			platform: 'MacIntel',
			maxTouchPoints: 5
		});
		await expect(memory.manifest(FALLBACK_MAX_BYTES_MOBILE + 1)).rejects.toThrow(/in-memory/i);
	});
});
