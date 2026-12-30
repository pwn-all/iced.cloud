import { describe, expect, it, vi } from 'vitest';
import {
	createBoundedSerialQueue,
	createOrderedDcMessageQueue,
	HostPakeBudget
} from './admissionGuards';

describe('HostPakeBudget (C-01 independent host online PAKE cap)', () => {
	it('allows at most 12 ServerHello attempts when ClientConfirm is withheld', () => {
		const budget = new HostPakeBudget(12);
		let allowedCount = 0;
		for (let i = 0; i < 30; i += 1) {
			const res = budget.reserve(`attacker-${i}`);
			if (res.allowed) allowedCount += 1;
		}
		expect(allowedCount).toBe(12);
		expect(budget.exhausted).toBe(true);
	});

	it('allows 18 legitimate confirmed handshakes in concurrent batches of 3', () => {
		const budget = new HostPakeBudget(12);
		let succeeded = 0;
		for (let batch = 0; batch < 6; batch += 1) {
			const reserved: Array<{ peerId: string; epoch: number }> = [];
			for (let j = 0; j < 3; j += 1) {
				const peerId = `peer-${batch}-${j}`;
				const r = budget.reserve(peerId);
				expect(r.allowed).toBe(true);
				reserved.push({ peerId, epoch: r.epoch });
			}
			for (const entry of reserved) {
				expect(budget.refundConfirmed(entry.peerId, entry.epoch)).toBe(true);
				succeeded += 1;
			}
		}
		expect(succeeded).toBe(18);
		expect(budget.count).toBe(0);
	});

	it('prevents stale completions from an older unlock epoch from refunding the new epoch', () => {
		const budget = new HostPakeBudget(12);
		const oldRes = budget.reserve('peer-old');
		expect(oldRes.allowed).toBe(true);
		expect(budget.count).toBe(1);

		budget.unlock();
		expect(budget.count).toBe(0);

		const newRes = budget.reserve('peer-new');
		expect(newRes.allowed).toBe(true);
		expect(budget.count).toBe(1);

		// Late confirmation from old epoch must NOT decrement the new epoch counter!
		expect(budget.refundConfirmed('peer-old', oldRes.epoch)).toBe(false);
		expect(budget.count).toBe(1);
	});
});

describe('createOrderedDcMessageQueue & createBoundedSerialQueue (C-02)', () => {
	it('enforces single-frame and cumulative pre-conversion staging limits before Blob.arrayBuffer()', async () => {
		const onBytes = vi.fn();
		const onError = vi.fn();
		const queue = createOrderedDcMessageQueue(onBytes, {
			maxFrameBytes: 1024,
			maxQueuedBytes: 1500,
			maxQueuedFrames: 4,
			onError
		});

		// Create a stalled Blob whose arrayBuffer() hangs until released
		let releaseFirst!: () => void;
		const stalledBlob = new Blob([new Uint8Array(600)]);
		vi.spyOn(stalledBlob, 'arrayBuffer').mockImplementation(
			() =>
				new Promise<ArrayBuffer>((resolve) => {
					releaseFirst = () => resolve(new Uint8Array(600).buffer);
				})
		);

		queue(stalledBlob); // 600 B queued
		queue(new Uint8Array(600).buffer); // 1200 B queued
		queue(new Uint8Array(600).buffer); // 1800 B > 1500 B -> terminal overflow!

		expect(onError).toHaveBeenCalledTimes(1);
		expect(onError.mock.calls[0][0].message).toMatch(/staging queue exceeded limit/i);

		releaseFirst?.();
		await Promise.resolve();
		await Promise.resolve();
		expect(onBytes).not.toHaveBeenCalled();
	});

	it('restores synchronous ArrayBuffer fast path after first Blob drains and catches rejected Blobs', async () => {
		const received: number[] = [];
		const onError = vi.fn();
		const queue = createOrderedDcMessageQueue((b) => received.push(b[0]), { onError });

		const b1 = new Blob([new Uint8Array([1])]);
		vi.spyOn(b1, 'arrayBuffer').mockResolvedValue(new Uint8Array([1]).buffer);
		queue(b1);
		queue(new Uint8Array([2]).buffer);

		// Wait for async queue to drain completely
		await new Promise((r) => setTimeout(r, 10));
		expect(received).toEqual([1, 2]);

		// Now ArrayBuffer must execute synchronously (fast path restored!)
		queue(new Uint8Array([3]).buffer);
		expect(received).toEqual([1, 2, 3]);

		// Rejected Blob triggers terminal onError cleanly
		const badBlob = new Blob([new Uint8Array([4])]);
		vi.spyOn(badBlob, 'arrayBuffer').mockRejectedValue(new Error('blob read error'));
		queue(badBlob);
		await new Promise((r) => setTimeout(r, 10));
		expect(onError).toHaveBeenCalledTimes(1);
		expect(onError.mock.calls[0][0].message).toContain('blob read error');
	});

	it('bounds serialized host control queue frames & bytes synchronously', async () => {
		let release!: () => void;
		const onError = vi.fn();
		const enqueue = createBoundedSerialQueue(
			() =>
				new Promise<void>((resolve) => {
					release = resolve;
				}),
			{ maxFrameBytes: 512, maxQueuedBytes: 600, maxQueuedFrames: 4, onError }
		);

		enqueue(new Uint8Array(400));
		enqueue(new Uint8Array(400)); // 800 > 600 -> terminal overflow!
		expect(onError).toHaveBeenCalledTimes(1);
		expect(onError.mock.calls[0][0].message).toMatch(/Control queue exceeded limit/i);
		release?.();
	});
});

it('delivers just the selected bytes of a view both immediately and behind a Blob', async () => {
	const seen: number[][] = [];
	const queue = createOrderedDcMessageQueue(bytes => seen.push([...bytes]), { maxFrameBytes: 2 });
	const data = new Uint8Array([9, 1, 2, 8]);
	queue('text');
	queue(data.subarray(1, 3));
	expect(seen).toEqual([[1, 2]]);
	queue(new Blob([new Uint8Array([3])]));
	queue(new DataView(data.buffer, 2, 1));
	await vi.waitFor(() => expect(seen).toEqual([[1, 2], [3], [2]]));
});

it('rejects an oversized frame before conversion and stops accepting data', () => {
	const onError = vi.fn(), consume = vi.fn();
	const queue = createOrderedDcMessageQueue(consume, { maxFrameBytes: 2, onError });
	const blob = new Blob(['abc']);
	const read = vi.spyOn(blob, 'arrayBuffer');
	queue(blob);
	queue(new Uint8Array([1]));
	expect(onError.mock.calls[0][0].message).toContain('(3 B) exceeds hard maximum (2 B)');
	expect(read).not.toHaveBeenCalled();
	expect(consume).not.toHaveBeenCalled();
});

it('stops draining control frames at a failed handler and rejects new work during drain', async () => {
	const onError = vi.fn();
	const handler = vi.fn().mockRejectedValue(new Error('bad frame'));
	const queue = createBoundedSerialQueue(handler, { onError });
	queue(new Uint8Array([1]));
	queue(new Uint8Array([2]));
	const done = queue.drain();
	queue(new Uint8Array([3]));
	await done;
	expect(handler.mock.calls).toEqual([[new Uint8Array([1])]]);
	expect(onError).toHaveBeenCalledWith(new Error('bad frame'));
	expect(queue.pending()).toBe(false);
});

it('accepts a control frame at the byte limit and closes admission as soon as drain starts', async () => {
	const onError = vi.fn(), handler = vi.fn();
	const queue = createBoundedSerialQueue(handler, { maxFrameBytes: 2, onError });
	queue(new Uint8Array(2));
	const done = queue.drain();
	queue(new Uint8Array(1));
	await done;
	expect(handler.mock.calls).toEqual([[new Uint8Array(2)]]);
	expect(onError).not.toHaveBeenCalled();
	const next = createBoundedSerialQueue(handler, { maxFrameBytes: 2, onError });
	next(new Uint8Array(3));
	expect(onError.mock.calls[0][0].message).toContain('Control frame (3 B) exceeds maximum (2 B)');
});
