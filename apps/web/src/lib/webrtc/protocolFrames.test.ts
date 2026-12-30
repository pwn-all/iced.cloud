import { afterEach, expect, it, vi } from 'vitest';
import {
	clearPendingHostRoom, collectDroppedFiles, collectFileList, computeFilePrefixSha256,
	decodeRxReceipt, getPendingHostRoom, getSessionHostRoomMeta, openReceipts, setPendingHostRoom
} from './protocolFrames';

afterEach(() => {
	clearPendingHostRoom();
	sessionStorage.clear();
	vi.useRealTimers();
});

it('keeps secrets and files in the live handoff and only restores room metadata on reload', () => {
	const server = { urls: 'turn:example.org', username: 'name', credential: 'secret' };
	const file = new File(['a'], 'private.txt');
	const room = {
		roomId: 'room', hostToken: 'token', hostPeerId: 'peer', shareUrl: '/f#room', apiBase: 'https://example.org',
		pinOrPassword: '12345678', connectionMode: 'direct', fallbackEnabled: true, hostedRelay: false,
		iceServers: [server], customIce: [server], files: collectFileList([file])
	};
	setPendingHostRoom(room);
	clearPendingHostRoom('elsewhere');
	expect(getPendingHostRoom('elsewhere')).toBeNull();
	const live = getPendingHostRoom('room')!;
	expect(live.pinOrPassword).toBe('12345678');
	expect(live.files[0].file).toBe(file);
	expect(live.iceServers).toEqual([{ urls: 'turn:example.org', username: 'name', credential: 'secret' }]);
	expect(live.customIce).toEqual(live.iceServers);
	expect(getSessionHostRoomMeta('room')).toEqual({
		roomId: 'room', hostToken: 'token', hostPeerId: 'peer', shareUrl: '/f#room', apiBase: 'https://example.org',
		connectionMode: 'direct', fallbackEnabled: true, hostedRelay: false,
		iceServers: [{ urls: 'turn:example.org' }], customIce: [{ urls: 'turn:example.org' }]
	});
	clearPendingHostRoom('room');
	expect(getPendingHostRoom('room')).toBeNull();
	expect(getSessionHostRoomMeta('room')).toBeNull();
});

it('reads every directory batch and preserves relative paths and MIME types in drop order', async () => {
	const leaf = (file: File) => ({ isFile: true, file: (accept: FileCallback) => accept(file) });
	function directory(name: string, ...entries: unknown[]) {
		return { name, isDirectory: true, createReader: () => ({
			readEntries: (accept: (batch: unknown[]) => void) => accept(entries.length ? [entries.shift()] : [])
		}) };
	}
	const a = new File(['abc'], 'a.txt', { type: 'text/plain' });
	const b = new File(['d'], 'b');
	const folder = directory('docs', directory('sub', leaf(a)), leaf(b));
	const drop = { items: [{ webkitGetAsEntry: () => null }, { webkitGetAsEntry: () => folder }] };
	expect(await collectDroppedFiles(drop as unknown as DataTransfer)).toEqual([
		{ fileId: 1, file: a, relativePath: 'docs/sub/a.txt', size: 3, mimeType: 'text/plain' },
		{ fileId: 2, file: b, relativePath: 'docs/b', size: 1, mimeType: 'application/octet-stream' }
	]);
	Object.defineProperty(a, 'webkitRelativePath', { value: '/./docs/../a.txt' });
	expect(await collectDroppedFiles({ files: [a] } as unknown as DataTransfer))
		.toMatchObject([{ relativePath: 'docs/a.txt' }]);
});

it('hashes only the requested prefix and frees the handle on cancellation', async () => {
	const blob = new Blob(['abcdef']);
	const hash = { update: vi.fn(), snapshotHex: vi.fn(async () => 'digest'), free: vi.fn() };
	const prefix = (stop: boolean) => computeFilePrefixSha256(blob, 3, async () => hash, () => stop);
	expect(await prefix(false)).toBe('digest');
	expect(await prefix(true)).toBeNull();
	expect(hash.update.mock.calls).toEqual([[new Uint8Array([97, 98, 99])]]);
	expect(hash.snapshotHex).toHaveBeenCalledOnce();
	expect(hash.free).toHaveBeenCalledTimes(2);
});

it('coalesces lane receipts, retires reset totals and excludes invalid lanes', () => {
	vi.useFakeTimers();
	const send = vi.fn();
	const channel = { readyState: 'open', send, bufferedAmount: 0 };
	const echo = openReceipts({ createDataChannel: () => channel } as unknown as RTCPeerConnection);
	echo.noteLaneBytes(0, 100);
	echo.noteLaneBytes(256, 200);
	echo.noteLaneBytes(1, 10);
	echo.noteLaneBytes(1, 20);
	echo.noteLaneBytes(2, 50);
	echo.resetLane(2);
	echo.noteLaneBytes(255, 70);
	vi.advanceTimersByTime(4);
	expect(send).toHaveBeenCalledOnce();
	expect(decodeRxReceipt(send.mock.calls[0][0])).toEqual(new Map([[1, 10]]));
	vi.advanceTimersByTime(1);
	const receipt = send.mock.calls[1][0];
	expect(decodeRxReceipt(receipt)).toEqual(new Map([[1, 30], [255, 70]]));
	expect(decodeRxReceipt(receipt.slice(0, -1))).toBeNull();
});
