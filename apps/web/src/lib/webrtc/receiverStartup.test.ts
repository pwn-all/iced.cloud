import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { preopenSignaling, prepareReceiverSignaling } from './receiverStartup';

const sockets: TestSocket[] = [];
const url = 'wss://example.test/api/v1/signaling';

class TestSocket extends EventTarget {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	readyState = 0;
	send = vi.fn();
	close = vi.fn(() => {
		this.readyState = 3;
	});
	constructor(readonly url: string) {
		super();
		sockets.push(this);
	}
}

describe('receiver signaling startup', () => {
	beforeEach(() => {
		sockets.length = 0;
		vi.stubGlobal('WebSocket', TestSocket);
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it.each([0, 1])('hands off a socket in state %i without sending room data', async (state) => {
		const result = await prepareReceiverSignaling(url, new AbortController().signal, async () => {
			expect(sockets).toHaveLength(1);
			expect(sockets[0].url).toBe(url);
			sockets[0].readyState = state;
			return 'prepared';
		});
		expect(result.ws).toBe(sockets[0]);
		expect(result.prepared).toBe('prepared');
		expect(sockets[0].send).not.toHaveBeenCalled();
		expect(sockets[0].close).not.toHaveBeenCalled();
	});

	it.each([[9_000, 1], [10_000, 2]])('uses a socket opened with the first key %i ms ago, or a new one', async (age, count) => {
		let now = 0;
		vi.spyOn(performance, 'now').mockImplementation(() => now);
		preopenSignaling(url);
		preopenSignaling(url);
		expect(sockets).toHaveLength(1);
		sockets[0].readyState = 1;
		now = age;
		const { ws } = await prepareReceiverSignaling(url, new AbortController().signal, async () => {});
		expect(sockets).toHaveLength(count);
		expect(ws).toBe(sockets.at(-1));
		expect(sockets[0].close).toHaveBeenCalledTimes(count - 1);
	});

	it.each([[2_900, 1], [3_000, 2]])('does not wait for an upgrade that hangs since the first key: %i ms', async (age, count) => {
		let now = 0;
		vi.spyOn(performance, 'now').mockImplementation(() => now);
		preopenSignaling(url);
		now = age;
		await prepareReceiverSignaling(url, new AbortController().signal, async () => {});
		expect(sockets).toHaveLength(count);
	});

	it('replaces a typed socket whose time ran out during admission', async () => {
		let now = 0;
		vi.spyOn(performance, 'now').mockImplementation(() => now);
		preopenSignaling(url);
		sockets[0].readyState = 1;
		now = 9_000;
		const { ws } = await prepareReceiverSignaling(url, new AbortController().signal, async () => { now = 13_000; });
		expect(ws).toBe(sockets[1]);
	});

	it('does not start a cancelled attempt', async () => {
		const controller = new AbortController();
		controller.abort();
		const prepare = vi.fn();
		await expect(prepareReceiverSignaling(url, controller.signal, prepare)).rejects.toMatchObject({
			name: 'AbortError'
		});
		expect(sockets).toHaveLength(0);
		expect(prepare).not.toHaveBeenCalled();
	});

	it('closes immediately on cancel and discards late admission', async () => {
		const controller = new AbortController();
		let finish!: () => void;
		const result = prepareReceiverSignaling(url, controller.signal, () =>
			new Promise<void>((resolve) => { finish = resolve; })
		);
		controller.abort();
		expect(sockets[0].close).toHaveBeenCalled();
		finish();
		await expect(result).rejects.toMatchObject({ name: 'AbortError' });
		expect(sockets).toHaveLength(1);
		expect(sockets[0].send).not.toHaveBeenCalled();
	});

	it('preserves the original error and closes on preparation failure', async () => {
		const failure = new Error('Room unavailable');
		await expect(prepareReceiverSignaling(url, new AbortController().signal, async () => {
			throw failure;
		})).rejects.toBe(failure);
		expect(sockets[0].close).toHaveBeenCalled();
	});

	it.each(['closed', 'expired'])('replaces a %s socket without another admission', async (reason) => {
		let now = 0;
		vi.spyOn(performance, 'now').mockImplementation(() => now);
		const prepare = vi.fn(async () => {
			sockets[0].readyState = reason === 'closed' ? 3 : 1;
			if (reason === 'expired') {
				sockets[0].dispatchEvent(new Event('open'));
				now = 13_000;
			}
		});
		const result = await prepareReceiverSignaling(url, new AbortController().signal, prepare);
		expect(prepare).toHaveBeenCalledTimes(1);
		expect(sockets[0].close).toHaveBeenCalled();
		expect(sockets).toHaveLength(2);
		expect(result.ws).toBe(sockets[1]);
	});
});
