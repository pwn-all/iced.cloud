import { describe, expect, it, vi, afterEach } from 'vitest';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';
import { RelayLanes, openRelay, preconnectRelay, RelayChannel, relayUrl } from './relayLane';

describe('relay lane helpers', () => {
	it('derives the relay endpoint from the signaling URL', () => {
		expect(relayUrl('wss://example.test/api/v1/signaling')).toBe('wss://example.test/api/v1/relay');
		expect(relayUrl('ws://localhost:4173/api/v1/signaling')).toBe('ws://localhost:4173/api/v1/relay');
	});
});

describe('RelayChannel', () => {
	function fakeSocket() {
		const ws = Object.assign(new EventTarget(), {
			readyState: 1, bufferedAmount: 0, binaryType: 'blob',
			send: () => {}, close: () => {}
		});
		return ws as unknown as WebSocket;
	}

	it('holds frames that arrive before a handler and delivers them in order', () => {
		const ws = fakeSocket();
		const channel = new RelayChannel(ws, 1);
		const frame = (n: number) => new Uint8Array([n]).buffer;
		ws.dispatchEvent(new MessageEvent('message', { data: frame(1) }));
		ws.dispatchEvent(new MessageEvent('message', { data: frame(2) }));
		const seen: number[] = [];
		channel.onmessage = (ev) => seen.push(new Uint8Array(ev.data as ArrayBuffer)[0]);
		ws.dispatchEvent(new MessageEvent('message', { data: frame(3) }));
		expect(seen).toEqual([1, 2, 3]);
		expect(channel.open).toBe(true);
	});

	it('reports close once for close and error', () => {
		const ws = fakeSocket();
		const channel = new RelayChannel(ws, 2);
		let closes = 0;
		channel.addEventListener('close', () => closes++);
		ws.dispatchEvent(new Event('error'));
		ws.dispatchEvent(new Event('close'));
		expect(closes).toBe(1);
	});
});

describe('relay pairing', () => {
	const url = 'wss://relay.example/api/v1/relay';
	const hello = { role: 'peer', ticket: 'ab'.repeat(32), n: 1 } as const;

	function sockets(readyState = 1) {
		const opened: Socket[] = [];
		class Socket extends EventTarget {
			static OPEN = 1;
			readyState = readyState;
			bufferedAmount = 0;
			close = vi.fn(() => {
				if (this.readyState === 3) return;
				this.readyState = 3;
				this.dispatchEvent(new Event('close'));
			});
			open() {
				this.readyState = 1;
				this.dispatchEvent(new Event('open'));
				return JSON.parse(this.send.mock.calls[0][0]);
			}
			async reply(body: object) {
				this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(body) }));
				await vi.advanceTimersByTimeAsync(0);
			}
			send = vi.fn();
			constructor() { super(); opened.push(this); }
		}
		vi.stubGlobal('WebSocket', Socket);
		vi.useFakeTimers();
		return opened;
	}

	afterEach(() => {
		vi.useRealTimers();
		vi.unstubAllGlobals();
	});

	it('replaces closing sockets, expires unused ones and keeps a paired connection', async () => {
		const opened = sockets();
		preconnectRelay(url);
		opened[0].readyState = 2;
		preconnectRelay(url);
		expect(opened[0].close).toHaveBeenCalledOnce();
		expect(opened).toHaveLength(2);
		const paired = openRelay(url, hello);
		expect(opened[1].send).toHaveBeenCalledWith(JSON.stringify(hello));
		opened[1].dispatchEvent(new MessageEvent('message', { data: '{"paired":true,"n":1,"rtt_ms":[4,95]}' }));
		const channel = await paired;
		expect(channel.rttMs).toEqual([4, 95]);
		preconnectRelay(url);
		vi.advanceTimersByTime(8000);
		expect(opened[2].close).toHaveBeenCalledOnce();
		expect(opened[1].close).not.toHaveBeenCalled();
		const low = vi.fn();
		channel.addEventListener('bufferedamountlow', low);
		channel.bufferedAmountLowThreshold = 10;
		opened[1].bufferedAmount = 11;
		channel.send('payload');
		expect(opened[1].send).toHaveBeenLastCalledWith('payload');
		vi.advanceTimersByTime(10);
		expect(low).not.toHaveBeenCalled();
		opened[1].bufferedAmount = 10;
		vi.advanceTimersByTime(20);
		expect(low).toHaveBeenCalledOnce();
		channel.close();
		expect(opened[1].close).toHaveBeenCalledOnce();
	});

	it('closes on premature data, refusal and pairing timeout', async () => {
		const opened = sockets();
		for (const [data, error] of [[new ArrayBuffer(4), 'before pairing'], ['{"error":"busy"}', 'Relay refused: busy']] as const) {
			const pending = openRelay(url, hello);
			const socket = opened.at(-1)!;
			socket.dispatchEvent(new MessageEvent('message', { data }));
			await expect(pending).rejects.toThrow(error);
			expect(socket.close).toHaveBeenCalledOnce();
		}
		const timeout = openRelay(url, hello);
		vi.advanceTimersByTime(15_000);
		await expect(timeout).rejects.toThrow('timed out');
		expect(opened.at(-1)!.close).toHaveBeenCalledOnce();
	});

	it.each([undefined, 0, 1.5, 2 ** 31])('refuses an invalid relay key number %s', async (n) => {
		const opened = sockets();
		const result = expect(openRelay(url, hello)).rejects.toThrow('number');
		await opened[0].reply({ paired: true, n });
		await result;
		expect(opened[0].readyState).toBe(3);
	});

	it('starts the pairing timeout only after connecting', async () => {
		const opened = sockets(0);
		const result = openRelay(url, hello, 3000);
		vi.advanceTimersByTime(2999);
		expect(opened[0].open()).toEqual(hello);
		vi.advanceTimersByTime(14_999);
		expect(opened[0].close).not.toHaveBeenCalled();
		vi.advanceTimersByTime(1);
		await expect(result).rejects.toThrow('timed out');
	});

	it.each([false, true])('aborts a pending connection, opened %s', async (open) => {
		const opened = sockets(0);
		const controller = new AbortController();
		const result = openRelay(url, hello, 3000, controller.signal);
		if (open) opened[0].open();
		controller.abort();
		await expect(result).rejects.toThrow('given up');
		expect(opened[0].close).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
	});

	async function dial() {
		const opened = sockets(0);
		const free = vi.fn();
		const deriveLane = vi.fn(async () => ({ free }));
		const onLane = vi.fn();
		const lanes = new RelayLanes(url, { deriveLane } as unknown as AsyncTransferSession, {
			ticket: async (name) => name,
			hello: (ticket, n) => ({ role: 'peer', ticket, n }),
			onLane
		});
		await vi.advanceTimersByTimeAsync(0);
		return { lanes, opened, onLane, deriveLane, free };
	}

	it('pairs the first lane before dialing the others and advances past the number chosen by the server', async () => {
		const { lanes, opened, deriveLane, onLane } = await dial();
		expect(opened).toHaveLength(1);
		expect(opened[0].open()).toMatchObject({ ticket: 'relay-lane:1', n: 1 });
		await opened[0].reply({ paired: true, n: 7, rtt_ms: [10, 90] });
		await lanes.ready;
		expect(lanes.rttMs).toEqual([10, 90]);
		expect(deriveLane).toHaveBeenCalledWith(6, 7);
		expect(onLane.mock.calls[0][0].id).toBe(1);
		expect(opened.slice(1).map((ws) => ws.open().ticket)).toEqual(['relay-lane:2', 'relay-lane:3']);
		opened[0].close();
		await vi.advanceTimersByTimeAsync(299);
		expect(opened).toHaveLength(3);
		await vi.advanceTimersByTimeAsync(1);
		expect(opened[3].open()).toMatchObject({ ticket: 'relay-lane:1', n: 8 });
		lanes.close();
		expect(opened.every((ws) => ws.readyState === 3)).toBe(true);
	});

	it('skips the pause after a refusal when a transfer needs a lane, and disturbs no attempt', async () => {
		const { lanes, opened } = await dial();
		for (const wait of [300, 1000, 3000]) {
			opened.at(-1)!.open();
			await opened.at(-1)!.reply({ error: 'relay_busy' });
			await vi.advanceTimersByTimeAsync(wait);
		}
		// An attempt under way is not disturbed. If it fails, the next one follows at once.
		opened.at(-1)!.open();
		lanes.wake();
		expect(opened.at(-1)!.close).not.toHaveBeenCalled();
		await opened.at(-1)!.reply({ error: 'relay_busy' });
		await vi.advanceTimersByTimeAsync(0);
		expect(opened).toHaveLength(5);
		opened.at(-1)!.open();
		await opened.at(-1)!.reply({ error: 'relay_busy' });
		await vi.advanceTimersByTimeAsync(100);
		lanes.wake();
		await vi.advanceTimersByTimeAsync(0);
		expect(lanes.works).toBe(false);
		opened.at(-1)!.open();
		await opened.at(-1)!.reply({ paired: true, n: 1 });
		lanes.wake();
		expect(opened.at(-1)!.close).not.toHaveBeenCalled();
		expect(lanes.works).toBe(true);
		lanes.close();
	});

	it('spaces refusals from dial to dial and counts consecutive unpaired replies', async () => {
		const { lanes, opened } = await dial();
		for (const [i, wait] of [300, 1000, 3000, 5000, 5000].entries()) {
			opened[i].open();
			await opened[i].reply({ error: i === 2 ? 'busy' : 'pair_timeout' });
			expect(lanes.alone).toBe([1, 2, 0, 1, 2][i]);
			await vi.advanceTimersByTimeAsync(wait - 1);
			expect(opened).toHaveLength(i + 1);
			await vi.advanceTimersByTimeAsync(1);
		}
		opened[5].open();
		await opened[5].reply({ paired: true, n: 1 });
		expect(lanes.alone).toBe(0);
		lanes.close();
		expect(opened[5].readyState).toBe(1);
	});

	it('allows ten seconds to connect on every third retry and three on the others', async () => {
		const { lanes, opened } = await dial();
		for (const [i, wait] of [10000, 3000, 3000, 10000].entries()) {
			await vi.advanceTimersByTimeAsync(wait - 1);
			expect(opened[i].close).not.toHaveBeenCalled();
			await vi.advanceTimersByTimeAsync(1);
			expect(opened[i].close).toHaveBeenCalledOnce();
		}
		lanes.close();
	});

	it('waits for a replacement after losing the last pair', async () => {
		const { lanes, opened } = await dial();
		opened[0].open();
		await opened[0].reply({ paired: true, n: 1 });
		opened[0].close();
		await vi.advanceTimersByTimeAsync(0);
		const ready = vi.fn();
		void lanes.ready.then(ready);
		await vi.advanceTimersByTimeAsync(300);
		expect(ready).not.toHaveBeenCalled();
		opened[3].open();
		await opened[3].reply({ paired: true, n: 2, rtt_ms: [10, 11] });
		expect(ready).toHaveBeenCalledOnce();
		expect(lanes.rttMs).toEqual([10, 11]);
		lanes.close();
	});

	it('redials open and connecting lanes immediately', async () => {
		const { lanes, opened } = await dial();
		opened[0].open();
		await opened[0].reply({ paired: true, n: 1 });
		lanes.redial();
		await vi.advanceTimersByTimeAsync(0);
		expect(opened.map((s) => s.readyState)).toEqual([3, 3, 3, 0, 0, 0]);
		lanes.close();
		await vi.advanceTimersByTimeAsync(30000);
		expect(opened).toHaveLength(6);
	});

	it('does not open a socket after closing during backoff', async () => {
		const { lanes, opened } = await dial();
		opened[0].close();
		await vi.advanceTimersByTimeAsync(1);
		lanes.close();
		await vi.advanceTimersByTimeAsync(10000);
		expect(opened).toHaveLength(1);
	});

	it('discards a pair superseded during key derivation and dials again at once', async () => {
		const { lanes, opened, deriveLane, free, onLane } = await dial();
		deriveLane.mockImplementationOnce(async () => {
			lanes.redial();
			return { free };
		});
		opened[0].open();
		await opened[0].reply({ paired: true, n: 1 });
		expect(onLane).not.toHaveBeenCalled();
		expect(free).toHaveBeenCalledOnce();
		expect(opened[1].open().n).toBe(2);
		lanes.close();
	});

	it('frees keys derived after the socket closed', async () => {
		const { lanes, opened, deriveLane, free, onLane } = await dial();
		let finish!: () => void;
		deriveLane.mockImplementationOnce(() => new Promise((resolve) => finish = () => resolve({ free })));
		opened[0].open();
		await opened[0].reply({ paired: true, n: 3 });
		opened[0].close();
		finish();
		await vi.advanceTimersByTimeAsync(300);
		expect(free).toHaveBeenCalledOnce();
		expect(onLane).not.toHaveBeenCalled();
		expect(opened[1].open().n).toBe(4);
		lanes.close();
	});
});
