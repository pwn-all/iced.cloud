import { expect, it, vi } from 'vitest';

it('replaces timers by id, clamps tight loops and cancels both kinds independently', async () => {
	vi.useFakeTimers();
	const reply = vi.fn();
	const scope = { postMessage: reply, onmessage: (_: { data: unknown }) => {} };
	vi.stubGlobal('self', scope);
	try {
		await import('./timer.worker');
		const send = (op: string, id: number, ms?: number) => scope.onmessage({ data: { op, id, ms } });
		send('set_interval', 1, 200);
		send('set_interval', 1, -1);
		send('set_timeout', 1, 3);
		send('set_timeout', 1, 15);
		send('set_timeout', 2, 1);
		send('clear_timeout', 2);
		vi.advanceTimersByTime(9);
		expect(reply).not.toHaveBeenCalled();
		vi.advanceTimersByTime(11);
		send('clear_interval', 1);
		vi.advanceTimersByTime(500);
		expect(reply.mock.calls).toEqual([
			[{ op: 'fire', id: 1, kind: 'interval' }],
			[{ op: 'fire', id: 1, kind: 'timeout' }],
			[{ op: 'fire', id: 1, kind: 'interval' }]
		]);
	} finally {
		vi.unstubAllGlobals();
		vi.useRealTimers();
	}
});
