import { it } from 'vitest';
import { simulateDirectLanes } from '../directRateSim';

// ICED_SIM2="rtt..." ICED_SIM_BUF="10,50,100,200" ICED_SIM_LANES=4 npx vitest run src/lib/webrtc/sim/sweep2
it.skipIf(!process.env.ICED_SIM2)('sweep2', () => {
	const rows: string[] = [];
	const rtts = (process.env.ICED_SIM2 ?? '').split(',').map(Number);
	const bufs = (process.env.ICED_SIM_BUF ?? '50').split(',').map(Number);
	const lanes = Number(process.env.ICED_SIM_LANES ?? 4);
	const mbit = Number(process.env.ICED_SIM_MBIT ?? 100);
	const ms = Number(process.env.ICED_SIM_MS ?? 8000);
	for (const rttMs of rtts) for (const bufferMs of bufs) {
		const r = simulateDirectLanes({ mbit, rttMs, bufferMs, ms, lanes, ackDelayMs: Number(process.env.ICED_SIM_ACKDELAY ?? 0) });
		rows.push(`rtt=${rttMs} buf=${bufferMs} lanes=${lanes} ackd=${process.env.ICED_SIM_ACKDELAY ?? 0} avg=${((r.deliveredBytes * 8) / (ms * 1000)).toFixed(1)} drops=${r.drops} perSec=[${r.mbitAt.join(',')}]`);
	}
	require('node:fs').writeFileSync('/tmp/iced-sim2.txt', rows.join('\n') + '\n');
});
