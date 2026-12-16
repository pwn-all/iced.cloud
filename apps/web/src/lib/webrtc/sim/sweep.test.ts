import { it } from 'vitest';
import { simulateDirectLanes } from '../directRateSim';

// Dev sweep: ICED_SIM=1 npx vitest run src/lib/webrtc/sim
it.skipIf(!process.env.ICED_SIM)('sweep', () => {
	const rows: string[] = [];
	for (const rttMs of [2, 30, 70, 110, 200, 300]) {
		for (const bufferMs of [10, 50]) {
			const ms = 8_000;
			const r = simulateDirectLanes({ mbit: 100, rttMs, bufferMs, ms, lanes: 4 });
			const mbit = (r.deliveredBytes * 8) / (ms * 1000);
			rows.push(`rtt=${rttMs} buf=${bufferMs}ms avg=${mbit.toFixed(1)} drops=${r.drops} maxQ=${r.maxQueueMs.toFixed(0)}ms mode=${r.mode} perSec=[${r.mbitAt.join(',')}]`);
		}
	}
	require('node:fs').writeFileSync(process.env.ICED_SIM_OUT ?? '/tmp/iced-sim.txt', rows.join('\n') + '\n');
});
