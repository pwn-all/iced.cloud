import { it } from 'vitest';
import { simulateDirectLanes } from '../directRateSim';

// ICED_SIM_TRACE="rtt,bufferMs,ms" npx vitest run src/lib/webrtc/sim/trace
it.skipIf(!process.env.ICED_SIM_TRACE)('trace', () => {
	const [rttMs, bufferMs, ms] = (process.env.ICED_SIM_TRACE ?? '').split(',').map(Number);
	const lines: string[] = [];
	const r = simulateDirectLanes({ mbit: 100, rttMs, bufferMs, ms, trace: (l) => lines.push(l) });
	lines.push(`avg=${((r.deliveredBytes * 8) / (ms * 1000)).toFixed(1)} drops=${r.drops}`);
	require('node:fs').writeFileSync('/tmp/iced-sim-trace.txt', lines.join('\n') + '\n');
});
