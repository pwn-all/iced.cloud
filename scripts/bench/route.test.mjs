import assert from 'node:assert/strict';
import test from 'node:test';
import { routeMatches } from './route.mjs';

test('a WAN stream needs no ICE pair, but cannot prove a direct or TURN route', () => {
	const stream = { streamed: true, hostPairs: [], peerPairs: [] };
	assert.equal(routeMatches({ ...stream, wan: true }), true);
	assert.equal(routeMatches({ ...stream, wan: true, direct: true }), false);
	assert.equal(routeMatches(stream), false);
	assert.equal(routeMatches({ ...stream, wan: true, streamed: false }), false);
	const ice = { hostPairs: [true], peerPairs: [true] };
	assert.equal(routeMatches(ice), true);
	assert.equal(routeMatches({ ...ice, direct: true }), true);
	assert.equal(routeMatches({ ...ice, streamed: true }), false);
	assert.equal(routeMatches({ ...ice, peerPairs: [false] }), false);
});
