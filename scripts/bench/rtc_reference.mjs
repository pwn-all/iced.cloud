// Inside netem_pair.sh: node rtc_reference.mjs 33554432 6
// Append --local for an unshaped Chromium sanity check without TURN.
// Append --direct for isolated host UDP with two large messages per lane.
// Signal via Playwright between blank pages. No application or HTTP origin.
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

const require = createRequire(new URL('../../apps/web/package.json', import.meta.url));
const { chromium, devices } = require('@playwright/test');
const [size, width = '6', mode, ...extra] = process.argv.slice(2);
const bytes = Number(size);
const lanes = Number(width);
const local = mode === '--local';
const direct = mode === '--direct';
const paceMbps = direct && extra.length ? Number(extra.shift()) : null;
const { ICED_NETEM_DIR: dir, ICED_NETEM_PASSWORD: password } = process.env;
const payload = direct ? 65472 : 16320;
const overhead = 42;
const frames = Math.ceil(bytes / payload);
const result = {
	startWall: new Date().toISOString(), bytes, lanes, frames, local,
	ok: false, relay: false, bulk: null, MiBs: null, payload,
	...(direct ? { direct: false, paceMbps } : {})
};

function launch(side) {
	return chromium.launch({
		...(!local && { executablePath: resolve(dir, 'launch') }),
		env: { ...process.env, ICED_LAB_SIDE: side, ICED_NETEM_PASSWORD: '' },
		args: [
			'--disable-features=WebRtcHideLocalIpsWithMdns',
			'--force-webrtc-ip-handling-policy=default_public_and_private_interfaces'
		]
	});
}

async function prepare(page, receiver) {
	await page.evaluate(({ receiver, relay, lanes, bytes, payload, overhead, frames, direct, paceMbps }) => {
		const config = relay ? { iceServers: [relay], iceTransportPolicy: 'relay' } : {};
		const size = overhead + payload;
		const length = (index) => overhead + Math.min(payload, bytes - index * payload);
		const seen = receiver ? new Uint8Array(frames) : null;
		const state = window.transfer = {
			opened: 0, count: 0, bytes: 0, perLane: Array(lanes).fill(0), failed: false
		};
		const fail = () => { state.failed = true; };
		const pumps = [];
		const depth = direct ? 1 : 15;
		window.connections = Array.from({ length: lanes }, (_, lane) => {
			const pc = new RTCPeerConnection(config);
			pc.onconnectionstatechange = () => {
				if (pc.connectionState === 'failed') fail();
			};
			function attach(channel) {
				if (!channel.ordered || channel.maxRetransmits !== null || channel.maxPacketLifeTime !== null) return fail();
				channel.onclose = channel.onerror = fail;
				channel.binaryType = 'arraybuffer';
				if (channel.readyState === 'open') state.opened++;
				else channel.onopen = () => state.opened++;
				if (receiver) {
					channel.onmessage = ({ data }) => {
						const now = performance.now();
						if (!(data instanceof ArrayBuffer) || data.byteLength < overhead) return fail();
						const header = new DataView(data);
						const index = header.getUint32(0);
						if (index >= frames || seen[index] || header.getUint32(4) !== state.perLane[lane] ||
							data.byteLength !== length(index)) return fail();
						seen[index] = 1;
						state.first ??= now;
						state.last = now;
						state.perLane[lane]++;
						state.count++;
						state.bytes += data.byteLength - overhead;
					};
					return;
				}

				// send() copies the data. Reuse one frame per lane and assign
				// more work to whichever association drains first.
				const frame = crypto.getRandomValues(new Uint8Array(size));
				const header = new DataView(frame.buffer);
				channel.bufferedAmountLowThreshold = (direct ? 1 : 8) * size;
				const refill = (limit, single = false) => {
					try {
						while (state.count < frames && channel.bufferedAmount <= limit) {
							const index = state.count;
							header.setUint32(0, index);
							header.setUint32(4, state.perLane[lane]);
							channel.send(frame.subarray(0, length(index)));
							state.perLane[lane]++;
							state.count++;
							state.bytes += length(index) - overhead;
							if (single) break;
						}
					} catch {
						fail();
					}
				};
				pumps.push(refill);
				if (!paceMbps) channel.onbufferedamountlow = () => refill(depth * size);
			}
			if (receiver) pc.ondatachannel = ({ channel }) => attach(channel);
			else attach(pc.createDataChannel('bulk', { ordered: true }));
			return pc;
		});
		window.startTransfer = () => {
			if (paceMbps) {
				// One aggregate clock across lanes. Skip full queues and never
				// repay missed deadlines with a burst after a browser stall.
				const interval = payload * 8 / (paceMbps * 1000);
				let next = performance.now(), lane = 0;
				const tick = () => {
					const now = performance.now();
					if (now >= next) {
						const before = state.count;
						for (let i = 0; i < lanes && state.count === before; i++) {
							pumps[lane](depth * size, true);
							lane = (lane + 1) % lanes;
						}
						if (state.count > before) next = Math.max(next + interval, now + interval / 2);
					}
					if (!state.failed && state.count < frames) setTimeout(tick, Math.max(1, next - performance.now()));
				};
				tick();
				return;
			}
			// Give even the smallest sample at least one frame on every lane.
			for (const refill of pumps) refill(0);
			for (const refill of pumps) refill(depth * size);
		};
	}, {
		receiver, bytes, lanes, payload, overhead, frames, direct, paceMbps,
		relay: local || direct ? null : {
			urls: [`turn:10.237.4${receiver ? 2 : 1}.1:3478?transport=tcp`],
			username: 'lab', credential: password
		}
	});
}

async function describe(page, offers) {
	await page.evaluate((offers) => Promise.all(window.connections.map(async (pc, lane) => {
		if (offers) await pc.setRemoteDescription(offers[lane]);
		await pc.setLocalDescription();
	})), offers);
	await page.waitForFunction(() => window.connections.every((pc) => pc.iceGatheringState === 'complete'));
	return page.evaluate(() => window.connections.map((pc) => pc.localDescription.toJSON()));
}

function checkPairs(page) {
	return page.evaluate((direct) => Promise.all(window.connections.map(async (pc) => {
		const stats = await pc.getStats();
		const transport = [...stats.values()].find((s) => s.selectedCandidatePairId);
		const pair = stats.get(transport?.selectedCandidatePairId);
		const local = stats.get(pair?.localCandidateId);
		const remote = stats.get(pair?.remoteCandidateId);
		if (direct) return local?.candidateType === 'host' && local.protocol === 'udp' &&
			(remote?.candidateType === 'host' || remote?.candidateType === 'prflx');
		return local?.candidateType === 'relay' && local.relayProtocol === 'tcp' && remote?.candidateType === 'relay';
	})), direct);
}

async function waitFor(page, key, target) {
	await page.waitForFunction(({ key, target }) => window.transfer.failed || window.transfer[key] === target,
		{ key, target }, { timeout: key === 'opened' ? 30000 : 600000, polling: 50 });
	const state = await page.evaluate(() => window.transfer);
	if (state.failed) throw new Error('Channel or sequence failure');
	return state;
}

let hostBrowser, peerBrowser;
let stage = 'arguments';
try {
	if (!Number.isSafeInteger(bytes) || bytes < 1024 ** 2 || frames > 0xffffffff ||
		(paceMbps !== null && (!Number.isFinite(paceMbps) || paceMbps <= 0)) ||
		!Number.isInteger(lanes) || lanes < 1 || lanes > 8 || (mode !== undefined && !local && !direct) || extra.length) {
		throw new Error('Invalid arguments');
	}
	stage = 'netem configuration';
	if (!local && (!dir || (!direct && !password))) throw new Error('Missing lab setup');
	stage = 'launch';
	hostBrowser = await launch('iced-host');
	peerBrowser = await launch('iced-recv');
	result.version = hostBrowser.version();
	const host = await hostBrowser.newPage();
	const peer = await peerBrowser.newPage({ ...devices['Pixel 7'], acceptDownloads: true });
	const pages = [host, peer];
	stage = 'negotiation';
	await Promise.all([prepare(host, false), prepare(peer, true)]);
	const answers = await describe(peer, await describe(host));
	await host.evaluate((answers) => Promise.all(window.connections.map((pc, lane) =>
		pc.setRemoteDescription(answers[lane]))), answers);
	await Promise.all(pages.map((page) => waitFor(page, 'opened', lanes)));

	// Start all lanes together. The receiver clock includes SCTP ramp-up
	// from the very first data message, including any short final frame.
	stage = 'transfer';
	await host.evaluate(() => window.startTransfer());
	const [sent, received] = await Promise.all(pages.map((page) => waitFor(page, 'count', frames)));
	result.perLane = received.perLane;
	result.bulk = received.last - received.first;
	stage = 'verification';
	const pairs = (await Promise.all(pages.map(checkPairs))).flat();
	result.counts = pairs.length;
	const matched = pairs.length === 2 * lanes && pairs.every(Boolean);
	if (direct) result.direct = matched;
	else result.relay = matched;
	result.ok = (local || matched) && result.bulk > 0 && sent.bytes === bytes && received.bytes === bytes &&
		sent.perLane.every((n, i) => n > 0 && n === received.perLane[i]);
	if (result.ok) result.MiBs = bytes * 1000 / (1024 ** 2 * result.bulk);
} catch {
	// Never print Playwright exceptions, SDP, addresses or relay credentials.
	result.ok = false;
} finally {
	await Promise.allSettled([hostBrowser?.close(), peerBrowser?.close()]);
	if (!result.ok) {
		result.failedAt = stage;
		process.exitCode = 1;
	}
	console.log(JSON.stringify(result));
}
