// One end-to-end TURN TCP or direct-only browser transfer. Run against your own test deployment.
// Browser contexts share one machine. The receiver emulates Pixel 7 UI and UA.
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { createHash, randomInt } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { resolve } from 'node:path';
import { routeMatches } from './route.mjs';

const require = createRequire(new URL('../../apps/web/package.json', import.meta.url));
const { chromium, devices } = require('@playwright/test');
const [origin, directory, payload, mode] = process.argv.slice(2);
const direct = mode === '--direct';
if (mode && !direct) throw new Error('Expected --direct or no mode.');
const isolated = process.env.ICED_NETEM_DIR;
// ICED_LAB_WAN=1: the launch wrapper puts the receiver behind a shaped,
// UDP-blocked link to the real internet. Keep the deployment's ICE servers
// and stages instead of a lab relay.
const wan = process.env.ICED_LAB_WAN === '1';
// ICED_LAB_RECV_SSH: the browsers run on other servers (wan/launch-ssh). Any
// route counts there, and the received file is hashed where it was saved.
const remote = process.env.ICED_LAB_RECV_SSH;
const loopback = (direct || !!isolated) && origin === 'http://localhost:4173';
if (!payload || !directory || !origin || new URL(origin).origin !== origin || !(loopback || origin.startsWith('https://'))) {
	throw new Error('Expected HTTPS origin without trailing slash, static build directory and test data file.');
}
// Only the optional isolated Linux harness supplies a local relay and
// launches separate browsers. The ordinary test keeps deployment TURN.
const holdMs = Number(process.env.ICED_LAB_HOLD_MS ?? 0);
const secondHoldMs = Number(process.env.ICED_LAB_SECOND_HOLD_MS ?? 0);
if ([holdMs, secondHoldMs].some(ms => !Number.isSafeInteger(ms) || ms < 0 || ms > 15000) ||
	(secondHoldMs && !holdMs) || (holdMs && (!isolated || direct))) {
	throw new Error('Lane holds require an isolated lab and 0..15000 ms.');
}
const bytes = (await stat(payload)).size;
// One frame is enough to time a small transfer from approval to download.
if (bytes < 16 * 1024) throw new Error('Use a test file of at least 16 KiB.');
// "-" tests the deployed client instead of a local build.
const build = directory === '-' ? null : resolve(directory);
if (build) for (const page of ['404.html', 'f.html']) await stat(resolve(build, page));

async function digest(file) {
	const h = createHash('sha256');
	for await (const data of createReadStream(file)) h.update(data);
	return h.digest('hex');
}

async function received(file) {
	if (!remote) return { size: (await stat(file)).size, hash: await digest(file) };
	const [size, hash] = execFileSync('ssh', ['-F', process.env.ICED_LAB_SSH_CONFIG, remote,
		`stat -c %s '${file}' && sha256sum '${file}' && rm -f '${file}'`], { encoding: 'utf8' }).split(/\s+/);
	return { size: Number(size), hash };
}

async function instrument(page, receiver) {
	// The page shows people a short message. Keep the cause.
	const side = receiver ? 'peer' : 'host';
	page.on('crash', () => note(`${side} page crashed`));
	page.context().browser().on('disconnected', () => note(`${side} browser disconnected`));
	// ICED_LAB_REQUESTS=1: every request with its start and duration, to find round trips nobody needs.
	if (process.env.ICED_LAB_REQUESTS) page.on('requestfinished', (r) => {
		const t = r.timing();
		note(`${side} request ${Math.round(t.startTime)} +${Math.round(t.responseEnd)} ms (connect ${Math.round(t.connectEnd - t.connectStart)}) ${r.method()} ${new URL(r.url()).pathname.slice(-60)}`);
	});
	page.on('requestfailed', (r) => note(`${side} request failed: ${r.failure()?.errorText} ${r.url().slice(0, 90)}`));
	page.on('console', (m) => { if (m.type() === 'error') note(`${side} console: ${m.text().slice(0, 200)}`); });
	// Keep the real API and signaling. The local fixture serves assets via interception.
	if (loopback) await page.context().grantPermissions(['local-network-access'], { origin });
	// ICED_LAB_PEER_BUILD: another client version for the receiver.
	const dir = (receiver && process.env.ICED_LAB_PEER_BUILD) || build;
	if (dir) await page.route(origin + '/**', (route) => {
		const path = new URL(route.request().url()).pathname;
		if (path === '/file') return route.fulfill({ path: dir + '/404.html' });
		if (path === '/f') return route.fulfill({ path: dir + '/f.html' });
		if (/^\/(wasm|_app)\//.test(path)) return route.fulfill({ path: dir + path });
		return route.continue();
	});
	await page.addInitScript(({ receiver, labRelay, direct, holdMs, secondHoldMs, fallback, noOpfs, wan }) => {
		if (receiver) Object.defineProperty(window, 'showDirectoryPicker', { value: undefined, configurable: true });
		// ICED_LAB_NO_OPFS: receive into memory, like a browser without OPFS.
		if (receiver && noOpfs) Object.defineProperty(StorageManager.prototype, 'getDirectory', { value: undefined, configurable: true });
		window.pairChecks = [];
		// First time of each step on this page's own clock. The controller may be
		// far from both browsers, so its clock includes its own round trips.
		window.routes = [];
		window.marks = {};
		const mark = (name) => { window.marks[name] ??= Date.now(); };
		addEventListener('click', (e) => mark('click ' + e.target.closest?.('button')?.innerText.trim().slice(0, 13)), true);
		// The steps before a transfer: the room exists, both people see the code to compare.
		const steps = setInterval(() => {
			if (location.pathname === '/f' && location.hash) mark('room');
			if (document.body?.textContent.includes('SAS:')) { mark('sas'); clearInterval(steps); }
		}, 20);
		const save = HTMLAnchorElement.prototype.click;
		HTMLAnchorElement.prototype.click = function () { if (this.download) mark('saved'); return save.call(this); };
		const chunks = new Map();
		window.measuredBytes = 0;
		window.duplicateBytes = 0;
		// Use a monotonic clock for gaps. Bins include idle periods, and each
		// new file index is counted once even when a lane is replaced.
		const arrivals = { maxGapMs: 0, gapsOver250ms: 0, bytesPer250ms: [], laneStartsMs: [] };
		window.arrivals = arrivals;
		let firstArrival, lastArrival;
		const held = new Map();
		let frontier = 0n, lastAdvance;
		arrivals.maxFrontierGapMs = 0;
		if (!receiver) {
			// Count messages that reach the worker, independently of scheduler
			// diagnostics. Never retain payloads, file IDs, keys or session handles.
			const stats = { calls: 0, frames: 0, groupCalls: 0, groupFrames: 0, largest: 0 };
			window.dataSeals = stats;
			const post = Worker.prototype.postMessage;
			Worker.prototype.postMessage = function (message, ...args) {
				const sent = post.call(this, message, ...args);
				const grouped = message?.op === 'sessions_seal_frames';
				const batch = grouped || message?.op === 'session_seal_batch';
				const frames = batch
					? message.items.reduce((sum, item) => sum + Number(item.frameType === 3), 0)
					: Number(message?.op === 'session_seal_frame' && message.frameType === 3);
				if (frames > 0) {
					stats.calls++;
					stats.frames += frames;
					stats.largest = Math.max(stats.largest, frames);
					if (grouped) {
						stats.groupCalls++;
						stats.groupFrames += frames;
					}
				}
				return sent;
			};
		}
		// Count every v1 FileChunk once across all lanes, WebRTC or relay.
		const arrivalListener = () => {
			let started = false;
			return ({ data }) => {
				// One file per run. Count every v1 FileChunk once across all
				// lanes, including a short final frame arriving out of order.
				if (!(data instanceof ArrayBuffer) || data.byteLength <= 42) return;
				const header = new DataView(data);
				if (header.getUint16(0) !== 1 || header.getUint8(2) !== 3) return;
				window.maxWire = Math.max(window.maxWire ?? 0, data.byteLength);
				const index = header.getBigUint64(16);
				const payloadBytes = data.byteLength - 42;
				// Over the relay the index is an offset in one stream: the file list, then the file.
				window.streamed ||= header.getUint32(4) === 0;
				if (chunks.has(index)) {
					window.duplicateBytes += payloadBytes;
					return;
				}
				const now = Date.now();
				const arrival = performance.now();
				firstArrival ??= arrival;
				if (!started) {
					arrivals.laneStartsMs.push(Math.round(arrival - firstArrival));
					started = true;
				}
				const gap = arrival - (lastArrival ?? arrival);
				arrivals.maxGapMs = Math.max(arrivals.maxGapMs, Math.round(gap));
				if (gap > 250) arrivals.gapsOver250ms++;
				lastArrival = arrival;
				const bin = Math.floor((arrival - firstArrival) / 250);
				while (arrivals.bytesPer250ms.length <= bin) arrivals.bytesPer250ms.push(0);
				arrivals.bytesPer250ms[bin] += payloadBytes;
				window.firstData ??= now;
				window.lastData = now;
				window.measuredBytes += payloadBytes;
				chunks.set(index, window.streamed ? BigInt(payloadBytes) : 1n);
				const stall = held.get(index);
				if (stall) arrivals[stall.key].recoveredMs = Math.round(arrival - stall.at);
				if (index === frontier) {
					while (chunks.has(frontier)) frontier += chunks.get(frontier);
					arrivals.maxFrontierGapMs = Math.max(arrivals.maxFrontierGapMs,
						Math.round(arrival - (lastAdvance ?? firstArrival)));
					lastAdvance = arrival;
				}
			};
		};
		// First message of each kind in each direction, by its type or as "relay" for sealed frames.
		const NativeWebSocket = window.WebSocket;
		const kind = (data) => typeof data === 'string' ? data.match(/"type":"(\w+)"/)?.[1] ?? data.slice(0, 14) : 'relay';
		window.WebSocket = class extends NativeWebSocket {
			constructor(url, ...rest) {
				super(url, ...rest);
				this.addEventListener('message', (e) => mark('< ' + kind(e.data)));
				if (!String(url).endsWith('/relay')) return;
				// These runs force a TURN or a direct route.
				if (!wan) return void this.close();
				this.addEventListener('open', () => mark('relayOpen'));
				if (receiver) this.addEventListener('message', arrivalListener());
			}
			send(data) {
				mark('> ' + kind(data));
				super.send(data);
			}
		};
		window.RTCPeerConnection = class extends window.RTCPeerConnection {
			constructor(config, ...rest) {
				// ICED_LAB_FALLBACK: the receiver offers no candidate until the
				// application retries over TCP TURN, like a phone without UDP.
				const tcpStage = (config.iceServers ?? []).some((server) =>
					[server.urls].flat().some((url) => /transport=tcp|^turns:/.test(url)));
				const firstStage = fallback && labRelay && !tcpStage;
				const iceServers = direct || firstStage ? [] : labRelay ? [labRelay] : (config.iceServers ?? []).map((server) => ({
					...server,
					// TCP or TLS TURN only (turns: is TLS over TCP).
					urls: [server.urls].flat().filter((url) => url.startsWith('turns:') ||
						(url.startsWith('turn:') && url.endsWith('transport=tcp')))
				})).filter((server) => server.urls.length);
				const iceTransportPolicy = direct || (firstStage && !receiver) ? 'all' : 'relay';
				super(wan ? config : { ...config, iceServers, iceTransportPolicy }, ...rest);
				if (receiver) this.addEventListener('datachannel', ({ channel }) => {
					// Stall ordered delivery on one receiver channel after warmup.
					// Never pause L0, reorder messages or alter encrypted records.
					const key = channel.label === 'iced-pq-lane-4' ? 'hold' : 'secondHold';
					const durationMs = key === 'hold' ? holdMs : channel.label === 'iced-pq-lane-3' ? secondHoldMs : 0;
					if (durationMs) {
						const backlog = [];
						let holding = false;
						channel.addEventListener('message', event => {
							const data = event.data;
							if (!holding) {
								if (arrivals[key] || window.measuredBytes < 1024 ** 2 ||
									!(data instanceof ArrayBuffer) || data.byteLength <= 42) return;
								const h = new DataView(data);
								if (h.getUint16(0) !== 1 || h.getUint8(2) !== 3) return;
								const heldIndex = h.getBigUint64(16);
								held.set(heldIndex, { key, at: performance.now() });
								holding = true;
								arrivals[key] = { durationMs, index: Number(heldIndex) };
								setTimeout(() => {
									holding = false;
									arrivals[key].released = backlog.length;
									for (const data of backlog) channel.dispatchEvent(new MessageEvent('message', { data }));
									backlog.length = 0;
								}, durationMs);
							}
							event.stopImmediatePropagation();
							backlog.push(data);
						}, { capture: true });
					}
					channel.addEventListener('message', arrivalListener());
				});
				mark('peerConnection');
				this.addEventListener('connectionstatechange', () => mark(this.connectionState));
				const tick = setInterval(async () => {
					if (this.connectionState === 'closed') return clearInterval(tick);
					if (this.connectionState !== 'connected') return;
					const stats = await this.getStats().catch(() => null);
					if (!stats) return;
					for (const report of stats.values()) {
						if (!report.selectedCandidatePairId) continue;
						const pair = stats.get(report.selectedCandidatePairId);
						const local = stats.get(pair?.localCandidateId);
						const remote = stats.get(pair?.remoteCandidateId);
						if (!local || !remote) continue;
						window.routes.push([local.candidateType, local.relayProtocol ?? local.protocol, remote.candidateType,
							Math.round(1000 * pair.currentRoundTripTime)].join(' '));
						// With no ICE servers a remote host may initially appear as peer-reflexive.
						window.pairChecks.push(direct
							? local.protocol === 'udp' && local.candidateType === 'host' &&
								['host', 'prflx'].includes(remote.candidateType)
							: local.candidateType === 'relay' &&
								['tcp', 'tls'].includes(local.relayProtocol) && remote.candidateType === 'relay');
						clearInterval(tick);
					}
				}, 50);
			}
		};
	}, {
		receiver, direct, holdMs, secondHoldMs, fallback: process.env.ICED_LAB_FALLBACK === '1',
		noOpfs: process.env.ICED_LAB_NO_OPFS === '1', wan,
		labRelay: isolated && !direct && !wan ? {
			urls: [`turn:10.237.4${receiver ? 2 : 1}.1:3478?transport=tcp`],
			username: 'lab', credential: process.env.ICED_NETEM_PASSWORD
		} : null
	});
}

const expected = await digest(payload);
const launch = (side) => chromium.launch({
	...(isolated ? {
		executablePath: resolve(isolated, 'launch'),
		env: { ...process.env, ICED_LAB_SIDE: side, ICED_NETEM_PASSWORD: '' }
	} : {}),
	args: [
		// ICED_LAB_RESOLVE_HOST/RECV send one side's API traffic over a shaped
		// route instead of the namespace's loopback forwarder.
		...(loopback ? [`--host-resolver-rules=${(side === 'iced-recv' ? process.env.ICED_LAB_RESOLVE_RECV
			: process.env.ICED_LAB_RESOLVE_HOST) || 'MAP localhost 127.0.0.1'}`] : []),
		// Real browsers hide host addresses, which also decides the route label.
		...(remote ? [] : ['--disable-features=WebRtcHideLocalIpsWithMdns']),
		// ICED_LAB_ARGS: for example --ignore-certificate-errors for a server with its own certificate.
		...(process.env.ICED_LAB_ARGS?.split(' ') ?? []),
		`--force-webrtc-ip-handling-policy=${(side === 'iced-recv' && process.env.ICED_LAB_RECV_IP_POLICY) ||
			'default_public_and_private_interfaces'}`
	]
});
const note = (m) => { if (process.env.ICED_TRACE) console.error('# ' + m); };
const browser = await launch('iced-host');
let second;
let ticker;
try {
	const host = await browser.newPage();
	if (isolated || direct) second = await launch('iced-recv');
	// ICED_LAB_PEER_DEVICE picks another Playwright device profile (UA only;
	// the engine stays Chromium).
	const peer = await (second ?? browser).newPage({ ...devices[process.env.ICED_LAB_PEER_DEVICE || 'Pixel 7'], acceptDownloads: true });
	await instrument(host, false);
	await instrument(peer, true);
	await host.goto(origin + '/file');
	await host.waitForLoadState('networkidle');
	await host.waitForTimeout(450);
	let pin;
	const start = Date.now();
	await host.locator('input[type=file]:not([webkitdirectory])').first().setInputFiles(payload);
	await host.getByRole('button', { name: /Set PIN \/ Password/i }).click();
	const freeze = host.getByRole('button', { name: /^Freeze Room$/i });
	// The page refuses simple patterns.
	do {
		pin = String(randomInt(100000, 1000000));
		await host.getByRole('textbox', { name: 'Room PIN' }).fill(pin);
	} while (await freeze.isDisabled());
	await freeze.click();
	await host.waitForURL(/\/f#[1-9A-HJ-NP-Za-km-z]{7}$/);
	note('room ' + (Date.now() - start) + ' ms');
	await peer.goto(host.url());
	// A click before hydration is lost.
	await peer.waitForLoadState('networkidle');
	const field = peer.getByPlaceholder('Enter PIN or password');
	// A person types, a script fills the field within a millisecond.
	if (process.env.ICED_LAB_THINK > 0) await field.pressSequentially(pin, { delay: 300 });
	else await field.fill(pin);
	await peer.getByRole('button', { name: /Authenticate & Request Access/i }).click();
	const badge = peer.getByText(/Session SAS:\s*[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}/);
	const sas = (await badge.innerText()).replace(/^Session SAS:\s*/, '').trim();
	await host.getByText(sas).waitFor();
	// ICED_LAB_THINK: how long the host takes to compare the code before the click.
	await host.waitForTimeout(Number(process.env.ICED_LAB_THINK || 0));
	// ICED_LAB_HOVER: how long before the click the pointer reaches the button.
	const send = host.getByRole('button', { name: /Send files to/i });
	const hover = Number(process.env.ICED_LAB_HOVER || 0);
	// ICED_LAB_HOST_RATE, ICED_LAB_RECV_RATE: bytes per second of that browser's line from here on. WebRTC is not throttled.
	for (const [page, rate] of [[host, process.env.ICED_LAB_HOST_RATE], [peer, process.env.ICED_LAB_RECV_RATE]]) if (rate) {
		await (await page.context().newCDPSession(page)).send('Network.emulateNetworkConditions',
			{ offline: false, latency: 0, downloadThroughput: Number(rate), uploadThroughput: Number(rate) });
	}
	const approved = Date.now();
	note('approved ' + (approved - start) + ' ms');
	const samples = [];
	let stopped = false;
	ticker = setInterval(async () => {
		const diag = await host.evaluate(() => document.querySelector('pre.diag-pre')?.textContent).catch(() => '');
		if (!diag) {
			if (process.env.ICED_TRACE && (Date.now() - approved) % 5000 < 600) {
				const text = await host.evaluate(() => document.body.innerText.slice(0, 400)).catch(() => '');
				note('no diag yet: ' + text.replace(/\s+/g, ' '));
			}
			return;
		}
		if (/state=(cancelled|failed)/.test(diag) && !stopped) {
			stopped = true;
			for (const [name, page] of [['host', host], ['peer', peer]]) note(`${name} after the stop: ` +
				await page.evaluate(() => document.body.innerText.replace(/\s+/g, ' ').slice(0, 900)).catch((e) => 'unreadable: ' + e.message.split('\n')[0]));
		}
		const rows = diag.split('\n').filter((s) => /^(route:|blk=|lanes:|scaler:|rateKiB|bytes:|cc=|done:)/.test(s));
		if (!rows.length && process.env.ICED_TRACE && (Date.now() - approved) % 5000 < 600) {
			note('diag: ' + diag.replace(/\s+/g, ' ').slice(0, 300));
			const ui = await host.evaluate(() => document.body.innerText).catch(() => '');
			const pui = await peer.evaluate(() => document.body.innerText).catch(() => '');
			note('host ui: ' + ui.replace(/\s+/g, ' ').slice(0, 600));
			note('peer ui: ' + pui.replace(/\s+/g, ' ').slice(0, 600));
		}
		if (rows.length) samples.push([Date.now() - approved, ...rows]);
		// Stream samples to stderr so a timed-out run still leaves a trace.
		if (rows.length && process.env.ICED_TRACE) console.error(JSON.stringify([Date.now() - approved, ...rows]));
	}, isolated ? 500 : 1200);
	const [download] = await Promise.all([
		Promise.race([
			// ICED_LAB_LIMIT: give up so many milliseconds after the click and say what both pages show.
			peer.waitForEvent('download', { timeout: Number(process.env.ICED_LAB_LIMIT || 600_000) }),
			// Do not sit out the time limit after the receiver has given up.
			peer.locator('.alert-error').first().waitFor({ timeout: 600000 }).then(async () => {
				throw new Error('Receiver: ' + await peer.locator('.alert-error').first().innerText());
			})
		]),
		hover ? send.evaluate((button, ms) => {
			button.dispatchEvent(new PointerEvent('pointerenter'));
			setTimeout(() => button.click(), ms);
		}, hover) : send.click()
	]);
	const file = await download.path();
	const done = Date.now();
	clearInterval(ticker);
	const [{ hostPairs, dataSeals, hostMarks, routes }, { maxWire, first, last, peerPairs, streamed, measuredBytes, duplicateBytes, arrivals, peerMarks }] = await Promise.all([
		host.evaluate(() => ({ hostPairs: window.pairChecks, dataSeals: window.dataSeals, hostMarks: window.marks, routes: window.routes })),
		peer.evaluate(() => ({
			maxWire: window.maxWire, first: window.firstData, last: window.lastData, peerPairs: window.pairChecks,
			streamed: window.streamed, measuredBytes: window.measuredBytes, duplicateBytes: window.duplicateBytes, arrivals: window.arrivals, peerMarks: window.marks
		}))
	]);
	const routeMatched = routeMatches({ remote, wan, direct, streamed, hostPairs, peerPairs });
	const got = await received(file);
	const verified = got.size === bytes && got.hash === expected;
	const bulk = last - first;
	// The stream over the relay carries the file list as well.
	const ok = verified && routeMatched && bulk > 0 && (streamed ? measuredBytes > bytes : measuredBytes === bytes) &&
		(!holdMs || arrivals.hold?.recoveredMs !== undefined) &&
		(!secondHoldMs || arrivals.secondHold?.recoveredMs !== undefined);
	console.log(JSON.stringify({
		startWall: new Date(start).toISOString(), version: browser.version(), bytes, ok, maxWire,
		...(direct ? { direct: routeMatched } : { relay: routeMatched }), verified, measuredBytes, duplicateBytes,
		counts: hostPairs.length + peerPairs.length, total: done - start, fromApproval: done - approved,
		toFirst: first - approved, bulk, tail: done - last, first, last, hostMarks, peerMarks, routes, dataSeals, arrivals, logs: samples
	}));
	if (!ok) process.exitCode = 1;
} catch (error) {
	// Say what both people would see.
	for (const context of [browser, second].flatMap((b) => b?.contexts() ?? [])) for (const page of context.pages())
		note('at failure: ' + await page.evaluate(() => document.body.innerText.replace(/\s+/g, ' ').slice(0, 2500)).catch(() => 'page gone'));
	throw error;
} finally {
	clearInterval(ticker);
	await Promise.all([browser.close(), second?.close()]);
}
