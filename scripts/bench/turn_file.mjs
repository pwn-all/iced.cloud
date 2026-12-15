// One end-to-end TURN TCP transfer. Run against your own test deployment.
// Browser contexts share one machine. The receiver emulates Pixel 7 UI and UA.
import { createRequire } from 'node:module';
import { createHash, randomInt } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { resolve } from 'node:path';

const require = createRequire(new URL('../../apps/web/package.json', import.meta.url));
const { chromium, devices } = require('@playwright/test');
const [origin, directory, payload] = process.argv.slice(2);
if (!payload || !directory || !origin || new URL(origin).origin !== origin || !origin.startsWith('https://')) {
	throw new Error('Expected HTTPS origin without trailing slash, static build directory and test data file.');
}
const bytes = (await stat(payload)).size;
if (bytes < 1024 * 1024) throw new Error('Use a test file of at least 1 MiB.');
const build = resolve(directory);
for (const page of ['404.html', 'f.html']) await stat(resolve(build, page));

async function digest(file) {
	const h = createHash('sha256');
	for await (const data of createReadStream(file)) h.update(data);
	return h.digest('hex');
}

async function instrument(page, receiver) {
	// Keep the real API, WebSocket and TURN service. Override only the client build.
	await page.route(origin + '/**', (route) => {
		const path = new URL(route.request().url()).pathname;
		if (path === '/file') return route.fulfill({ path: build + '/404.html' });
		if (path === '/f') return route.fulfill({ path: build + '/f.html' });
		if (/^\/(wasm|_app)\//.test(path)) return route.fulfill({ path: build + path });
		return route.continue();
	});
	await page.addInitScript((receiver) => {
		if (receiver) Object.defineProperty(window, 'showDirectoryPicker', { value: undefined, configurable: true });
		window.pairChecks = [];
		window.RTCPeerConnection = class extends window.RTCPeerConnection {
			constructor(config, ...rest) {
				const iceServers = (config.iceServers ?? []).map((server) => ({
					...server,
					urls: [server.urls].flat().filter((url) => url.startsWith('turn:') && url.endsWith('transport=tcp'))
				})).filter((server) => server.urls.length);
				super({ ...config, iceServers, iceTransportPolicy: 'relay' }, ...rest);
				if (receiver) this.addEventListener('datachannel', ({ channel }) => {
					channel.addEventListener('message', ({ data }) => {
						if ((data.byteLength || data.size) > 10000) {
							window.firstData ??= Date.now();
							window.lastData = Date.now();
						}
					});
				});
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
						window.pairChecks.push(local.candidateType === 'relay' &&
							local.relayProtocol === 'tcp' && remote.candidateType === 'relay');
						clearInterval(tick);
					}
				}, 50);
			}
		};
	}, receiver);
}

const expected = await digest(payload);
const browser = await chromium.launch({ args: [
	'--disable-features=WebRtcHideLocalIpsWithMdns',
	'--force-webrtc-ip-handling-policy=default_public_and_private_interfaces'
] });
let ticker;
try {
	const host = await browser.newPage();
	const peer = await browser.newPage({ ...devices['Pixel 7'], acceptDownloads: true });
	await instrument(host, false);
	await instrument(peer, true);
	await host.goto(origin + '/file');
	await host.waitForLoadState('networkidle');
	await host.waitForTimeout(450);
	const pin = String(randomInt(100000, 1000000));
	const start = Date.now();
	await host.locator('input[type=file]:not([webkitdirectory])').first().setInputFiles(payload);
	await host.getByRole('button', { name: /Set PIN \/ Password/i }).click();
	await host.getByRole('textbox', { name: 'Room PIN' }).fill(pin);
	await host.getByRole('button', { name: /^Freeze Room$/i }).click();
	await host.waitForURL(/\/f#[1-9A-HJ-NP-Za-km-z]{7}$/);
	await peer.goto(host.url());
	await peer.getByPlaceholder('Enter PIN or password').fill(pin);
	await peer.getByRole('button', { name: /Authenticate & Request Access/i }).click();
	const badge = peer.getByText(/Session SAS:\s*[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}/);
	const sas = (await badge.innerText()).replace(/^Session SAS:\s*/, '').trim();
	await host.getByText(sas).waitFor();
	const approved = Date.now();
	const samples = [];
	ticker = setInterval(async () => {
		const diag = await host.evaluate(() => document.querySelector('pre.diag-pre')?.textContent).catch(() => '');
		if (!diag) return;
		const rows = diag.split('\n').filter((s) => /^(route:|blk=|lanes:|scaler:|rateKiB|bytes:)/.test(s));
		if (rows.length) samples.push([Date.now() - approved, ...rows]);
	}, 1200);
	const [download] = await Promise.all([
		peer.waitForEvent('download', { timeout: 600000 }),
		host.getByRole('button', { name: /Send files to/i }).click()
	]);
	const file = await download.path();
	const done = Date.now();
	clearInterval(ticker);
	const [hostPairs, { first, last, peerPairs }] = await Promise.all([
		host.evaluate(() => window.pairChecks),
		peer.evaluate(() => ({ first: window.firstData, last: window.lastData, peerPairs: window.pairChecks }))
	]);
	const relay = [hostPairs, peerPairs].every((pairs) => pairs.length > 0 && pairs.every(Boolean));
	const ok = (await stat(file)).size === bytes && await digest(file) === expected;
	const bulk = last - first;
	console.log(JSON.stringify({
		startWall: new Date(start).toISOString(), version: browser.version(), bytes, ok, relay,
		counts: hostPairs.length + peerPairs.length, total: done - start, fromApproval: done - approved,
		toFirst: first - approved, bulk, tail: done - last, logs: samples
	}));
	if (!ok || !relay || !(bulk > 0)) process.exitCode = 1;
} finally {
	clearInterval(ticker);
	await browser.close();
}
