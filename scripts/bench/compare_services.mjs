// One file through iced.cloud and through other services, between two servers.
// compare_services.mjs HOST RECV FILE ROUNDS SERVICE...   prints one CSV line per transfer.
// HOST and RECV are ssh destinations (ICED_LAB_SSH_CONFIG), or "here", with node, playwright-core and Chromium
// in $ICED_COMPARE_DIR and FILE in work/. This script starts itself there with "worker", so the
// automation runs beside its browser and only the link travels between the two.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const DIR = process.env.ICED_COMPARE_DIR || '/root/iced-bench';
const LIMIT_MS = Number(process.env.ICED_COMPARE_LIMIT || 170) * 1000;
const PIN = '849203';
const button = (page, name) => page.getByRole('button', { name }).first();

const services = {
	'iced.cloud': {
		page: 'https://iced.cloud/file',
		async send(page) {
			await button(page, /Set PIN \/ Password/i).click();
			await page.getByRole('textbox', { name: 'Room PIN' }).fill(PIN);
			await button(page, /^Freeze Room$/i).click();
			await page.waitForURL(/\/f#[1-9A-HJ-NP-Za-km-z]{7}$/, { waitUntil: 'commit' });
			return page.url();
		},
		approve: (page) => button(page, /Send files to/i).click({ timeout: LIMIT_MS }),
		async receive(page) {
			await page.getByPlaceholder('Enter PIN or password').fill(PIN);
			await button(page, /Authenticate & Request Access/i).click();
		}
	},
	FilePizza: {
		page: 'https://file.pizza/',
		async send(page) {
			await page.locator('#start-button').click();
			const link = page.locator('input[value*="/download/"]').first();
			await link.waitFor();
			return link.inputValue();
		},
		receive: (page) => button(page, /^Download/i).click({ timeout: LIMIT_MS })
	},
	Send: {
		page: 'https://send.vis.ee/',
		async send(page) {
			await page.locator('#upload-btn').click();
			const link = page.locator('#share-url');
			await link.waitFor({ timeout: LIMIT_MS });
			return link.inputValue();
		},
		receive: (page) => page.locator('#download-btn').click({ timeout: LIMIT_MS })
	},
	Wormhole: {
		page: 'https://wormhole.app/',
		async send(page) {
			await page.waitForURL(/wormhole\.app\/\w+#/, { waitUntil: 'commit' });
			return page.url();
		},
		receive: (page) => button(page, /^Download/i).click({ timeout: LIMIT_MS })
	}
};

async function worker(role, name, file) {
	const { chromium } = await import(`${DIR}/node_modules/playwright-core/index.mjs`);
	const say = (o) => process.stdout.write(JSON.stringify(o) + '\n');
	const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
	const browser = await chromium.launch({ executablePath: process.env.ICED_COMPARE_CHROME });
	const service = services[name];
	let page;
	try {
		page = await (await browser.newContext({ acceptDownloads: true })).newPage();
		await page.addInitScript(() => { window.showDirectoryPicker = undefined; });
		page.setDefaultTimeout(60_000);
		if (role === 'send') {
			await page.goto(service.page, { waitUntil: 'load' });
			await page.waitForTimeout(3000);
			say({ ready: browser.version() });
			await lines.next();
			const start = Date.now();
			await page.locator('input[type=file]:not([webkitdirectory])').first().setInputFiles(file);
			const link = await service.send(page);
			say({ start, linked: Date.now(), link });
			void service.approve?.(page).catch(() => {});
			await lines.next();
		} else {
			say({ ready: true });
			const { link } = JSON.parse((await lines.next()).value);
			const opened = Date.now();
			const arrived = page.waitForEvent('download', { timeout: LIMIT_MS });
			arrived.catch(() => {});
			await page.goto(link, { waitUntil: 'commit' });
			await service.receive(page);
			const requested = Date.now();
			const path = await (await arrived).path();
			const saved = Date.now();
			const hash = createHash('sha256');
			for await (const part of createReadStream(path)) hash.update(part);
			say({ opened, requested, saved, sha: hash.digest('hex') });
		}
	} catch (e) {
		const seen = await page?.evaluate(() => document.body.innerText.replace(/\s+/g, ' ').slice(0, 900)).catch(() => '');
		say({ error: String(e.message ?? e).split('\n')[0].slice(0, 160), seen });
	} finally {
		await browser.close();
	}
}

function remote(host, ...args) {
	const command = `cd ${DIR} && timeout ${LIMIT_MS / 1000 + 60} env ICED_COMPARE_DIR=${DIR} ICED_COMPARE_LIMIT=${LIMIT_MS / 1000}` +
		` ICED_COMPARE_CHROME=$(ls -d ${DIR}/pw/*/*/chrome-headless-shell) LD_LIBRARY_PATH=${DIR} ./node compare_services.mjs worker ${args.join(' ')} 2>/dev/null`;
	const child = spawn(...(host === 'here' ? ['bash', ['-c', command]]
		: ['ssh', ['-T', '-F', process.env.ICED_LAB_SSH_CONFIG, host, command]]), { stdio: ['pipe', 'pipe', 'inherit'] });
	const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
	child.stdin.on('error', () => {});
	return {
		tell: (o) => child.stdin.write(JSON.stringify(o) + '\n'),
		async hear() {
			const { value, done } = await lines.next();
			const o = done ? { error: 'worker ended' } : JSON.parse(value);
			if (o.seen) console.error(`# ${host} ${args.join(' ')}: ${o.seen}`);
			if (o.error) throw new Error(o.error);
			return o;
		},
		end: () => child.kill()
	};
}

async function transfer(from, to, file, name) {
	const path = `${DIR}/work/${file}`;
	const [host, peer] = [remote(from, 'send', name, path), remote(to, 'receive', name)];
	try {
		const [{ ready: version }] = await Promise.all([host.hear(), peer.hear()]);
		host.tell({});
		const { start, linked, link } = await host.hear();
		peer.tell({ link });
		const { opened, requested, saved, sha } = await peer.hear();
		const ok = sha === createHash('sha256').update(readFileSync(path)).digest('hex');
		return [ok ? 'verified' : 'mismatch', saved - start, linked - start, opened - linked, requested - opened, saved - requested, version];
	} catch (e) {
		return ['failed', '', '', '', '', '', '', e.message.replaceAll(',', ';')];
	} finally {
		host.end();
		peer.end();
	}
}

const [mode, ...rest] = process.argv.slice(2);
if (mode === 'worker') {
	await worker(...rest);
	process.exit();
}
const [to, file, rounds, ...names] = rest;
for (let round = 0; round < Number(rounds); round++) {
	for (let i = 0; i < names.length; i++) {
		const name = names[(i + round) % names.length];
		const utc = new Date().toISOString().slice(11, 19);
		console.log([mode, to, file, name, round + 1, utc, ...await transfer(mode, to, file, name)].join(','));
	}
}
