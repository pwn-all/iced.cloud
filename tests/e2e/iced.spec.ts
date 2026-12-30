import { test, expect, chromium, firefox } from '@playwright/test';
import { createHash } from 'node:crypto';

async function readDownloadBytes(download: import('@playwright/test').Download): Promise<Buffer> {
	const stream = await download.createReadStream();
	if (!stream) {
		throw new Error(`Download stream unavailable for ${download.suggestedFilename()}`);
	}
	const chunks: Buffer[] = [];
	for await (const chunk of stream) {
		chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
	}
	return Buffer.concat(chunks);
}

const FULL_STACK = process.env.E2E_FULL_STACK === '1';
const CROSS_BROWSER_WEBRTC = process.env.E2E_CROSS_BROWSER === '1';

test.describe('iced.cloud UI & Legal E2E flows', () => {
	test('Home page displays Freeze Selector without premature URL or file inputs', async ({ page }) => {
		await page.goto('/');
		await expect(page.getByRole('heading', { name: 'iced.cloud' })).toBeVisible();
		await expect(page.getByText('Freeze. Share. Disappear.')).toBeVisible();
		await expect(page.getByRole('slider', { name: /Freeze Selector/i })).toBeVisible();
		await expect(page.getByPlaceholder('https://example.com')).not.toBeVisible();
		await expect(page.getByText('The site operator does not endorse')).toBeVisible();
	});

	test('Keyboard ArrowRight activates Link Shortener and Escape returns to selector', async ({
		page
	}) => {
		await page.goto('/');
		const slider = page.getByRole('slider', { name: /Freeze Selector/i });
		await slider.focus();
		await page.keyboard.press('ArrowRight');
		await expect(page.getByRole('textbox', { name: 'Destination URL' })).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(page.getByRole('slider', { name: /Freeze Selector/i })).toBeVisible();
	});

	for (const hosted of [true, false]) {
		test(`File rooms request hosted relays ${hosted ? 'by default' : 'only when enabled'}`, async ({ page }) => {
			await page.goto('/file');
			await page.getByRole('button', { name: 'File sharing settings' }).click();
			const toggle = page.getByRole('switch', { name: /Allow relays/i });
			await expect(toggle).toBeChecked();
			const provider = page.getByRole('button', { name: 'iced.cloud (Ours)' });
			await expect(provider).toHaveAttribute('aria-pressed', 'true');
			if (!hosted) {
				await toggle.press('Space');
				await expect(toggle).not.toBeChecked();
				await expect(provider).toBeHidden();
			}
			await page.keyboard.press('Escape');
			await page.locator('input[type="file"]:not([webkitdirectory])').setInputFiles({
				name: 'route.txt', mimeType: 'text/plain', buffer: Buffer.from('route test')
			});
			await page.getByRole('button', { name: /Set PIN \/ Password/i }).click();
			await page.getByRole('textbox', { name: 'Room PIN' }).fill('849203');
			await page.route('**/api/v1/rooms', route => route.fulfill({ status: 400, json: {} }));
			const request = page.waitForRequest('**/api/v1/rooms');
			await page.getByRole('button', { name: /^Freeze Room$/i }).click();
			expect((await request).postDataJSON()).toMatchObject({
				connection_mode: 'automatic_direct',
				explicit_relay_consent: hosted
			});
		});
	}

	test('Portable WASM still validates files when SIMD assets are unavailable', async ({ page, context }) => {
		const loaded = new Set<string>();
		context.on('response', response => {
			if (response.ok()) loaded.add(new URL(response.url()).pathname);
		});
		await context.route('**/wasm/simd/*', route => route.fulfill({ status: 404, body: '' }));
		const worker = page.waitForEvent('worker', (w) => w.url().includes('crypto.worker'));
		await page.goto('/file');
		// The input exists in server HTML before onMount installs the file handlers.
		await worker;
		const file = { name: 'same.txt', mimeType: 'text/plain', buffer: Buffer.from('same') };
		await page.locator('input[type="file"]:not([webkitdirectory])').setInputFiles([file, file]);
		await page.getByRole('button', { name: /Set PIN \/ Password/i }).click();
		await page.getByRole('textbox', { name: 'Room PIN' }).fill('849203');
		await page.getByRole('button', { name: /^Freeze Room$/i }).click();
		await expect(page.getByRole('alert')).toContainText(/path collision/i);
		expect(loaded.has('/wasm/iced_crypto_wasm_bg.wasm')).toBe(true);
	});

	test('Sender preflight validates the manifest before opening a room', async ({ page, context }) => {
		const binaries: string[] = [];
		context.on('response', response => {
			const path = new URL(response.url()).pathname;
			if (path.endsWith('/iced_crypto_wasm_bg.wasm') && response.ok()) binaries.push(path);
		});
		let rooms = 0;
		await page.route('**/api/v1/rooms', (route) => {
			rooms++;
			return route.fulfill({ status: 400, json: {} });
		});
		const worker = page.waitForEvent('worker', (w) => w.url().includes('crypto.worker'));
		await page.goto('/file');
		// The input exists in server HTML before onMount installs the file handlers.
		await worker;
		const file = { name: 'duplicate.txt', mimeType: 'text/plain', buffer: Buffer.from('test') };
		await page.locator('input[type="file"]:not([webkitdirectory])').setInputFiles([file, file]);
		await page.getByRole('button', { name: /Set PIN \/ Password/i }).click();
		await page.getByRole('textbox', { name: 'Room PIN' }).fill('849203');
		await page.getByRole('button', { name: /^Freeze Room$/i }).click();
		await expect(page.getByRole('alert')).toContainText(/path collision/i);
		expect(rooms).toBe(0);
		expect(binaries).toEqual(['/wasm/simd/iced_crypto_wasm_bg.wasm']);
	});

	test('Cancelling the save picker never joins the room', async ({ page }) => {
		let joins = 0;
		await page.addInitScript(() => {
			Object.defineProperty(window, 'showDirectoryPicker', {
				value: async () => { throw new DOMException('Cancelled', 'AbortError'); }
			});
		});
		// The socket and the admission may stand ready while the PIN is typed, but nothing goes over it.
		await page.routeWebSocket('**/api/v1/signaling', (socket) => { socket.onMessage(() => { joins++; }); });
		await page.route('**/api/v1/rooms/admission', (route) => route.fulfill({ json: {
			room_id: 'Abc1234', admission_token: 'test', peer_id: 'peer',
			peer_name: 'Receiver', host_peer_id: 'host', ice_servers: []
		} }));
		await page.goto('/f#Abc1234');
		await page.getByPlaceholder('Enter PIN or password').fill('849203');
		await page.getByRole('button', { name: /Choose Save Folder & Connect/i }).click();
		await expect(page.getByText('Please choose a folder to save incoming files directly to disk.')).toBeVisible();
		expect(joins).toBe(0);
	});

	test('Receiver warms crypto locally and authenticates once after admission', async ({ page }) => {
		await page.addInitScript(() => {
			Object.defineProperty(window, 'showDirectoryPicker', { value: undefined });
		});
		const frames: string[] = [];
		let sockets = 0;
		let admissions = 0;
		let release!: () => void;
		const pending = new Promise<void>((resolve) => { release = resolve; });
		await page.routeWebSocket('**/api/v1/signaling', (socket) => {
			sockets++;
			socket.onMessage((data) => {
				frames.push(String(data));
				void socket.close();
			});
		});
		await page.route('**/api/v1/rooms/admission', async (route) => {
			admissions++;
			await pending;
			await route.fulfill({ json: {
				room_id: 'Abc1234', admission_token: 'test', peer_id: 'peer',
				peer_name: 'Receiver', host_peer_id: 'host', ice_servers: []
			} });
		});
		const worker = page.waitForEvent('worker', (w) => w.url().includes('crypto.worker'));
		await page.goto('/f#Abc1234');
		await worker;
		expect([sockets, admissions]).toEqual([0, 0]);
		await page.getByPlaceholder('Enter PIN or password').fill('849203');
		await expect.poll(() => [sockets, admissions]).toEqual([1, 1]);
		try {
			await page.getByRole('button', { name: /Authenticate & Request Access/i }).click();
			await expect.poll(() => [sockets, admissions]).toEqual([1, 1]);
			expect(frames).toHaveLength(0);
		} finally {
			release();
		}
		await expect.poll(() => frames.length).toBeGreaterThan(0);
		expect(JSON.parse(frames[0])).toEqual({
			type: 'auth_peer', room_id: 'Abc1234', admission_token: 'test'
		});
		await expect(page.getByText(/Signaling disconnected during authentication/)).toBeVisible();
		await expect(page.getByRole('button', { name: /Authenticate & Request Access/i })).toBeVisible();
		expect([sockets, admissions]).toEqual([1, 1]);
		expect(frames.filter((frame) => frame.includes('auth_peer'))).toHaveLength(1);
	});

	for (const [state, message, expected] of [
		['pending approval', { type: 'peer_auth_updated', stage: 'awaiting_host_approval' }, 'Signaling disconnected before host approval'],
		['server error', { type: 'error', code: 'ROOM_UNAVAILABLE', message: 'Room is unavailable' }, 'Room is unavailable']
	] as const) {
		test(`Receiver handles a disconnect after ${state}`, async ({ page }) => {
			await page.addInitScript(() => {
				Object.defineProperty(window, 'showDirectoryPicker', { value: undefined });
			});
			await page.route('**/api/v1/rooms/admission', (route) => route.fulfill({ json: {
				room_id: 'Abc1234', admission_token: 'test', peer_id: 'peer',
				peer_name: 'Receiver', host_peer_id: 'host', ice_servers: []
			} }));
			await page.routeWebSocket('**/api/v1/signaling', (socket) => {
				socket.onMessage(() => {
					socket.send(JSON.stringify(message));
					void socket.close();
				});
			});
			await page.goto('/f#Abc1234');
			await page.getByPlaceholder('Enter PIN or password').fill('849203');
			const submit = page.getByRole('button', { name: /Authenticate & Request Access/i });
			await submit.click();
			await expect(page.getByText(expected)).toBeVisible();
			await expect(submit).toBeVisible();
		});
	}

	test('Opening another room link in the same tab opens that room', async ({ page }) => {
		await page.goto('/f#Abc1234');
		await expect(page.getByText('#Abc1234')).toBeVisible();
		await page.goto('/f#Xyz9876');
		await expect(page.getByText('#Xyz9876')).toBeVisible();
		await expect(page.getByPlaceholder('Enter PIN or password')).toBeVisible();
	});

	test('File Sharing enforces weak PIN blocklist and accepts strong PIN', async ({ page }) => {
		const worker = page.waitForEvent('worker', (w) => w.url().includes('crypto.worker'));
		await page.goto('/file');
		await expect(page.getByRole('region', { name: 'Drop files or folders here' })).toBeVisible();
		await worker;

		const fileInput = page.locator('input[type="file"]:not([webkitdirectory])');
		await fileInput.setInputFiles({
			name: 'hello.txt',
			mimeType: 'text/plain',
			buffer: Buffer.from('hello iced.cloud e2e')
		});

		await page.getByRole('button', { name: /Set PIN \/ Password/i }).click();
		const pinInput = page.getByRole('textbox', { name: 'Room PIN' });
		await pinInput.fill('123456');
		await expect(page.getByText(/too common|weak|easily guessed/i)).toBeVisible();

		await pinInput.fill('849203');
		await expect(page.getByText(/too common|weak|easily guessed/i)).toHaveCount(0);
		await expect(page.getByRole('button', { name: /^Freeze Room$/i })).toBeEnabled();
	});

	test('Page metadata and footer follow client-side navigation', async ({ page }) => {
		await page.goto('/');
		const home = page.getByRole('navigation', { name: 'Footer navigation' }).getByRole('link', { name: 'Home' });
		await expect(home).toBeHidden();
		await page.evaluate(() => Object.assign(window, { sameDocument: true }));
		await page.getByRole('link', { name: 'Privacy' }).click();
		await expect(page).toHaveTitle(/Privacy/);
		await expect(home).toBeVisible();
		await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', /\/privacy$/);
		expect(await page.evaluate(() => 'sameDocument' in window)).toBe(true);
		await home.click();
		await expect(home).toBeHidden();
		await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', new URL('/', page.url()).href);
	});

	test('Security & Terms pages disclose honest limitations and operator liability disclaimer', async ({
		page
	}) => {
		await page.goto('/security');
		await expect(page.getByText('ML-KEM-768')).toBeVisible();
		await expect(page.getByText('Web Delivery Trust')).toBeVisible();
		const bodyText = await page.locator('body').innerText();
		expect(bodyText.toLowerCase()).not.toContain('unhackable');
		expect(bodyText.toLowerCase()).not.toContain('100% anonymous');

		await page.goto('/terms#disclaimer');
		await expect(
			page.getByRole('heading', { name: /Disclaimer & Limitation of Liability/i })
		).toBeVisible();
		await expect(page.getByText(/No Operator Liability/i)).toBeVisible();
	});
});

test.describe('iced.cloud Full-Stack Link & WebRTC P2P E2E', () => {
	test.skip(!FULL_STACK, 'Set E2E_FULL_STACK=1 with running iced-api + PostgreSQL + Valkey');

	test('Shorten URL with tracker stripping, solve browser PoW, and open private analytics', async ({
		page
	}) => {
		await page.goto('/link');
		await page
			.getByRole('textbox', { name: 'Destination URL' })
			.fill('https://example.org/e2e-test?utm_source=playwright&keep=1');
		await page.locator('form.url-row button[type="submit"]').click();

		await expect(page.getByText('https://example.org/e2e-test?keep=1')).toBeVisible();
		await expect(page.getByText('utm_source')).toBeVisible();

		await page.getByRole('button', { name: /Freeze Link/i }).click();
		await expect(page.getByRole('link', { name: /Open Private Analytics/i })).toBeVisible({
			timeout: 30_000
		});

		await page.getByRole('link', { name: /Open Private Analytics/i }).click();
		await expect(page.getByRole('heading', { name: /Geographic Reach/i })).toBeVisible({
			timeout: 20_000
		});
		await expect(page.getByRole('heading', { name: /Visit Trends/i })).toBeVisible();
	});

	test('Browser-to-browser WebRTC P2P file transfer with Rust/WASM ML-KEM-768 + SPAKE2 E2EE', async ({
		browser,
		baseURL
	}) => {
		const targetOrigin = baseURL || 'http://127.0.0.1:4173';
		const hostContext = await browser.newContext();
		const recvContext = await browser.newContext({ acceptDownloads: true });

		// Disable File System Access directory picker in headless receiver so Blob fallback executes cleanly
		await recvContext.addInitScript(() => {
			try {
				Object.defineProperty(window, 'showDirectoryPicker', {
					value: undefined,
					configurable: true
				});
			} catch {
				// ignore if non-configurable
			}
		});

		const hostPage = await hostContext.newPage();
		const recvPage = await recvContext.newPage();
		const errors: string[] = [];
		hostPage.on('pageerror', (e) => errors.push(`host pageerror: ${e.message}`));
		recvPage.on('pageerror', (e) => errors.push(`recv pageerror: ${e.message}`));
		hostPage.on('console', (m) => {
			if (m.type() === 'error') errors.push(`host console.error: ${m.text()}`);
		});
		recvPage.on('console', (m) => {
			if (m.type() === 'error') errors.push(`recv console.error: ${m.text()}`);
		});

		try {
			// 1. Host selects a 64 KiB binary file and creates an encrypted room
			const payload = Buffer.alloc(64 * 1024, 0x5a);
			const worker = hostPage.waitForEvent('worker', (w) => w.url().includes('crypto.worker'));
			await hostPage.goto(`${targetOrigin}/file`);
			await worker;
			const fileInput = hostPage.locator('input[type="file"]:not([webkitdirectory])');
			await fileInput.setInputFiles({
				name: 'pq-webrtc-test.bin',
				mimeType: 'application/octet-stream',
				buffer: payload
			});

			await hostPage.getByRole('button', { name: /Set PIN \/ Password/i }).click();
			await hostPage.getByRole('textbox', { name: 'Room PIN' }).fill('849203');
			await hostPage.getByRole('button', { name: /^Freeze Room$/i }).click();

			// Wait for room page `/f#<7-char>` (SPA navigation via SvelteKit goto)
			await expect(hostPage).toHaveURL(/\/f#[1-9A-HJ-NP-Za-km-z]{7}$/, { timeout: 20_000 });
			const roomUrl = hostPage.url();

			// 2. Receiver joins room and performs real Rust/WASM SPAKE2 + X25519 + ML-KEM-768 handshake
			await recvPage.goto(roomUrl);
			await recvPage.getByPlaceholder('Enter PIN or password').fill('849203');
			await recvPage.getByRole('button', { name: /Authenticate & Request Access/i }).click();

			// 3. Verify mutual authentication + matching SAS fingerprint
			const recvSasBadge = recvPage.getByText(/Session SAS:\s*[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}/);
			await expect(recvSasBadge).toBeVisible({ timeout: 25_000 });
			const sasText = (await recvSasBadge.innerText()).replace(/^Session SAS:\s*/, '').trim();
			await expect(hostPage.getByText(sasText)).toBeVisible({ timeout: 25_000 });

			// 4. Host explicitly approves receiver -> encrypted WebRTC DataChannel streams file
			const downloadPromise = recvPage.waitForEvent('download', { timeout: 35_000 });
			await hostPage.getByRole('button', { name: /Send files to/i }).click();

			// 5. Verify Receiver completes encrypted transfer and downloaded bytes match SHA-256 exactly
			const download = await downloadPromise;
			await expect(recvPage.getByText('100.0%', { exact: true })).toBeVisible({ timeout: 35_000 });
			await expect(recvPage.getByText('Files 1/1')).toBeVisible({ timeout: 15_000 });
			const receivedBytes = await readDownloadBytes(download);
			expect(receivedBytes.byteLength).toBe(payload.byteLength);
			expect(createHash('sha256').update(receivedBytes).digest('hex')).toBe(
				createHash('sha256').update(payload).digest('hex')
			);
		} catch (err) {
			const hostText = await hostPage.locator('main').innerText().catch(() => '');
			const recvText = await recvPage.locator('main').innerText().catch(() => '');
			// Expand ICE diagnostics <details> if present
			await hostPage.locator('details summary').first().click().catch(() => {});
			await recvPage.locator('details summary').first().click().catch(() => {});
			const hostDiag = await hostPage.locator('details').first().innerText().catch(() => '');
			const recvDiag = await recvPage.locator('details').first().innerText().catch(() => '');
			const diag = [
				`Host main: ${hostText.replace(/\s+/g, ' ').slice(0, 350)} ${hostDiag.replace(/\s+/g, ' ').slice(0, 250)}`,
				`Recv main: ${recvText.replace(/\s+/g, ' ').slice(0, 350)} ${recvDiag.replace(/\s+/g, ' ').slice(0, 250)}`,
				errors.length > 0 ? `Errors: ${errors.join(' | ')}` : 'Errors: none'
			].join('\n');
			throw new Error(`${err instanceof Error ? err.message : String(err)}\n--- DIAGNOSTICS ---\n${diag}`);
		} finally {
			await hostContext.close();
			await recvContext.close();
		}
	});

	test('Cross-browser Chromium Host -> Firefox Receiver WebRTC PQ E2EE file transfer', async ({
		baseURL,
		browserName
	}) => {
		test.skip(
			!CROSS_BROWSER_WEBRTC || browserName !== 'chromium',
			'Runs once under chromium project when E2E_CROSS_BROWSER=1'
		);

		const targetOrigin = baseURL || 'http://localhost:4173';
		const chromeBrowser = await chromium.launch({
			headless: true,
			args: [
				'--disable-features=WebRtcHideLocalIpsWithMdns',
				'--force-webrtc-ip-handling-policy=default_public_and_private_interfaces'
			]
		});
		const ffBrowser = await firefox.launch({
			headless: true,
			firefoxUserPrefs: {
				'network.dns.disableIPv6': true,
				'media.peerconnection.ice.loopback': true,
				'media.peerconnection.ice.obfuscate_host_addresses': false,
				'media.peerconnection.ice.default_address_only': false,
				'media.peerconnection.ice.no_host': false,
				'media.peerconnection.ice.proxy_only': false,
				'media.peerconnection.ice.proxy_only_if_behind_proxy': false
			}
		});

		let hostPage: Awaited<ReturnType<Awaited<ReturnType<typeof chromeBrowser.newContext>>['newPage']>> | null = null;
		let recvPage: Awaited<ReturnType<Awaited<ReturnType<typeof ffBrowser.newContext>>['newPage']>> | null = null;
		const xErrors: string[] = [];

		try {
			const hostContext = await chromeBrowser.newContext();
			const recvContext = await ffBrowser.newContext({ acceptDownloads: true });
			await recvContext.addInitScript(() => {
				try {
					Object.defineProperty(window, 'showDirectoryPicker', {
						value: undefined,
						configurable: true
					});
				} catch {
					// ignore if non-configurable
				}
			});
			hostPage = await hostContext.newPage();
			recvPage = await recvContext.newPage();
			hostPage.on('pageerror', (e) => xErrors.push(`host pageerror: ${e.message}`));
			recvPage.on('pageerror', (e) => xErrors.push(`recv pageerror: ${e.message}`));
			hostPage.on('console', (m) => {
				if (m.type() === 'error') xErrors.push(`host console.error: ${m.text()}`);
			});
			recvPage.on('console', (m) => {
				if (m.type() === 'error') xErrors.push(`recv console.error: ${m.text()}`);
			});

			const payload = Buffer.alloc(64 * 1024, 0x3c);
			const worker = hostPage.waitForEvent('worker', (w) => w.url().includes('crypto.worker'));
			await hostPage.goto(`${targetOrigin}/file`);
			await worker;
			await hostPage
				.locator('input[type="file"]:not([webkitdirectory])')
				.setInputFiles({
					name: 'cross-browser-pq.bin',
					mimeType: 'application/octet-stream',
					buffer: payload
				});
			await hostPage.getByRole('button', { name: /Set PIN \/ Password/i }).click();
			await hostPage.getByRole('textbox', { name: 'Room PIN' }).fill('918273');
			await hostPage.getByRole('button', { name: /^Freeze Room$/i }).click();
			await expect(hostPage).toHaveURL(/\/f#[1-9A-HJ-NP-Za-km-z]{7}$/, { timeout: 20_000 });

			await recvPage.goto(hostPage.url());
			await recvPage.getByPlaceholder('Enter PIN or password').fill('918273');
			await recvPage.getByRole('button', { name: /Authenticate & Request Access/i }).click();

			const recvSas = recvPage.getByText(/Session SAS:\s*[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}/);
			await expect(recvSas).toBeVisible({ timeout: 25_000 });
			const sasCode = (await recvSas.innerText()).replace(/^Session SAS:\s*/, '').trim();
			await expect(hostPage.getByText(sasCode)).toBeVisible({ timeout: 25_000 });

			const downloadPromise = recvPage.waitForEvent('download', { timeout: 35_000 });
			await hostPage.getByRole('button', { name: /Send files to/i }).click();
			const download = await downloadPromise;
			await expect(recvPage.getByText('100.0%', { exact: true })).toBeVisible({ timeout: 35_000 });
			await expect(recvPage.getByText('Files 1/1')).toBeVisible({ timeout: 15_000 });
			const receivedBytes = await readDownloadBytes(download);
			expect(receivedBytes.byteLength).toBe(payload.byteLength);
			expect(createHash('sha256').update(receivedBytes).digest('hex')).toBe(
				createHash('sha256').update(payload).digest('hex')
			);
		} catch (err) {
			const hostText = hostPage ? await hostPage.locator('main').innerText().catch(() => '') : '';
			const recvText = recvPage ? await recvPage.locator('main').innerText().catch(() => '') : '';
			const diag = [
				`Host main: ${hostText.replace(/\s+/g, ' ').slice(0, 400)}`,
				`Recv main: ${recvText.replace(/\s+/g, ' ').slice(0, 400)}`,
				xErrors.length > 0 ? `Errors: ${xErrors.join(' | ')}` : 'Errors: none'
			].join('\n');
			throw new Error(`${err instanceof Error ? err.message : String(err)}\n--- DIAGNOSTICS ---\n${diag}`);
		} finally {
			await chromeBrowser.close();
			await ffBrowser.close();
		}
	});
});
