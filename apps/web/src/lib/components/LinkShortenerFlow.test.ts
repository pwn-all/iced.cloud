import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import LinkShortenerFlow from './LinkShortenerFlow.svelte';

const encode = vi.hoisted(() => vi.fn(async (url: string) => '<svg>' + url + '</svg>'));
vi.mock('qrcode', () => ({ default: { toString: encode } }));

let requests: Array<{ path: string; body: { url: string; client_session: string }; reply: (body: unknown, status?: number) => Promise<void> }> = [];
let app: Record<string, unknown>;

async function settle() {
	for (let i = 0; i < 3; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}
const text = () => document.body.textContent!.replace(/\s+/g, ' ');
async function type(url: string) {
	const field = document.querySelector<HTMLInputElement>('input[type=url]')!;
	field.value = url;
	field.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
}
async function submit() {
	document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
	await settle();
}
const preview = (cleaned_url: string) =>
	({ cleaned_url, removed_tracking_params: [], is_http: false, warnings: [], has_sensitive_params: false });

beforeEach(() => {
	requests = [];
	encode.mockReset();
	vi.stubGlobal('matchMedia', () => ({ matches: true }));
	HTMLDialogElement.prototype.showModal ??= () => {};
	Element.prototype.animate ??= vi.fn(() => ({ cancel() {}, finished: Promise.resolve() })) as never;
	vi.stubGlobal('fetch', (_url: string, init: RequestInit) => new Promise<Response>((resolve) => {
		requests.push({
			path: _url, body: JSON.parse(String(init.body)),
			reply: async (body, status = 200) => {
				resolve(new Response(JSON.stringify(body), { status }));
				await settle();
			}
		});
	}));
	app = mount(LinkShortenerFlow, { target: document.body, props: { onBack: () => {} } });
});

afterEach(async () => {
	await unmount(app);
	vi.unstubAllGlobals();
});

it('shows no preview of an address that was edited while it was checked', async () => {
	await type('https://a.example/');
	await submit();
	await type('https://b.example/');
	await requests[0].reply(preview('https://a.example/'));
	expect(text()).not.toContain('a.example');
	expect(document.querySelector('input[type=url]')).not.toBeNull();

	await submit();
	await requests[1].reply(preview('https://b.example/'));
	expect(requests[1].body.url).toBe('https://b.example/');
	expect(text()).toContain('Cleaned destination URL https://b.example/');
});

it('keeps the page with the only copy of the private link when Escape is pressed', async () => {
	await type('https://a.example/');
	await submit();
	await requests[0].reply(preview('https://a.example/'));
	vi.stubGlobal('matchMedia', () => ({ matches: true }));
	[...document.querySelectorAll('button')].find((b) => /freeze/i.test(b.textContent!))!.click();
	await settle();
	await requests[1].reply({ required: false });
	await requests[2].reply({
		id: 'abc', public_url: 'https://iced.example/abc', admin_url: 'https://iced.example/manage/abc#PRIVATE-KEY',
		expires_at: '2030-01-01T00:00:00Z'
	});
	expect(text()).toContain('PRIVATE-KEY');
	(app as { handleEscape: () => boolean }).handleEscape();
	await tick();
	expect(text()).toContain('PRIVATE-KEY');
});

async function click(label: string) {
	[...document.querySelectorAll('button')].find(b => (b.ariaLabel ?? b.textContent!.trim()) === label)!.click();
	await settle();
}
async function setField(selector: string, value: string) {
	const input = document.querySelector<HTMLInputElement>(selector)!;
	input.value = value;
	input.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
}
async function review(url = 'https://a.example/') {
	await type(url);
	await submit();
	await requests.at(-1)!.reply({
		...preview('https://a.example/'), has_sensitive_params: true,
		warnings: ['Signed URL'], removed_tracking_params: ['utm_source'], max_lifetime_days: 7
	});
}

it('reports preview errors and stops invalid open limits before requesting a challenge', async () => {
	await type('https://a.example/');
	await submit();
	await requests[0].reply({ error: { code: 'INVALID', message: 'Invalid address' } }, 400);
	expect(text()).toContain('Invalid address');
	await review();
	expect(text()).toContain('Signed URL');
	expect(text()).toContain('Stripped tracking parameters: utm_source');
	for (const limit of ['0', '1.5', '10000001']) {
		await click('Link settings');
		expect(text()).toContain('max 7 days');
		await setField('input[type=number]', limit);
		await click('Close settings');
		await click('Freeze Link');
		expect(text()).toContain('Maximum opens must be a whole number between 1 and 10,000,000.');
		expect(requests).toHaveLength(2);
	}
});

it('binds the proof to the creation session and submits reviewed access and scan permissions', async () => {
	await review('https://a.example/?token=signed');
	await click('Link settings');
	await setField('input[type=number]', '10000000');
	await setField('input[type=datetime-local]', '2030-01-02T03:04');
	await setField('[aria-label="Allow only these countries"]', 'Canada');
	document.querySelector<HTMLElement>('[role=option]')!.click();
	await tick();
	expect(document.querySelector<HTMLInputElement>('[aria-label="Block these countries"]')!.disabled).toBe(true);
	for (const input of document.querySelectorAll<HTMLInputElement>('[role=switch]')) input.click();
	for (const button of document.querySelectorAll<HTMLButtonElement>('.os-grid button')) button.click();
	await tick();
	expect(document.querySelectorAll('.os-grid [aria-pressed=true]')).toHaveLength(1);
	await click('Linux');
	await click('Close settings');
	expect(text()).toContain('Max 10000000 opens · Custom expiry · Allow 1 countries · No Tor · No VPN · 2 OS · External scan');
	const challenge = { challenge_id: 'c' };
	const pow = { challenge, nonce: 42 };
	vi.stubGlobal('Worker', class {
		onmessage!: (e: { data: unknown }) => void;
		terminate() {}
		postMessage(message: { challenge: unknown }) {
			this.onmessage({ data: { ok: true, solution: { challenge: message.challenge, nonce: 42 } } });
		}
	});
	await click('Freeze Link');
	expect(requests[1].path).toBe('/api/v1/links/create-challenge');
	const session = requests[1].body.client_session;
	expect(session).toMatch(/^[a-f0-9]{24}$/);
	await requests[1].reply({ required: true, challenge });
	expect(requests[2].path).toBe('/api/v1/links');
	expect(requests[2].body).toEqual({
		url: 'https://a.example/?token=signed', geo_allow_countries: ['CA'], geo_block_countries: [],
		block_tor: true, block_vpn: true, allowed_os: ['other', 'linux'], max_opens: 10000000,
		expires_at: new Date('2030-01-02T03:04').toISOString(), allow_external_scan_of_sensitive_url: true,
		client_session: session, pow
	});
	await requests[2].reply({ error: { code: 'LIMIT', message: 'Too many links' } }, 429);
	expect(text()).toContain('Too many links');
	expect(text()).toContain('Edit URL');
});

it('withdraws external scan consent when the destination changes', async () => {
	await review();
	await click('Link settings');
	const scan = [...document.querySelectorAll<HTMLInputElement>('[role=switch]')].at(-1)!;
	scan.click();
	await click('Close settings');
	expect(text()).toContain('External scan');
	await click('Edit URL');
	await review('https://a.example/?token=different');
	await click('Freeze Link');
	await requests.at(-1)!.reply({ required: false });
	expect(requests.at(-1)!.body).toMatchObject({
		url: 'https://a.example/?token=different', allow_external_scan_of_sensitive_url: false
	});
});

const created = {
	id: 'abcdefg', public_url: 'https://iced.test/l#abcdefg', admin_url: 'https://iced.test/l#abcdefg!PRIVATE',
	admin_secret: 'PRIVATE', expires_at: '2030-01-01T00:00:00Z', max_opens: 2
};

async function create() {
	await review();
	await click('Freeze Link');
	await requests[1].reply({ required: false });
	await requests[2].reply(created);
}

it('distinguishes public and private copies, warns before sharing the admin QR and clears the result', async () => {
	const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('denied'));
	vi.stubGlobal('navigator', { clipboard: { writeText } });
	await create();
	expect(text()).toContain('Max opens: 2');
	expect(document.querySelector('a')?.getAttribute('href')).toBe('/l#abcdefg!PRIVATE');
	const copies = [...document.querySelectorAll('button')].filter(b => b.textContent!.trim() === 'Copy');
	copies[0].click();
	await tick();
	await tick();
	expect(copies[0].textContent).toContain('Copied');
	copies[1].click();
	await settle();
	expect(writeText.mock.calls).toEqual([[created.public_url], [created.admin_url]]);
	expect(text()).toContain('Clipboard access denied');
	await click('Show QR code for public link');
	expect(document.querySelector('dialog code')?.textContent).toBe(created.public_url);
	expect(document.querySelector('dialog')?.textContent).not.toContain('PRIVATE');
	await click('Close QR dialog');
	await click('Show QR code for private analytics link');
	expect(document.querySelector('dialog code')?.textContent).toBe(created.admin_url);
	expect(document.querySelector('dialog [role=alert]')?.textContent).toContain('Keep your private link secret');
	(app as { handleEscape: () => boolean }).handleEscape();
	await tick();
	expect(document.querySelector('dialog')).toBeNull();
	await click('Create another');
	expect(text()).not.toContain('PRIVATE');
	expect(document.querySelector<HTMLInputElement>('input[type=url]')!.value).toBe('');
});

it('never offers the private QR download under the public link if encoding fails', async () => {
	await create();
	await click('Show QR code for private analytics link');
	const svg = () => [...document.querySelectorAll('dialog button')].find(b => b.textContent!.trim() === 'SVG') as HTMLButtonElement;
	await vi.waitFor(() => expect(svg().disabled).toBe(false));
	await click('Close QR dialog');
	encode.mockRejectedValueOnce(new Error('encoding failed'));
	await click('Show QR code for public link');
	await vi.waitFor(() => expect(document.querySelector('dialog')?.textContent).toContain('Unable to generate'));
	expect(document.querySelector('dialog code')?.textContent).toBe(created.public_url);
	expect(svg().disabled).toBe(true);
});

it('ignores a private QR that finishes encoding after the public one', async () => {
	await create();
	const pending = Promise.withResolvers<string>();
	encode.mockReturnValueOnce(pending.promise);
	await click('Show QR code for private analytics link');
	await vi.waitFor(() => expect(encode).toHaveBeenLastCalledWith(created.admin_url, expect.anything()));
	await click('Close QR dialog');
	await click('Show QR code for public link');
	const image = () => decodeURIComponent(document.querySelector('dialog img')?.getAttribute('src') ?? '');
	await vi.waitFor(() => expect(image()).toContain('<svg>' + created.public_url + '</svg>'));
	pending.resolve('<svg>' + created.admin_url + '</svg>');
	await settle();
	expect(image()).toContain('<svg>' + created.public_url + '</svg>');
});
