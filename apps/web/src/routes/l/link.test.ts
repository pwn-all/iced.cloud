// @vitest-environment-options {"url": "https://iced.test/l"}
import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetApiBaseUrl, setApiBaseUrl } from '@lib/api';
import Page from './+page.svelte';

class FakeWorker {
	static all: FakeWorker[] = [];
	onmessage: ((ev: { data: unknown }) => void) | null = null;
	terminate = vi.fn();
	postMessage = vi.fn();
	constructor() {
		FakeWorker.all.push(this);
	}
	solve() {
		this.onmessage?.({ data: { ok: true, solution: { nonce: 1 } } });
	}
}

interface Pending {
	path: string;
	url: string;
	init: RequestInit;
	reply: (body: unknown, status?: number) => Promise<void>;
	lose: () => Promise<void>;
}
let requests: Pending[] = [];

async function settle() {
	for (let i = 0; i < 3; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}

const pending = (part: string) => requests.filter((r) => r.path.includes(part)).at(-1)!;
const text = () => document.body.textContent!.replace(/\s+/g, ' ');

let app: Record<string, unknown> | null = null;
async function open(path: string) {
	window.history.replaceState(null, '', path);
	app = mount(Page, { target: document.body });
	await settle();
}

const LINK = {
	id: 'abcdefg', status: 'active', created_at: '2026-01-01T00:00:00Z', expires_at: '2026-02-01T00:00:00Z',
	max_expires_at: '2026-02-01T00:00:00Z', remaining_seconds: 1000, max_opens: null, successful_opens: 0,
	remaining_opens: null, geo_allow_countries: [], geo_block_countries: [], block_tor: false, block_vpn: false,
	allowed_os: [], reputation_verdict: 'clean'
};
const stats = (opens: number) => ({
	total_successful_opens: opens, allowed_requests: opens, blocked_requests: 0, rejected_bot_requests: 0,
	direct_traffic: 0, timeseries: [], countries: [], operating_systems: [], browsers: [], devices: [],
	referrers: [], attribution: []
});

beforeEach(() => {
	requests = [];
	FakeWorker.all = [];
	resetApiBaseUrl();
	window.sessionStorage.clear();
	vi.stubGlobal('Worker', FakeWorker);
	vi.stubGlobal('fetch', (url: string, init: RequestInit = {}) => new Promise<Response>((resolve, reject) => {
		init.signal?.addEventListener('abort', () => reject(init.signal!.reason));
		requests.push({
			url, init, path: new URL(url, 'https://iced.test').pathname + new URL(url, 'https://iced.test').search,
			reply: async (body, status = 200) => {
				resolve(new Response(JSON.stringify(body), { status }));
				await settle();
			},
			lose: async () => {
				reject(new TypeError('Failed to fetch'));
				await settle();
			}
		});
	}));
});

afterEach(async () => {
	if (app) await unmount(app);
	app = null;
	document.body.innerHTML = '';
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe('opening a link', () => {
	it('stops the check when the visitor leaves the page', async () => {
		await open('/l#abcdefg');
		await pending('/challenge').reply({ challenge_id: 'c' });
		await unmount(app!);
		app = null;
		const [worker] = FakeWorker.all;
		expect(worker.terminate).toHaveBeenCalled();
		worker.solve();
		await settle();
		expect(pending('/resolve')).toBeUndefined();
	});

	it('does not redirect once the visitor has left', async () => {
		await open('/l#abcdefg');
		await pending('/challenge').reply({ challenge_id: 'c' });
		FakeWorker.all[0].solve();
		await settle();
		const resolve = pending('/resolve');
		await unmount(app!);
		app = null;
		await resolve.reply({ destination_url: 'https://iced.test/l#redirected', warning_http: false });
		expect(window.location.hash).toBe('#abcdefg');
	});

	it.each([['at once', 0, 1], ['after a minute', 61_000, 2]])(
		'judges a challenge confirmed %s by its age, not by the clock of the device', async (_when, waited, asked) => {
			await open('/l#abcdefg');
			await pending('/challenge').reply({ challenge_id: 'c', expires_at_unix: Math.floor(Date.now() / 1000) - 300 });
			FakeWorker.all[0].onmessage!({ data: { ok: false, error: 'POW_TIMEOUT', nextNonce: 5 } });
			await settle();
			const now = performance.now();
			vi.spyOn(performance, 'now').mockImplementation(() => now + waited);
			[...document.querySelectorAll('button')].find((b) => /confirm|continue|verify/i.test(b.textContent!))!.click();
			await settle();
			expect(requests.filter((r) => r.path.includes('/challenge'))).toHaveLength(asked);
			if (asked === 2) await pending('/challenge').reply({ challenge_id: 'd' });
			FakeWorker.all.at(-1)!.solve();
			await settle();
			expect(pending('/resolve')).toBeDefined();
		}
	);

	it('asks for a new challenge when the server refuses the old one', async () => {
		await open('/l#abcdefg');
		await pending('/challenge').reply({ challenge_id: 'c' });
		FakeWorker.all[0].solve();
		await settle();
		await pending('/resolve').reply({ error: { code: 'POW_INVALID', message: 'Expired.' } }, 400);
		[...document.querySelectorAll('button')].find((b) => /confirm|continue|verify/i.test(b.textContent!))!.click();
		await settle();
		expect(requests.filter((r) => r.path.includes('/challenge'))).toHaveLength(2);
		await pending('/challenge').reply({ challenge_id: 'd' });
		FakeWorker.all.at(-1)!.solve();
		await settle();
		expect(requests.filter((r) => r.path.includes('/resolve'))).toHaveLength(2);
	});

	it('follows only the newest link when the address changes', async () => {
		await open('/l#abcdefg');
		await pending('/challenge').reply({ challenge_id: 'c' });
		window.location.hash = '#hijkmnp';
		await settle();
		expect(JSON.parse(String(pending('/challenge').init.body))).toMatchObject({ id: 'hijkmnp' });
		FakeWorker.all[0].solve();
		await settle();
		expect(pending('/resolve')).toBeUndefined();
	});
});

describe('managing a link', () => {
	const range = (label: string) =>
		[...document.querySelectorAll('button')].find((b) => b.textContent!.includes(label))!;

	async function manage() {
		await open('/l?manage=1#abcdefg');
		await requests.find((r) => r.path.endsWith('/links/abcdefg'))!.reply(LINK);
		await pending('granularity=hour').reply(stats(111));
	}

	it('shows figures only under the time range they belong to', async () => {
		await manage();
		expect(range('24h').getAttribute('aria-pressed')).toBe('true');
		range('1h').click();
		await settle();
		const minutes = pending('granularity=minute');
		range('7 Days').click();
		await settle();
		await pending('granularity=day').reply(stats(777));
		await minutes.reply(stats(666));
		expect(text()).toContain('777');
		expect(text()).not.toContain('666');
		expect(range('7 Days').getAttribute('aria-pressed')).toBe('true');
	});

	it('ignores a refresh that finishes after a newer range', async () => {
		await manage();
		document.querySelector<HTMLButtonElement>('[aria-label="Refresh analytics"], [title*="Refresh"]')!.click();
		await settle();
		const hours = pending('granularity=hour');
		range('1h').click();
		await settle();
		await pending('granularity=minute').reply(stats(666));
		await requests.filter((r) => r.path.endsWith('/links/abcdefg')).at(-1)!.reply(LINK);
		await hours.reply(stats(222));
		expect(text()).toContain('666');
		expect(text()).not.toContain('222');
	});

	it('keeps the old range and figures when a new range fails to load', async () => {
		await manage();
		range('7 Days').click();
		await settle();
		await pending('granularity=day').reply({ error: { code: 'RATE_LIMITED', message: 'Slow down.' } }, 429);
		expect(text()).toContain('Slow down.');
		expect(text()).toContain('111');
		expect(range('24h').getAttribute('aria-pressed')).toBe('true');
	});

	it('ignores a range that loads after the user went back', async () => {
		await manage();
		range('1h').click();
		await settle();
		range('24h').click();
		await settle();
		await pending('granularity=minute').reply(stats(666));
		expect(text()).not.toContain('666');
		expect(range('24h').getAttribute('aria-pressed')).toBe('true');
	});

	it('never sends the management token to another backend', async () => {
		setApiBaseUrl('https://two.example');
		window.sessionStorage.setItem('iced_mgmt_csrf_abcdefg', 'token-of-this-site');
		await manage();
		[...document.querySelectorAll('button')].find((b) => /pause/i.test(b.textContent!))!.click();
		await settle();
		const change = requests.at(-1)!;
		expect(change.init.method).toBe('PATCH');
		expect(JSON.stringify(change.init.headers)).not.toContain('token-of-this-site');
	});

	const press = async (label: string) => {
		range(label).click();
		await settle();
	};
	const NEW_KEY = { admin_secret: 'x', admin_url: 'https://iced.test/l#abcdefg!NEWKEY' };

	for (const [reason, fail] of [
		['the connection breaks', (r: Pending) => r.lose()],
		['a proxy answers for the server', (r: Pending) => r.reply('Bad gateway', 502)]
	] as const) {
		it(`says that the key may have changed when ${reason}, and rotates again`, async () => {
			await manage();
			await press('Rotate');
			await fail(pending('/rotate-key'));
			expect(text()).toContain('may no longer work');
			expect(text()).toContain('Press Rotate again');

			// The warning has to survive other actions: without a new key the owner is locked out.
			await press('Pause');
			await requests.at(-1)!.reply({ ...LINK, status: 'paused' });
			expect(text()).toContain('Press Rotate again');

			await press('Rotate');
			await pending('/rotate-key').reply(NEW_KEY);
			expect(requests.filter((r) => r.path.endsWith('/rotate-key'))).toHaveLength(2);
			expect(text()).toContain(NEW_KEY.admin_url);
			expect(text()).not.toContain('Press Rotate again');
		});
	}

	it('hides a new private link once a later rotation may have replaced it', async () => {
		await manage();
		await press('Rotate');
		await pending('/rotate-key').reply(NEW_KEY);
		await press('Rotate');
		await pending('/rotate-key').lose();
		expect(text()).not.toContain(NEW_KEY.admin_url);
	});

	it('keeps the old private link when the server refuses to rotate', async () => {
		await manage();
		await press('Rotate');
		await pending('/rotate-key').reply({ error: { code: 'RATE_LIMITED', message: 'Slow down.' } }, 429);
		expect(text()).toContain('Slow down.');
		expect(text()).not.toContain('may no longer work');
	});

	it('sends one rotation at a time, so that the key on the page is the last one', async () => {
		await manage();
		range('Rotate').click();
		range('Rotate').click();
		await settle();
		expect(requests.filter((r) => r.path.endsWith('/rotate-key'))).toHaveLength(1);
	});

	it('keeps managing the link after a rotation', async () => {
		vi.stubGlobal('confirm', () => true);
		await manage();
		await press('Rotate');
		await pending('/rotate-key').reply(NEW_KEY);
		expect(text()).toContain('all other management sessions no longer work');
		expect(text()).not.toContain('sessions are now invalid');

		await press('Pause');
		await requests.at(-1)!.reply({ ...LINK, status: 'paused' });
		expect(text()).toContain('Link temporarily paused.');
		await press('Save');
		await requests.at(-1)!.reply(LINK);
		expect(text()).toContain('Access policies updated.');
		// Still there: the owner may not have saved it yet.
		expect(text()).toContain(NEW_KEY.admin_url);
		await press('Delete');
		expect(requests.at(-1)!.init.method).toBe('DELETE');
		await requests.at(-1)!.reply({ deleted: true });
		expect(text()).not.toContain('Access policies updated.');
	});

	it('does not show the new key of one link on the page of another', async () => {
		await manage();
		await press('Rotate');
		await pending('/rotate-key').reply(NEW_KEY);
		window.location.hash = '#hijkmnp';
		await settle();
		await requests.find((r) => r.path.endsWith('/links/hijkmnp'))!.reply({ ...LINK, id: 'hijkmnp' });
		await pending('hijkmnp/analytics').reply(stats(1));
		expect(text()).toContain('#hijkmnp');
		expect(text()).not.toContain(NEW_KEY.admin_url);
	});
});

describe('public destination checks', () => {
	async function resolve() {
		await open('/l?campaign=summer#abcdefg');
		await pending('/challenge').reply({ challenge_id: 'c' });
		FakeWorker.all[0].solve();
		await settle();
		return pending('/resolve');
	}

	it('shows a melted page without submitting a malformed private link', async () => {
		await open('/l#abcdefg!short');
		expect(text()).toContain('This link has melted.');
		expect(requests).toHaveLength(0);
	});

	it.each([
		['GEO_BLOCKED', 'This link is not available in your region.'],
		['TOR_BLOCKED', 'Access Restricted'],
		['VPN_BLOCKED', 'Access Restricted'],
		['DEVICE_BLOCKED', 'Access Restricted'],
		['UNSAFE_DESTINATION', 'Unsafe Destination Blocked'],
		['REPUTATION_CHECK_UNAVAILABLE', 'Service Temporarily Unavailable'],
		['LINK_EXPIRED', 'This link has melted.']
	])('explains a %s refusal without offering to continue', async (code, heading) => {
		const request = await resolve();
		await request.reply({ error: { code, message: 'Refused by policy' } }, 403);
		expect(document.querySelector('h1')?.textContent).toBe(heading);
		if (heading === 'Access Restricted') expect(text()).toContain('Refused by policy');
		expect(document.querySelector('a')?.getAttribute('href')).toBe('/');
		expect(document.querySelectorAll('a')).toHaveLength(1);
	});

	it.each([
		['invalid', 'Invalid destination URL received.'],
		['ftp://example.org/', 'Blocked disallowed destination protocol.']
	])('refuses %s even when the server reports success', async (destination_url, detail) => {
		await (await resolve()).reply({ destination_url, warning_http: false });
		expect(text()).toContain('Unsafe Destination Blocked');
		expect(text()).toContain(detail);
		expect(document.querySelector('a')?.getAttribute('href')).toBe('/');
	});

	it.each([true, false])('requires explicit consent for HTTP with suspicious warning = %s', async (suspicious) => {
		const request = await resolve();
		const challenge = JSON.parse(String(pending('/challenge').init.body));
		expect(JSON.parse(String(request.init.body))).toMatchObject({
			id: 'abcdefg', pow: { nonce: 1 }, attribution: { campaign: 'summer' }, client_session: challenge.client_session
		});
		const destination_url = 'http://example.org/path';
		await request.reply({
			destination_url, warning_http: false, warning_suspicious: suspicious, warning_reasons: ['Unusual domain']
		});
		expect(text()).toContain(suspicious ? 'Potentially Risky Destination' : 'Unencrypted HTTP Destination');
		if (suspicious) expect(text()).toContain('Unusual domain');
		expect(document.querySelector('code')?.textContent).toBe(destination_url);
		expect(document.querySelector('a[rel="noopener noreferrer"]')?.getAttribute('href')).toBe(destination_url);
	});

	it('honors an explicit warning even on HTTPS without automatically following the destination', async () => {
		const destination_url = 'https://iced.test/l?campaign=summer#hijkmnp';
		await (await resolve()).reply({ destination_url, warning_suspicious: true });
		expect(text()).toContain('Potentially Risky Destination');
		expect(location.hash).toBe('#abcdefg');
		expect(requests.filter(r => r.path.endsWith('/challenge'))).toHaveLength(1);
	});

	it('redirects a clean HTTPS link and shows a retryable service failure on network loss', async () => {
		await (await resolve()).reply({ destination_url: 'https://iced.test/l?campaign=summer#hijkmnp', warning_http: false });
		expect(location.hash).toBe('#hijkmnp');
		await settle();
		expect(JSON.parse(String(pending('/challenge').init.body)).id).toBe('hijkmnp');
		await pending('/challenge').lose();
		expect(text()).toContain('Service temporarily unavailable.');
	});
});

describe('private management access', () => {
	const secret = 'a'.repeat(44);
	const press = async (label: string) => {
		[...document.querySelectorAll('button')].find(b => b.textContent!.trim() === label)!.click();
		await settle();
	};

	it('exchanges the private fragment once, copies only the public link and authenticates edits', async () => {
		const writeText = vi.fn().mockRejectedValueOnce(new Error('blocked')).mockResolvedValue(undefined);
		vi.stubGlobal('navigator', { clipboard: { writeText } });
		await open('/l#abcdefg!' + secret);
		const session = pending('/manage/session');
		expect(requests.filter(r => r.path.endsWith('/manage/session'))).toHaveLength(1);
		expect(session.init.method).toBe('POST');
		expect(JSON.parse(String(session.init.body))).toEqual({ id: 'abcdefg', admin_secret: secret });
		await session.reply({ csrf_token: 'csrf-token' });
		expect(location.href).toBe('https://iced.test/l?manage=1#abcdefg');
		expect(sessionStorage.getItem('iced_mgmt_csrf_abcdefg')).toBe('csrf-token');
		expect(pending('/challenge')).toBeUndefined();
		await pending('granularity=hour').reply(stats(0));
		await requests.find(r => r.path.endsWith('/links/abcdefg'))!.reply({ ...LINK, max_opens: 10, remaining_opens: 3 });
		expect(text()).toContain('3 / 10 opens left');
		await press('Copy Link');
		expect(text()).toContain('Unable to access clipboard.');
		await press('Copy Link');
		expect(writeText).toHaveBeenLastCalledWith('https://iced.test/l#abcdefg');
		expect(text()).toContain('Copied');
		await press('Linux');
		await press('Save Changes');
		const patch = requests.at(-1)!;
		expect(patch.init.method).toBe('PATCH');
		expect(patch.init.headers).toMatchObject({ 'X-CSRF-Token': 'csrf-token' });
		expect(JSON.parse(String(patch.init.body)).allowed_os).toEqual(['linux']);
		await patch.reply({ error: { code: 'INVALID', message: 'Policy rejected' } }, 400);
		expect(text()).toContain('Policy rejected');
		expect(text()).not.toContain('Access policies updated');
	});

	it.each([true, false])('does not open the public destination when management fails (reload = %s)', async reload => {
		await open(reload ? '/l?manage=1#abcdefg' : '/l#abcdefg!' + secret);
		await requests[0].reply({ error: { code: 'UNAUTHORIZED', message: 'Access denied.' } }, 401);
		expect(text()).toContain('Access denied.');
		if (reload) expect(text()).toContain('Re-open your private management link');
		expect(pending('/challenge')).toBeUndefined();
		expect(document.querySelector('[title="Refresh analytics"]')).toBeNull();
	});

	it('combines duplicate buckets, skips malformed dates and switches platform breakdowns', async () => {
		await open('/l?manage=1#abcdefg');
		await requests[0].reply(LINK);
		const now = new Date().toISOString();
		await pending('granularity=hour').reply({
			...stats(8), blocked_requests: 2, rejected_bot_requests: 1,
			timeseries: [
				{ bucket_start: now, successful_opens: 1, blocked_requests: 1 },
				{ bucket_hour: now, successful_opens: 2, blocked_requests: 1 },
				{ bucket_start: 'invalid', successful_opens: 999, blocked_requests: 999 }
			],
			countries: [{ label: 'CA', count: 6 }],
			operating_systems: [{ label: 'Linux', count: 3 }, { label: 'linux', count: 1 }],
			browsers: [{ label: 'Firefox', count: 5 }], devices: [{ label: 'mobile', count: 7 }],
			referrers: [{ label: 'news.example', count: 2 }], attribution: [{ label: 'summer', count: 3 }]
		});
		expect(text()).toContain('3 opens · 2 blocked');
		expect(text()).toContain('80% allowed');
		expect(document.querySelector('.country-row')?.textContent).toMatch(/Canada\s*75%/);
		expect([...document.querySelectorAll('.source-row')].map(row => row.textContent?.replace(/\s/g, '')))
			.toEqual(['news.example2', 'summer3']);
		const legend = () => document.querySelector('.radar-legend')?.textContent?.replace(/\s/g, '');
		expect(legend()).toContain('Linux4100%');
		await press('Browsers');
		expect(legend()).toContain('Firefox5100%');
		await press('Devices');
		expect(legend()).toContain('Mobile7100%');
		await press('OS');
		expect(legend()).toContain('Linux4100%');
	});
});
