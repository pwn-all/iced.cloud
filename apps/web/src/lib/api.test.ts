import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const KEY = 'iced_api_base_url';

beforeEach(() => {
	vi.resetModules();
	window.localStorage.clear();
});
afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

describe('selected backend', () => {
	it('does not follow a choice made in another tab', async () => {
		window.localStorage.setItem(KEY, 'https://one.example');
		const api = await import('./api');
		expect(api.resolveApiUrl('/x')).toBe('https://one.example/x');
		window.localStorage.setItem(KEY, 'https://two.example');
		expect(api.resolveApiUrl('/x')).toBe('https://one.example/x');
		expect(api.resolveSignalingWsUrl()).toBe('wss://one.example/api/v1/signaling');
	});

	it('takes effect in this tab even when the browser blocks storage', async () => {
		vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
			throw new DOMException('Blocked', 'SecurityError');
		});
		const api = await import('./api');
		expect(api.setApiBaseUrl('https://two.example')).toBe('https://two.example');
		expect(api.getApiBaseUrl()).toBe('https://two.example');
		expect(api.resetApiBaseUrl()).toBe('');
		expect(api.getApiBaseUrl()).toBe('');
	});

	it('sends a bound request to its own backend', async () => {
		const fetch = vi.fn(async () => new Response('{}'));
		vi.stubGlobal('fetch', fetch);
		const api = await import('./api');
		api.setApiBaseUrl('https://two.example');
		await api.apiRequest('/x', { base: 'https://one.example' });
		await api.apiRequest('/x', { base: '' });
		await api.apiRequest('/x');
		expect(fetch.mock.calls.map(([url]: unknown[]) => url))
			.toEqual(['https://one.example/x', '/x', 'https://two.example/x']);
		expect(api.resolveSignalingWsUrl('https://one.example')).toBe('wss://one.example/api/v1/signaling');
	});

	it('refuses an address that the content policy of the page would block', async () => {
		const api = await import('./api');
		expect(api.setApiBaseUrl('http://localhost:8080')).toBe('http://localhost:8080');
		expect(() => api.setApiBaseUrl('http://[::1]:8080')).toThrow();
		expect(api.getApiBaseUrl()).toBe('http://localhost:8080');
	});
});

it('sends JSON and CSRF credentials and exposes structured errors', async () => {
	const { apiRequest } = await import('./api');
	const error = { code: 'LIMIT', message: 'Too many requests', details: { retry: 30 } };
	const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ error }), { status: 429 }));
	vi.stubGlobal('fetch', fetch);
	const signal = new AbortController().signal;
	await expect(apiRequest('/links', { method: 'POST', csrfToken: 'token', body: { ttl: 30 }, signal }))
		.rejects.toMatchObject({ name: 'ApiClientError', status: 429, ...error });
	expect(fetch).toHaveBeenCalledWith('/links', {
		method: 'POST', signal, credentials: 'include', body: '{"ttl":30}',
		headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': 'token' }
	});
});

it('reports proxy failures by status and accepts empty success responses', async () => {
	const { apiRequest } = await import('./api');
	vi.stubGlobal('fetch', vi.fn()
		.mockResolvedValueOnce(new Response('<html>offline</html>', { status: 503 }))
		.mockResolvedValueOnce(new Response(null, { status: 204 })));
	await expect(apiRequest('/x')).rejects.toMatchObject({
		code: 'INTERNAL_ERROR', message: 'Request failed (503)', status: 503
	});
	await expect(apiRequest('/x')).resolves.toBeNull();
});

it('discards invalid storage and saves only the origin until cleared', async () => {
	localStorage.setItem(KEY, 'not a URL');
	const api = await import('./api');
	expect(api.getApiBaseUrl()).toBe('');
	expect(api.normalizeApiBaseUrl('https://user:pass@example.org')).toBeNull();
	api.setApiBaseUrl(' http://127.0.0.1:8080/path?q=1 ');
	expect(localStorage.getItem(KEY)).toBe('http://127.0.0.1:8080');
	expect(api.resolveSignalingWsUrl()).toBe('ws://127.0.0.1:8080/api/v1/signaling');
	expect(api.resolveApiUrl('https://example.org/a')).toBe('https://example.org/a');
	api.setApiBaseUrl(' ');
	expect(localStorage.getItem(KEY)).toBeNull();
	expect(api.resolveSignalingWsUrl()).toBe(`ws://${location.host}/api/v1/signaling`);
});

it('formats binary sizes, elapsed time and country codes at display boundaries', async () => {
	const { formatBytes, formatDuration, countryFlagEmoji } = await import('./api');
	expect([0, 1023, 1536, 2 ** 50].map(formatBytes)).toEqual(['0 B', '1023 B', '1.5 KiB', '1024.0 TiB']);
	expect([-1, 59.9, 60, 3661].map(formatDuration)).toEqual(['0s', '59s', '1m 0s', '1h 1m']);
	expect(['ca', 'CAN'].map(countryFlagEmoji)).toEqual(['🇨🇦', '🌐']);
});
