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
