import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { mount, tick, unmount } from 'svelte';
import { describe, expect, it, vi } from 'vitest';

vi.hoisted(() => {
	(globalThis as Record<string, unknown>).__ICED_BASE_PATH__ = '/iced.cloud';
});
import { resetApiBaseUrl, setApiBaseUrl } from './api';
import { appPath, stripBasePath } from './paths';
import AbusePage from '../routes/abuse/+page.svelte';

const src = path.resolve('src');
const sources = readdirSync(src, { recursive: true, encoding: 'utf8' })
	.filter((f) => /\.(svelte|ts)$/.test(f) && !f.endsWith('.test.ts'));

describe('deployment under a path', () => {
	it('adds and removes the prefix', () => {
		expect(appPath('/l#abcdefg')).toBe('/iced.cloud/l#abcdefg');
		expect(stripBasePath('/iced.cloud/l/')).toBe('/l');
	});

	it('has no link that leaves the prefix', () => {
		const outside = /(?:href|src)=(?:"|\{[`'"])\/|\.src = ['"`]\/|\.origin\}(?!\$\{appPath\()/;
		const found = sources.flatMap((f) => readFileSync(path.join(src, f), 'utf8').split('\n')
			.map((line, i) => `${f}:${i + 1}: ${line.trim()}`).filter((line) => outside.test(line)));
		expect(found).toEqual([]);
	});

	it('installs the web app from the prefix', () => {
		const manifest = JSON.parse(readFileSync('static/manifest.webmanifest', 'utf8'));
		const at = (url: string) => new URL(url, 'https://pages.test/iced.cloud/manifest.webmanifest').pathname;
		expect(at(manifest.start_url)).toBe('/iced.cloud/');
		expect(at(manifest.icons[0].src)).toBe('/iced.cloud/favicon.svg');
	});

	it.each([
		['its own server', '', { 'https://iced.cloud/l#abcdefg': null, 'https://my.example/f#abcdefg': null }],
		['another server', 'https://my.example', { 'https://iced.cloud/l#abcdefg': null, 'https://my.example/f#abcdefg': 'room' }],
		['iced.cloud', 'https://iced.cloud', { 'https://iced.cloud/l#abcdefg': 'link', 'https://my.example/f#abcdefg': null }]
	])('accepts only links of the server that gets the abuse report: %s', async (_name, backend, links) => {
		if (backend) setApiBaseUrl(backend);
		const app = mount(AbusePage, { target: document.body });
		const field = document.querySelector<HTMLInputElement>('input')!;
		for (const [value, type] of Object.entries({
			[`${location.origin}/iced.cloud/f#abcdefg`]: 'room',
			'/iced.cloud/l#abcdefg': 'link',
			'https://other.example/iced.cloud/l#abcdefg': null,
			...links
		})) {
			field.value = value;
			field.dispatchEvent(new Event('input', { bubbles: true }));
			await tick();
			const text = document.body.textContent!.replace(/\s+/g, ' ').toLowerCase();
			expect(text.includes('#abcdefg'), value).toBe(type !== null);
			if (type) expect(text, value).toContain(type);
		}
		await unmount(app);
		resetApiBaseUrl();
	});
});
