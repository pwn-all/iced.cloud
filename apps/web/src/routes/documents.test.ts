import type { RequestHandler } from '@sveltejs/kit';
import { expect, it } from 'vitest';
import { GET as robots } from './robots.txt/+server';
import { GET as sitemap } from './sitemap.xml/+server';
import { GET as summary } from './llms.txt/+server';
import { GET as manual } from './llms-full.txt/+server';

const origin = 'https://mirror.test:8443';
async function read(get: RequestHandler, age: number, type = 'text/plain') {
	const response = await get({ url: new URL(origin) } as Parameters<RequestHandler>[0]);
	expect(response.status).toBe(200);
	expect(response.headers.get('Content-Type')).toBe(`${type}; charset=utf-8`);
	expect(response.headers.get('Cache-Control')).toBe(`public, max-age=${age}`);
	const text = await response.text();
	expect(text).not.toContain('https://iced.cloud');
	return text;
}

it('directs crawlers to the local sitemap and keeps private resources out of it', async () => {
	const rules = (await read(robots, 3600)).split('\n');
	expect(rules).toContain('Sitemap: ' + origin + '/sitemap.xml');
	for (const path of ['/admin/', '/account', '/api/', '/l', '/f']) {
		expect(rules).toContain('Disallow: ' + path);
	}
	const xml = new DOMParser().parseFromString(await read(sitemap, 3600, 'application/xml'), 'application/xml');
	const locations = [...xml.querySelectorAll('urlset > url > loc')].map((loc) => loc.textContent);
	const pages = ['/', '/file', '/link', '/security', '/ai', '/terms', '/privacy', '/abuse'];
	expect(locations.sort()).toEqual(pages.map((path) => origin + path).sort());
	for (const path of pages) expect(rules).toContain('Allow: ' + path);
});

it('points agents from the short guide to the local manual and API', async () => {
	expect(await read(summary, 300)).toContain('(' + origin + '/llms-full.txt)');
	const guide = await read(manual, 300);
	expect(guide).toContain('API Prefix: `' + origin + '/api/v1`');
	expect(guide).toContain('GET ' + origin + '/readyz');
});
