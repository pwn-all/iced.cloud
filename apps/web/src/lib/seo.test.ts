import { describe, expect, it } from 'vitest';
import llmsTxt from './docs/llms-full.txt?raw';
import sitemapXml from './docs/sitemap.xml?raw';
import { forSite, resolveRouteSeo } from './seo';

describe('SEO route metadata and AI discoverability', () => {
	const publicRoutes = ['/', '/link', '/file', '/security', '/ai', '/privacy', '/terms', '/abuse'];
	const noindexRoutes = ['/l', '/f', '/account', '/account/links', '/admin/setup', '/abc123/admin'];

	it('assigns unique titles, descriptions, canonicals, and valid JSON-LD to public routes', () => {
		const titles = new Set<string>();
		for (const route of publicRoutes) {
			const seo = resolveRouteSeo(route);
			expect(seo.robots).toBe('index, follow');
			expect(seo.canonicalUrl).toBe(`https://iced.cloud${route}`);
			expect(seo.title.length).toBeGreaterThan(10);
			expect(seo.description.length).toBeGreaterThan(40);
			expect(titles.has(seo.title)).toBe(false);
			titles.add(seo.title);

			expect(seo.jsonLd).not.toBeNull();
			const parsed = JSON.parse(seo.jsonLd!);
			expect(parsed['@context']).toBe('https://schema.org');
			expect(Array.isArray(parsed['@graph'])).toBe(true);
		}
	});

	it('names the address of the server that serves the page', () => {
		const seo = resolveRouteSeo('/link', 'https://share.example');
		expect(seo.canonicalUrl).toBe('https://share.example/link');
		expect(seo.jsonLd).toContain('https://share.example/link');
		expect(seo.jsonLd).not.toContain('https://iced.cloud');
		expect(resolveRouteSeo('/l', 'https://share.example').canonicalUrl).toBeNull();
	});

	it('writes the guides and the sitemap for the server that serves them', () => {
		for (const text of [llmsTxt, sitemapXml]) {
			expect(text).toContain('https://iced.cloud/');
			const served = forSite(text, new URL('https://share.example/llms-full.txt'));
			expect(served).toContain('https://share.example/');
			expect(served).not.toContain('https://iced.cloud');
		}
	});

	it('strictly marks ephemeral, account, and hidden admin routes as noindex without canonical or JSON-LD', () => {
		for (const route of noindexRoutes) {
			const seo = resolveRouteSeo(route);
			expect(seo.robots).toBe('noindex, nofollow');
			expect(seo.canonicalUrl).toBeNull();
			expect(seo.jsonLd).toBeNull();
		}
	});
});
