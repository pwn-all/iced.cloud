import type { RequestHandler } from './$types';
import { CAN_CHOOSE_BACKEND } from '@lib/api';
import { forSite } from '@lib/seo';
import sitemapXml from '@lib/docs/sitemap.xml?raw';

export const prerender = CAN_CHOOSE_BACKEND;

export const GET: RequestHandler = ({ url }) =>
	new Response(forSite(sitemapXml, url), {
		headers: {
			'Content-Type': 'application/xml; charset=utf-8',
			'Cache-Control': 'public, max-age=3600'
		}
	});
