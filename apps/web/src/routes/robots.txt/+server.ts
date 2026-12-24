import type { RequestHandler } from './$types';
import { forSite } from '@lib/seo';
import robotsTxt from '@lib/docs/robots.txt?raw';

export const GET: RequestHandler = ({ url }) =>
	new Response(forSite(robotsTxt, url), {
		headers: {
			'Content-Type': 'text/plain; charset=utf-8',
			'Cache-Control': 'public, max-age=3600'
		}
	});
