import type { RequestHandler } from './$types';
import robotsTxt from '$lib/docs/robots.txt?raw';

export const GET: RequestHandler = () =>
	new Response(robotsTxt, {
		headers: {
			'Content-Type': 'text/plain; charset=utf-8',
			'Cache-Control': 'public, max-age=3600'
		}
	});
