import type { RequestHandler } from './$types';
import llmsTxt from '@lib/docs/llms.txt?raw';

export const prerender = true;

export const GET: RequestHandler = () =>
	new Response(llmsTxt, {
		headers: {
			'Content-Type': 'text/plain; charset=utf-8',
			'Cache-Control': 'public, max-age=300'
		}
	});
