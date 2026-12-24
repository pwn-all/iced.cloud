import type { RequestHandler } from './$types';
import llmsFullTxt from '@lib/docs/llms-full.txt?raw';

export const prerender = true;

export const GET: RequestHandler = () =>
	new Response(llmsFullTxt, {
		headers: {
			'Content-Type': 'text/plain; charset=utf-8',
			'Cache-Control': 'public, max-age=300'
		}
	});
