import type { RequestHandler } from './$types';
import { CAN_CHOOSE_BACKEND } from '@lib/api';
import { forSite } from '@lib/seo';
import llmsTxt from '@lib/docs/llms.txt?raw';

export const prerender = CAN_CHOOSE_BACKEND;

export const GET: RequestHandler = ({ url }) =>
	new Response(forSite(llmsTxt, url), {
		headers: {
			'Content-Type': 'text/plain; charset=utf-8',
			'Cache-Control': 'public, max-age=300'
		}
	});
