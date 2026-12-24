import type { RequestHandler } from './$types';
import { CAN_CHOOSE_BACKEND } from '@lib/api';
import { forSite } from '@lib/seo';
import llmsFullTxt from '@lib/docs/llms-full.txt?raw';

export const prerender = CAN_CHOOSE_BACKEND;

export const GET: RequestHandler = ({ url }) =>
	new Response(forSite(llmsFullTxt, url), {
		headers: {
			'Content-Type': 'text/plain; charset=utf-8',
			'Cache-Control': 'public, max-age=300'
		}
	});
