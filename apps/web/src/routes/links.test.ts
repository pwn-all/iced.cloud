import { flushSync, mount, unmount } from 'svelte';
import { afterEach, expect, it, vi } from 'vitest';
import LinksPage from './account/links/+page.svelte';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const refusal = (status: number, message: string) => json({ error: { code: 'X', message } }, status);
const link = { id: 'abcdefg', status: 'active', expires_at: '', remaining_seconds: 60, successful_opens: 0, max_opens: null };

let app: Record<string, unknown>;
async function open(...answers: (Response | null)[]) {
	const queue = [...answers];
	vi.stubGlobal('fetch', async () => queue.shift() ?? Promise.reject(new TypeError('Failed to fetch')));
	app = mount(LinksPage, { target: document.body });
	await settle();
}
async function settle() {
	await new Promise((resolve) => setTimeout(resolve, 5));
	flushSync();
}
const alertText = () => document.querySelector('.alert-error')?.textContent ?? '';
async function reissue() {
	[...document.querySelectorAll('button')].find((b) => b.textContent!.includes('Reissue Key'))!.click();
	await settle();
}

afterEach(async () => {
	await unmount(app);
	vi.unstubAllGlobals();
});

it('asks to sign in only when nobody is signed in', async () => {
	await open(refusal(401, 'Authentication required.'));
	expect(alertText()).toContain('sign in');
	await unmount(app);
	await open(refusal(429, 'Too many requests. Try again later.'));
	expect(alertText()).toBe('Too many requests. Try again later.');
});

it('does not keep an old error beside a new management link', async () => {
	await open(json({ csrf_token: 'c' }), json({ links: [link] }),
		refusal(429, 'Try again.'), json({ admin_url: 'https://one.example/l#abcdefg!key' }));
	await reissue();
	expect(alertText()).toBe('Try again.');
	await reissue();
	expect(document.body.textContent).toContain('abcdefg!key');
	expect(alertText()).toBe('');
});

it('says that the key may have changed when the server gives no answer', async () => {
	await open(json({ csrf_token: 'c' }), json({ links: [link] }),
		null, refusal(502, ''), json({ admin_url: 'https://one.example/l#abcdefg!key' }));
	for (let i = 0; i < 2; i++) {
		await reissue();
		expect(alertText()).toContain('management link of #abcdefg may no longer work');
	}
	await reissue();
	expect(document.body.textContent).toContain('abcdefg!key');
	expect(alertText()).toBe('');
});

it('only removes the confirmed link after an authenticated delete succeeds', async () => {
	const confirm = vi.fn().mockReturnValueOnce(false).mockReturnValue(true);
	vi.stubGlobal('confirm', confirm);
	await open(json({ csrf_token: 'my-token' }), json({ links: [
		link, { ...link, id: 'xyzABCD', successful_opens: 2, max_opens: 3 }
	] }));
	expect(document.body.textContent).toContain('Opens: 2 / 3');
	const remove = [...document.querySelectorAll('button')].filter((b) => b.textContent!.includes('Delete'))[1];
	const request = vi.fn().mockResolvedValueOnce(refusal(403, 'Not your link')).mockResolvedValueOnce(json({}));
	vi.stubGlobal('fetch', request);
	remove.click();
	expect(confirm).toHaveBeenCalledWith('Delete link #xyzABCD permanently?');
	expect(request).not.toHaveBeenCalled();
	remove.click();
	await settle();
	expect(request).toHaveBeenCalledWith('/api/v1/manage/links/xyzABCD', expect.objectContaining({
		method: 'DELETE', headers: { 'X-CSRF-Token': 'my-token' }
	}));
	expect(alertText()).toBe('Not your link');
	expect(document.body.textContent).toContain('#xyzABCD');
	remove.click();
	await settle();
	expect(alertText()).toBe('');
	expect(document.body.textContent).not.toContain('#xyzABCD');
	expect(document.body.textContent).toContain('#abcdefg');
	expect(document.body.textContent).toContain('1 total');
});
