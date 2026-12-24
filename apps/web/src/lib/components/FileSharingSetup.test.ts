import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import FileSharingSetup from './FileSharingSetup.svelte';

vi.mock('$app/navigation', () => ({ goto: async () => {}, preloadCode: async () => {} }));
vi.mock('@lib/crypto/cryptoWorkerClient', () => ({
	loadAsyncCryptoEngine: async () => ({ validateManifestJson: async () => {} })
}));

let app: Record<string, unknown>;
const createRoom = vi.fn(async () => new Response('{}', { status: 503 }));

async function settle() {
	for (let i = 0; i < 3; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	await tick();
}
async function click(label: string) {
	[...document.querySelectorAll('button')]
		.find((b) => (b.ariaLabel ?? b.textContent)!.includes(label))!.click();
	await settle();
}
async function fill(label: RegExp, value: string) {
	const field = [...document.querySelectorAll('input')].find((i) => label.test(`${i.ariaLabel} ${i.placeholder}`))!;
	field.value = value;
	field.dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
}

beforeEach(async () => {
	createRoom.mockClear();
	vi.stubGlobal('fetch', createRoom);
	Element.prototype.animate ??= vi.fn(() => ({ cancel() {}, finished: Promise.resolve() })) as never;
	HTMLDialogElement.prototype.showModal ??= () => {};
	const file = new File(['data'], 'a.txt');
	app = mount(FileSharingSetup, {
		target: document.body,
		props: { onBack: () => {}, initialFiles: [{ fileId: 1, relativePath: 'a.txt', file, size: 4, mimeType: '' }] }
	});
	await fill(/Room PIN/, '48205917');
	await click('File sharing settings');
	await click('Custom STUN / TURN');
});

afterEach(async () => {
	await unmount(app);
	vi.unstubAllGlobals();
});

it('creates no room with a TURN server that every browser would refuse', async () => {
	await fill(/TURN URLs/, 'stun:own.example, turn:own.example:3478');
	for (const [label, value] of [[/TURN username/, 'me'], [/TURN credential/, 'secret']] as const) {
		await click('Freeze Room');
		expect(document.querySelector('.alert-error')?.textContent).toMatch(/TURN.*username.*credential/);
		expect(createRoom).not.toHaveBeenCalled();
		await fill(label, value);
	}
	await click('Freeze Room');
	expect(createRoom).toHaveBeenCalledOnce();
});

it('needs no login for a STUN server', async () => {
	await fill(/TURN URLs/, 'stun:own.example');
	await click('Freeze Room');
	expect(createRoom).toHaveBeenCalledOnce();
});
