import { mount, unmount } from 'svelte';
import { expect, it, vi } from 'vitest';
import QrModal from './QrModal.svelte';

const encoder = vi.hoisted(() => ({ loaded: false }));
vi.mock('qrcode', () => {
	encoder.loaded = true;
	return { default: { toString: async () => '<svg/>' } };
});

it('loads the QR encoder only when the modal opens', async () => {
	HTMLDialogElement.prototype.showModal ??= () => {};
	const props = { url: 'https://iced.cloud/f#abcdefg', onClose: () => {} };
	const closed = mount(QrModal, { target: document.body, props });
	await unmount(closed);
	expect(encoder.loaded).toBe(false);
	const open = mount(QrModal, { target: document.body, props: { ...props, open: true } });
	await vi.waitFor(() => expect(document.querySelector('img')?.src).toContain('data:image/svg+xml'));
	expect(encoder.loaded).toBe(true);
	await unmount(open);
});
