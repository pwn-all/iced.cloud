import { mount, tick, unmount } from 'svelte';
import { afterEach, expect, it, vi } from 'vitest';
import QrModal from './QrModal.svelte';

const encoder = vi.hoisted(() => ({ loaded: false, encode: vi.fn(async (_url: string) => '<svg/>') }));
vi.mock('qrcode', () => {
	encoder.loaded = true;
	return { default: { toString: encoder.encode } };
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

afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

const url = 'https://iced.cloud/l#abcdefg';
const action = (label: string) => [...document.querySelectorAll('dialog button')]
	.find(b => b.textContent!.trim() === label) as HTMLButtonElement;

it('offers the correct SVG download and returns focus to the opener on close', async () => {
	const opener = document.createElement('button');
	document.body.append(opener);
	opener.focus();
	const onClose = vi.fn();
	const open = mount(QrModal, { target: document.body, props: { open: true, url, filename: 'share.svg', onClose } });
	await vi.waitFor(() => expect(action('SVG').disabled).toBe(false));
	expect(encoder.encode).toHaveBeenCalledWith(url, expect.objectContaining({ type: 'svg' }));
	const createObjectURL = vi.fn((_blob: Blob) => 'blob:share');
	const revokeObjectURL = vi.fn();
	vi.stubGlobal('URL', class extends URL {
		static createObjectURL = createObjectURL;
		static revokeObjectURL = revokeObjectURL;
	});
	const download = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
	vi.useFakeTimers();
	action('SVG').focus();
	action('SVG').click();
	expect(download.mock.instances[0]).toMatchObject({ href: 'blob:share', download: 'share.svg' });
	const [blob] = createObjectURL.mock.calls[0];
	expect(blob.type).toBe('image/svg+xml;charset=utf-8');
	expect(await blob.text()).toBe('<svg/>');
	vi.advanceTimersByTime(2000);
	expect(revokeObjectURL).toHaveBeenCalledWith('blob:share');
	expect(onClose).not.toHaveBeenCalled();
	document.querySelector('dialog')!.click();
	expect(onClose).toHaveBeenCalledOnce();
	await unmount(open);
	expect(document.activeElement).toBe(opener);
	opener.remove();
});

it('leaves a manual copy option on denial and clears feedback after a successful retry', async () => {
	const writeText = vi.fn().mockRejectedValueOnce(new Error('blocked')).mockResolvedValue(undefined);
	vi.stubGlobal('navigator', { clipboard: { writeText } });
	const open = mount(QrModal, { target: document.body, props: { open: true, url, onClose: vi.fn() } });
	await vi.waitFor(() => expect(document.querySelector('img')).toBeTruthy());
	vi.useFakeTimers();
	action('Copy link').click();
	await vi.advanceTimersByTimeAsync(0);
	expect(document.querySelector('[role=alert]')?.textContent).toContain('Copy the URL below manually');
	expect(document.querySelector('code')?.textContent).toBe(url);
	action('Copy link').click();
	await vi.advanceTimersByTimeAsync(0);
	expect(writeText).toHaveBeenLastCalledWith(url);
	expect(action('Copied')).toBeTruthy();
	expect(document.querySelector('[role=alert]')).toBeNull();
	vi.advanceTimersByTime(1800);
	await tick();
	expect(action('Copy link')).toBeTruthy();
	await unmount(open);
});

it('disables the download if encoding fails', async () => {
	encoder.encode.mockRejectedValueOnce(new Error('too large'));
	const open = mount(QrModal, { target: document.body, props: { open: true, url, onClose: vi.fn() } });
	await vi.waitFor(() => expect(document.querySelector('[role=alert]')?.textContent).toContain('Unable to generate'));
	expect(action('SVG').disabled).toBe(true);
	expect(document.querySelector('img')).toBeNull();
	await unmount(open);
});
