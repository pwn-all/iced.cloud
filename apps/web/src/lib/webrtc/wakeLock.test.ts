import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ScreenWakeLockController } from './wakeLock';

let controller: ScreenWakeLockController;
const changed = vi.fn();
const play = vi.fn<() => Promise<void>>();

function sentinel() {
	return Object.assign(new EventTarget(), { release: vi.fn(async () => {}), released: false });
}

beforeEach(() => {
	changed.mockClear();
	play.mockReset().mockResolvedValue(undefined);
	vi.spyOn(HTMLMediaElement.prototype, 'play').mockImplementation(play);
	vi.spyOn(HTMLMediaElement.prototype, 'pause').mockImplementation(() => {});
	vi.spyOn(HTMLMediaElement.prototype, 'load').mockImplementation(() => {});
	vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
	controller = new ScreenWakeLockController(changed);
});
afterEach(() => {
	controller.destroy();
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

it('holds one web lock while transferring and retries denied screen access on a gesture', async () => {
	const lock = sentinel();
	const request = vi.fn().mockRejectedValueOnce(new Error('blocked')).mockResolvedValue(lock);
	const released = vi.fn();
	const webRequest = vi.fn((_name: string, hold: () => Promise<void>) => hold().then(released));
	vi.stubGlobal('navigator', { wakeLock: { request }, locks: { request: webRequest } });
	play.mockRejectedValueOnce(new Error('autoplay blocked'));
	await controller.setActive(true);
	expect(controller.getState()).toBe('denied');
	expect(released).not.toHaveBeenCalled();
	document.dispatchEvent(new Event('pointerdown'));
	await vi.waitFor(() => expect(controller.getState()).toBe('active'));
	expect(request).toHaveBeenLastCalledWith('screen');
	await controller.setActive(true);
	expect(webRequest).toHaveBeenCalledOnce();
	expect(request).toHaveBeenCalledTimes(2);
	await controller.setActive(false);
	expect(lock.release).toHaveBeenCalledOnce();
	expect(released).toHaveBeenCalledOnce();
	expect(changed.mock.calls.flat()).toEqual(['denied', 'active', 'idle']);
});

it('defers screen requests in the background and uses muted video after OS release', async () => {
	const lock = sentinel();
	const request = vi.fn().mockResolvedValue(lock);
	vi.stubGlobal('navigator', { wakeLock: { request } });
	vi.spyOn(document, 'visibilityState', 'get').mockReturnValueOnce('hidden');
	await controller.setActive(true);
	expect(request).not.toHaveBeenCalled();
	document.dispatchEvent(new Event('visibilitychange'));
	await vi.waitFor(() => expect(controller.getState()).toBe('active'));
	expect(play).not.toHaveBeenCalled();
	lock.dispatchEvent(new Event('release'));
	await Promise.resolve();
	expect(play).toHaveBeenCalledOnce();
	const video = document.querySelector('video')!;
	expect(video.src).toMatch(/\/keepawake.mp4$/);
	expect(video).toMatchObject({ muted: true, loop: true, playsInline: true });
	await controller.setActive(false);
	expect(video.isConnected).toBe(false);
	expect(video.hasAttribute('src')).toBe(false);
	expect(lock.release).not.toHaveBeenCalled();
});

it('keeps video running on touch Macs even with native support', async () => {
	const lock = sentinel();
	const request = vi.fn().mockResolvedValue(lock);
	vi.stubGlobal('navigator', { platform: 'MacIntel', maxTouchPoints: 5, wakeLock: { request } });
	await controller.setActive(true);
	expect(play).toHaveBeenCalledBefore(request);
	lock.dispatchEvent(new Event('release'));
	expect(controller.getState()).toBe('active');
	expect(play).toHaveBeenCalledOnce();
	controller.destroy();
	document.dispatchEvent(new Event('keydown'));
	expect(request).toHaveBeenCalledOnce();
	expect(document.querySelector('video')).toBeNull();
});

it('releases a screen lock granted after the transfer ended', async () => {
	const lock = sentinel();
	const pending = Promise.withResolvers<typeof lock>();
	vi.stubGlobal('navigator', { wakeLock: { request: () => pending.promise } });
	const acquiring = controller.setActive(true);
	await controller.setActive(false);
	pending.resolve(lock);
	await acquiring;
	expect(lock.release).toHaveBeenCalledOnce();
	expect(controller.getState()).toBe('idle');
	expect(changed).not.toHaveBeenCalled();
});

it('reports unsupported without native or video access and cleans up interrupted playback', async () => {
	vi.stubGlobal('navigator', {});
	play.mockRejectedValueOnce(new Error('unavailable'));
	await controller.setActive(true);
	expect(controller.getState()).toBe('unsupported');
	const pending = Promise.withResolvers<void>();
	play.mockReturnValueOnce(pending.promise);
	const retry = controller.setActive(true);
	controller.destroy();
	pending.resolve();
	await retry;
	expect(changed.mock.calls.flat()).toEqual(['unsupported', 'idle']);
	expect(document.querySelector('video')).toBeNull();
});
