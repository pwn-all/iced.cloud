// Browser Screen Wake Lock controller to keep mobile/desktop screens awake during active transfers.
// Layer 1: Native Screen Wake Lock API (Chrome, Firefox 126+, Safari 16.4+).
// Layer 2: Same-origin silent 16x16 H.264 looping video (`/keepawake.mp4`, strict CSP `default-src 'self'`)
//          for iOS Safari & iOS Chrome/Firefox (WKWebView) where Wake Lock API is unsupported, ignored,
//          or silently drops during long backgrounded WebRTC transfers.

import { appPath } from '@lib/paths';

export type WakeLockState = 'idle' | 'active' | 'unsupported' | 'denied';

interface WakeLockSentinelLike {
	released: boolean;
	release(): Promise<void>;
	addEventListener(type: 'release', listener: () => void): void;
	removeEventListener(type: 'release', listener: () => void): void;
}

interface NavigatorWithWakeLock {
	wakeLock?: {
		request(type: 'screen'): Promise<WakeLockSentinelLike>;
	};
	locks?: {
		request(name: string, callback: () => Promise<void>): Promise<void>;
	};
}

export function isIosDevice(): boolean {
	if (typeof navigator === 'undefined') return false;
	const ua = navigator.userAgent || '';
	if (/iphone|ipad|ipod|crios|fxios/i.test(ua)) return true;
	// iPadOS 13+ reports MacIntel with touch points
	return navigator.platform === 'MacIntel' && (navigator.maxTouchPoints ?? 0) > 1;
}

export class ScreenWakeLockController {
	private wanted = false;
	private sentinel: WakeLockSentinelLike | null = null;
	private fallbackVideo: HTMLVideoElement | null = null;
	private fallbackActive = false;
	private webLockRelease: (() => void) | null = null;
	private webLockName = `iced-transfer-${Math.random().toString(36).slice(2, 10)}`;
	private state: WakeLockState = 'idle';
	private acquiring = false;
	private destroyed = false;
	private onChange?: (state: WakeLockState) => void;

	constructor(onChange?: (state: WakeLockState) => void) {
		this.onChange = onChange;
		if (typeof document !== 'undefined') {
			document.addEventListener('visibilitychange', this.handleVisibilityChange);
			// Safari iOS & WKWebView require user gesture if an earlier acquire was blocked or released
			document.addEventListener('pointerdown', this.handleUserGesture, { passive: true });
			document.addEventListener('keydown', this.handleUserGesture, { passive: true });
		}
	}

	getState(): WakeLockState {
		return this.state;
	}

	private setState(next: WakeLockState): void {
		if (this.state !== next) {
			this.state = next;
			this.onChange?.(next);
		}
	}

	private handleVisibilityChange = (): void => {
		if (this.destroyed) return;
		if (document.visibilityState === 'visible' && this.wanted) {
			if (!this.sentinel || (isIosDevice() && !this.fallbackActive)) {
				void this.acquire();
			}
		}
	};

	private handleUserGesture = (): void => {
		if (this.destroyed) return;
		if (this.wanted && !this.acquiring && (!this.sentinel || (isIosDevice() && !this.fallbackActive))) {
			void this.acquire();
		}
	};

	private handleSentinelRelease = (): void => {
		if (this.sentinel) {
			this.sentinel.removeEventListener('release', this.handleSentinelRelease);
			this.sentinel = null;
		}
		if (!this.wanted) {
			this.setState('idle');
		} else if (this.fallbackActive) {
			this.setState('active');
		} else if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
			// OS released lock while still visible — engage silent video fallback if possible
			void this.startVideoFallback().then((ok) => {
				if (this.wanted && !this.sentinel) {
					this.setState(ok ? 'active' : 'denied');
				}
			});
		}
	};

	private async startVideoFallback(): Promise<boolean> {
		if (this.destroyed || !this.wanted) return false;
		if (typeof document === 'undefined' || !document.body) return false;
		try {
			if (!this.fallbackVideo) {
				const v = document.createElement('video');
				v.src = appPath('/keepawake.mp4');
				v.muted = true;
				v.defaultMuted = true;
				v.loop = true;
				v.playsInline = true;
				v.preload = 'auto';
				v.setAttribute('muted', '');
				v.setAttribute('playsinline', '');
				v.setAttribute('webkit-playsinline', '');
				v.setAttribute('aria-hidden', 'true');
				v.setAttribute('tabindex', '-1');
				v.setAttribute('disablepictureinpicture', '');
				v.setAttribute('disableremoteplayback', '');
				// Must remain >=1px and non-zero opacity so iOS Safari / WKWebView does not pause playback
				v.style.cssText =
					'position:fixed;bottom:0;right:0;width:1px;height:1px;opacity:0.01;pointer-events:none;z-index:-1;';
				document.body.appendChild(v);
				this.fallbackVideo = v;
			}
			if (typeof this.fallbackVideo.play !== 'function') {
				return false;
			}
			const playPromise = this.fallbackVideo.play();
			if (playPromise && typeof playPromise.then === 'function') {
				await playPromise;
			}
			if (this.destroyed || !this.wanted) {
				this.stopVideoFallback();
				return false;
			}
			this.fallbackActive = true;
			return true;
		} catch {
			this.fallbackActive = false;
			return false;
		}
	}

	private stopVideoFallback(): void {
		this.fallbackActive = false;
		const v = this.fallbackVideo;
		this.fallbackVideo = null;
		if (v) {
			try {
				v.pause();
				v.removeAttribute('src');
				v.load();
			} catch {
				// Ignore cleanup errors
			}
			try {
				v.remove();
			} catch {
				// Ignore DOM removal errors
			}
		}
	}

	private async acquire(): Promise<void> {
		if (this.destroyed || !this.wanted || this.acquiring) return;
		if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
			return;
		}
		this.acquiring = true;
		try {
			// On iOS (Safari + Chrome/Firefox WKWebView), ALWAYS start the same-origin silent video
			// synchronously within the user gesture alongside Wake Lock API because WKWebView ignores
			// or lacks navigator.wakeLock and iOS Safari can silently drop it during long transfers.
			const ios = isIosDevice();
			let videoStarted = this.fallbackActive;
			if (ios && !videoStarted) {
				videoStarted = await this.startVideoFallback();
			}

			let nativeOk = Boolean(this.sentinel);
			const wl =
				typeof navigator !== 'undefined'
					? (navigator as unknown as NavigatorWithWakeLock).wakeLock
					: undefined;

			if (!nativeOk && wl && typeof wl.request === 'function') {
				try {
					const lock = await wl.request('screen');
					if (this.destroyed || !this.wanted) {
						await lock.release().catch(() => {});
						this.stopVideoFallback();
						return;
					}
					this.sentinel = lock;
					lock.addEventListener('release', this.handleSentinelRelease);
					nativeOk = true;
				} catch {
					nativeOk = false;
				}
			}

			// Non-iOS fallback if native Wake Lock is unsupported or denied
			if (!nativeOk && !videoStarted) {
				videoStarted = await this.startVideoFallback();
			}

			if (this.destroyed || !this.wanted) {
				await this.release();
				return;
			}

			if (nativeOk || videoStarted) {
				this.setState('active');
			} else if (!wl || typeof wl.request !== 'function') {
				this.setState('unsupported');
			} else {
				this.setState('denied');
			}
		} finally {
			this.acquiring = false;
		}
	}

	private acquireWebLock(): void {
		if (this.webLockRelease || this.destroyed || !this.wanted) return;
		const locks =
			typeof navigator !== 'undefined'
				? (navigator as unknown as NavigatorWithWakeLock).locks
				: undefined;
		if (!locks || typeof locks.request !== 'function') return;
		try {
			void locks
				.request(
					this.webLockName,
					() =>
						new Promise<void>((resolve) => {
							if (this.destroyed || !this.wanted) {
								resolve();
								return;
							}
							this.webLockRelease = resolve;
						})
				)
				.catch(() => {
					this.webLockRelease = null;
				});
		} catch {
			// Web Locks unavailable in strict contexts
		}
	}

	private releaseWebLock(): void {
		const release = this.webLockRelease;
		this.webLockRelease = null;
		if (release) {
			try {
				release();
			} catch {
				// ignore
			}
		}
	}

	async setActive(active: boolean): Promise<void> {
		if (this.destroyed) return;
		this.wanted = active;
		if (active) {
			// Hold a per-tab Web Lock immediately so Chromium/Brave/Safari do not freeze or aggressively throttle the tab
			this.acquireWebLock();
			await this.acquire();
		} else {
			await this.release();
		}
	}

	async release(): Promise<void> {
		this.releaseWebLock();
		this.stopVideoFallback();
		const lock = this.sentinel;
		this.sentinel = null;
		if (lock) {
			lock.removeEventListener('release', this.handleSentinelRelease);
			try {
				await lock.release();
			} catch {
				// Ignore already-released sentinel errors
			}
		}
		this.setState('idle');
	}

	destroy(): void {
		this.destroyed = true;
		this.wanted = false;
		this.releaseWebLock();
		if (typeof document !== 'undefined') {
			document.removeEventListener('visibilitychange', this.handleVisibilityChange);
			document.removeEventListener('pointerdown', this.handleUserGesture);
			document.removeEventListener('keydown', this.handleUserGesture);
		}
		void this.release();
	}
}
