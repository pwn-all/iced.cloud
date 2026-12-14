<script lang="ts">
	import { fade } from 'svelte/transition';
	import { afterNavigate, pushState } from '$app/navigation';
	import { appPath, stripBasePath } from '@lib/paths';
	import FreezeSelector from './FreezeSelector.svelte';
	import LinkShortenerFlow from './LinkShortenerFlow.svelte';
	import FileSharingSetup from './FileSharingSetup.svelte';
	import { collectDroppedFiles, type SelectedFileItem } from '@lib/webrtc/transferEngine';
	import { t } from '@lib/i18n';

	export let initialMode: 'idle' | 'files' | 'links' = 'idle';

	let mode: 'idle' | 'files' | 'links' = initialMode;
	let preloadedFiles: SelectedFileItem[] = [];
	let pageDragOver = false;
	let sessionKey = 0;

	// Direct GPU-composited DOM refs (ZERO inherited CSS vars, ZERO filter:blur, ZERO Svelte diffing per frame!)
	let identityEl: HTMLDivElement | null = null;
	let selectorDockEl: HTMLDivElement | null = null;
	let linksLayerEl: HTMLDivElement | null = null;
	let filesLayerEl: HTMLDivElement | null = null;

	let linksFlowRef: LinkShortenerFlow | null = null;
	let filesFlowRef: FileSharingSetup | null = null;

	function resetLayerStyles() {
		if (identityEl) {
			identityEl.style.opacity = '1';
			identityEl.style.transform = 'translate3d(0, 0, 0) scale(1)';
		}
		if (selectorDockEl) {
			selectorDockEl.style.opacity = '1';
			selectorDockEl.style.transform = 'translate3d(0, 0, 0)';
		}
		if (linksLayerEl) {
			linksLayerEl.style.opacity = '0';
			linksLayerEl.style.visibility = 'hidden';
			linksLayerEl.style.transform = 'translate3d(32px, 0, 0) scale(0.95)';
		}
		if (filesLayerEl) {
			filesLayerEl.style.opacity = '0';
			filesLayerEl.style.visibility = 'hidden';
			filesLayerEl.style.transform = 'translate3d(-32px, 0, 0) scale(0.95)';
		}
	}

	function clearActiveLayerInline(el: HTMLDivElement | null) {
		if (!el) return;
		el.style.opacity = '';
		el.style.visibility = '';
		el.style.transform = '';
	}

	function handleDragProgress(p: number, committed: 'files' | 'links' | null) {
		if (mode !== 'idle') return;

		const absP = Math.abs(p);
		const step = (x: number) => {
			const c = Math.min(1, Math.max(0, x));
			return c * c * (3 - 2 * c);
		};

		// 1. Idle hero clears out early (0.04 -> 0.38)
		const heroOut = step((absP - 0.04) / 0.34);
		if (identityEl) {
			identityEl.style.opacity = (1 - heroOut).toFixed(3);
			identityEl.style.transform = `translate3d(0, ${(-heroOut * 16).toFixed(1)}px, 0) scale(${(1 - heroOut * 0.05).toFixed(4)})`;
		}

		// 2. Target service emerges smoothly (0.24 -> 0.92), GPU-only transform+opacity
		const serviceT = step((absP - 0.24) / 0.68);
		const linksT = p > 0 ? serviceT : 0;
		const filesT = p < 0 ? serviceT : 0;

		// 3. Selector fades completely to 0 by the time target service reaches 40% visibility
		const selectorOut = committed ? step((absP - 0.08) / 0.28) : step((absP - 0.1) / 0.4);
		const serviceFadeCap = Math.max(0, 1 - step(serviceT / 0.4));
		if (selectorDockEl) {
			const op = Math.min(Math.max(0, 1 - selectorOut), serviceFadeCap);
			selectorDockEl.style.opacity = op.toFixed(3);
			selectorDockEl.style.transform = `translate3d(0, ${(selectorOut * 14).toFixed(1)}px, 0)`;
		}

		if (linksLayerEl) {
			if (linksT > 0.004) {
				linksLayerEl.style.visibility = 'visible';
				linksLayerEl.style.opacity = linksT.toFixed(3);
				linksLayerEl.style.transform = `translate3d(${((1 - linksT) * 32).toFixed(1)}px, 0, 0) scale(${(0.95 + linksT * 0.05).toFixed(4)})`;
			} else {
				linksLayerEl.style.visibility = 'hidden';
				linksLayerEl.style.opacity = '0';
			}
		}

		if (filesLayerEl) {
			if (filesT > 0.004) {
				filesLayerEl.style.visibility = 'visible';
				filesLayerEl.style.opacity = filesT.toFixed(3);
				filesLayerEl.style.transform = `translate3d(${(-(1 - filesT) * 32).toFixed(1)}px, 0, 0) scale(${(0.95 + filesT * 0.05).toFixed(4)})`;
			} else {
				filesLayerEl.style.visibility = 'hidden';
				filesLayerEl.style.opacity = '0';
			}
		}
	}

	function selectMode(chosen: 'files' | 'links', syncUrl = true) {
		mode = chosen;
		if (chosen === 'links') clearActiveLayerInline(linksLayerEl);
		if (chosen === 'files') clearActiveLayerInline(filesLayerEl);
		if (syncUrl && typeof window !== 'undefined') {
			const targetPath = appPath(chosen === 'files' ? '/file' : '/link');
			if (window.location.pathname !== targetPath) {
				try {
					pushState(targetPath, { icedMode: chosen });
				} catch {
					window.history.pushState({ icedMode: chosen }, '', targetPath);
				}
			}
		}
	}

	function resetToIdle(syncUrl = true) {
		mode = 'idle';
		preloadedFiles = [];
		sessionKey += 1;
		queueMicrotask(resetLayerStyles);
		const homePath = appPath('/');
		if (syncUrl && typeof window !== 'undefined' && stripBasePath(window.location.pathname) !== '/') {
			try {
				pushState(homePath, { icedMode: 'idle' });
			} catch {
				window.history.pushState({ icedMode: 'idle' }, '', homePath);
			}
		}
	}

	function syncFromPathname(pathname: string) {
		const normalized = stripBasePath(pathname);
		if (normalized === '/file') {
			if (mode !== 'files') selectMode('files', false);
		} else if (normalized === '/link') {
			if (mode !== 'links') selectMode('links', false);
		} else if (normalized === '/') {
			if (mode !== 'idle') resetToIdle(false);
		}
	}

	afterNavigate(({ to }) => {
		if (to?.url.pathname) {
			syncFromPathname(to.url.pathname);
		}
	});

	function handlePopstate() {
		if (typeof window !== 'undefined') {
			syncFromPathname(window.location.pathname);
		}
	}

	function handleWindowKeydown(e: KeyboardEvent) {
		if (e.key !== 'Escape' || e.defaultPrevented || mode === 'idle') return;
		if (typeof document !== 'undefined' && document.querySelector('dialog[open]')) return;
		if (mode === 'files' && filesFlowRef) {
			e.preventDefault();
			filesFlowRef.handleEscape();
		} else if (mode === 'links' && linksFlowRef) {
			e.preventDefault();
			linksFlowRef.handleEscape();
		}
	}

	async function handlePageDrop(e: DragEvent) {
		e.preventDefault();
		pageDragOver = false;
		if (mode === 'idle' && e.dataTransfer && e.dataTransfer.items.length > 0) {
			const items = await collectDroppedFiles(e.dataTransfer);
			if (items.length > 0) {
				preloadedFiles = items;
				selectMode('files');
			}
		}
	}
</script>

<svelte:window
	on:keydown={handleWindowKeydown}
	on:popstate={handlePopstate}
	on:dragover|preventDefault={() => {
		if (mode === 'idle') pageDragOver = true;
	}}
	on:dragleave={(e) => {
		if (e.relatedTarget === null) pageDragOver = false;
	}}
	on:drop={handlePageDrop}
/>

{#if pageDragOver && mode === 'idle'}
	<div class="drop-veil" aria-hidden="true" transition:fade={{ duration: 150 }}>
		<span>Drop files or folders to start encrypted File Sharing</span>
	</div>
{/if}

<!-- Zero-lag GPU-composited stage: pre-mounted lightweight layers, direct transform+opacity, zero blur -->
<div class="stage-grid">
	{#key sessionKey}
		{#if mode === 'idle' || mode === 'links'}
			<div
				bind:this={linksLayerEl}
				class="stage-layer service-layer links-layer"
				class:active-mode={mode === 'links'}
				aria-hidden={mode !== 'links'}
				inert={mode !== 'links'}
			>
				<LinkShortenerFlow bind:this={linksFlowRef} onBack={() => resetToIdle(true)} />
			</div>
		{/if}

		{#if mode === 'idle' || mode === 'files'}
			<div
				bind:this={filesLayerEl}
				class="stage-layer service-layer files-layer"
				class:active-mode={mode === 'files'}
				aria-hidden={mode !== 'files'}
				inert={mode !== 'files'}
			>
				<FileSharingSetup
					bind:this={filesFlowRef}
					initialFiles={preloadedFiles}
					onBack={() => resetToIdle(true)}
				/>
			</div>
		{/if}
	{/key}

	{#if mode === 'idle'}
		<div class="stage-layer idle-stage">
			<div class="identity" bind:this={identityEl}>
				<h1 aria-label="iced.cloud">
					<span class="brand-emoji" aria-hidden="true">🧊</span><span class="brand-grad">.cloud</span>
				</h1>
				<p class="tagline">{t('tagline')}</p>
			</div>

			<div class="selector-dock" bind:this={selectorDockEl}>
				<FreezeSelector onSelect={(m) => selectMode(m, true)} onProgress={handleDragProgress} />
			</div>
		</div>
	{/if}
</div>

<style>
	.stage-grid {
		position: relative;
		width: 100%;
		min-height: 460px;
		display: grid;
		place-items: center;
	}

	.stage-layer {
		grid-area: 1 / 1;
		width: 100%;
		display: flex;
		flex-direction: column;
		align-items: center;
	}

	.idle-stage {
		position: relative;
		z-index: 10;
		gap: 2.5rem;
		pointer-events: none;
	}

	.identity {
		text-align: center;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.6rem;
		will-change: transform, opacity;
		contain: layout style;
	}

	.selector-dock {
		width: 100%;
		pointer-events: auto;
		will-change: transform, opacity;
		contain: layout style;
	}

	.service-layer {
		position: relative;
		z-index: 4;
		justify-content: center;
		pointer-events: none;
		will-change: transform, opacity;
		contain: layout style;
	}

	.service-layer:not(.active-mode) {
		position: absolute;
		inset: 0;
		display: flex;
		align-items: center;
		justify-content: center;
		visibility: hidden;
		opacity: 0;
	}

	.service-layer.active-mode {
		z-index: 12;
		visibility: visible !important;
		opacity: 1 !important;
		transform: none !important;
		will-change: auto;
		contain: none;
		pointer-events: auto;
	}

	h1 {
		display: inline-flex;
		align-items: baseline;
		justify-content: center;
		gap: 0.08em;
		font-size: clamp(2.35rem, 4.8vw, 3.2rem);
		font-weight: 600;
		letter-spacing: -0.045em;
		line-height: 1.06;
	}

	.brand-emoji {
		font-size: 0.92em;
		line-height: 1;
	}

	.brand-grad {
		background: linear-gradient(180deg, var(--md-on-surface) 30%, var(--md-primary));
		-webkit-background-clip: text;
		background-clip: text;
		color: transparent;
	}

	.tagline {
		font-size: 0.78rem;
		font-weight: 500;
		text-transform: uppercase;
		color: var(--md-on-surface-variant);
		letter-spacing: 0.24em;
	}

	.drop-veil {
		position: fixed;
		inset: 16px;
		z-index: 50;
		border: 2px dashed var(--md-primary-bright);
		border-radius: 24px;
		background: color-mix(in srgb, var(--md-bg) 92%, transparent);
		backdrop-filter: blur(8px);
		display: grid;
		place-items: center;
		color: var(--md-on-surface);
		font-size: 1.08rem;
		font-weight: 600;
		padding: 1.5rem;
		text-align: center;
		pointer-events: none;
	}
</style>
