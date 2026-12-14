<script lang="ts">
	import { onDestroy } from 'svelte';
	import SnowflakeIcon from './SnowflakeIcon.svelte';
	import MaterialIcons from './MaterialIcons.svelte';
	import { t } from '@lib/i18n';

	export let onSelect: (mode: 'files' | 'links') => void;
	export let onProgress: (p: number, committed: 'files' | 'links' | null) => void = () => {};

	const ACTIVATION_THRESHOLD = 0.75;

	let trackEl: HTMLDivElement | null = null;
	let handleEl: HTMLButtonElement | null = null;
	let leftPillEl: HTMLButtonElement | null = null;
	let rightPillEl: HTMLButtonElement | null = null;
	let auraLeftEl: HTMLDivElement | null = null;
	let auraRightEl: HTMLDivElement | null = null;

	let dragging = false;
	let activePointerId: number | null = null;
	let committedMode: 'files' | 'links' | null = null;
	let hasNotifiedSelect = false;
	let leftActive = false;
	let rightActive = false;
	let ariaValue = 0;

	// Spring-interpolated physics state (60/120fps GPU-only, zero DOM/layout thrash)
	let currentP = 0;
	let targetP = 0;
	let velocity = 0;
	let trackCenterX = 0;
	let maxTravelPx = 150;
	let rafId = 0;
	let lastTs = 0;

	function isReducedMotion(): boolean {
		return (
			typeof window !== 'undefined' &&
			window.matchMedia('(prefers-reduced-motion: reduce)').matches
		);
	}

	function measureTrack(): void {
		if (!trackEl) return;
		const rect = trackEl.getBoundingClientRect();
		trackCenterX = rect.left + rect.width / 2;
		maxTravelPx = Math.max(72, Math.min(182, rect.width / 2 - 86));
	}

	function renderVisuals(p: number): void {
		const absP = Math.abs(p);

		if (handleEl) {
			const dx = p * maxTravelPx;
			const rot = p * 54;
			const scale = dragging ? 1.05 : 1;
			handleEl.style.transform = `translate3d(${dx.toFixed(2)}px, 0, 0) rotate(${rot.toFixed(1)}deg) scale(${scale})`;
		}

		// Subtle directional frost aura inside the pill (no rail/line!)
		if (auraLeftEl) {
			const ratio = p < 0 ? Math.min(1, absP) : 0;
			auraLeftEl.style.opacity = (ratio * 0.75).toFixed(3);
		}
		if (auraRightEl) {
			const ratio = p > 0 ? Math.min(1, absP) : 0;
			auraRightEl.style.opacity = (ratio * 0.75).toFixed(3);
		}

		// Continuous smooth opacity dimming of opposite side during drag
		if (leftPillEl && rightPillEl && !committedMode) {
			const leftFade = p > 0.08 ? Math.max(0.22, 1 - (p - 0.08) * 0.9) : 1;
			const rightFade = p < -0.08 ? Math.max(0.22, 1 - (-p - 0.08) * 0.9) : 1;
			leftPillEl.style.opacity = leftFade.toFixed(3);
			rightPillEl.style.opacity = rightFade.toFixed(3);
		}

		onProgress(p, committedMode);
	}

	function stepAnimation(ts: number): void {
		rafId = 0;
		const dt = lastTs ? Math.min(0.032, (ts - lastTs) / 1000) : 0.016;
		lastTs = ts;

		if (isReducedMotion()) {
			currentP = targetP;
			velocity = 0;
		} else if (dragging) {
			// Tight, silky exponential smoothing while dragging (responsive yet butter-smooth)
			const alpha = 1 - Math.exp(-34 * dt);
			currentP += (targetP - currentP) * alpha;
			velocity = 0;
		} else {
			// Critically-damped spring on release/snap (natural deceleration, no bounce)
			const stiffness = committedMode ? 310 : 260;
			const damping = committedMode ? 34 : 30;
			const force = (targetP - currentP) * stiffness;
			velocity += (force - velocity * damping) * dt;
			currentP += velocity * dt;
		}

		renderVisuals(currentP);

		const nextLeft = currentP <= -ACTIVATION_THRESHOLD || committedMode === 'files';
		const nextRight = currentP >= ACTIVATION_THRESHOLD || committedMode === 'links';
		if (nextLeft !== leftActive) leftActive = nextLeft;
		if (nextRight !== rightActive) rightActive = nextRight;

		// When committed, hand off seamlessly once spring finishes arriving at ±1
		if (committedMode && !hasNotifiedSelect && Math.abs(targetP - currentP) < 0.018) {
			currentP = targetP;
			velocity = 0;
			renderVisuals(currentP);
			hasNotifiedSelect = true;
			lastTs = 0;
			onSelect(committedMode);
			return;
		}

		const settled =
			!dragging && Math.abs(targetP - currentP) < 0.002 && Math.abs(velocity) < 0.01;
		if (settled) {
			currentP = targetP;
			velocity = 0;
			renderVisuals(currentP);
			lastTs = 0;
		} else {
			rafId = requestAnimationFrame(stepAnimation);
		}
	}

	function ensureAnimating(): void {
		if (!rafId && typeof window !== 'undefined') {
			lastTs = 0;
			rafId = requestAnimationFrame(stepAnimation);
		}
	}

	let grabOffsetX = 0;

	function attachGlobalListeners(): void {
		if (typeof window === 'undefined') return;
		window.addEventListener('pointermove', onWindowPointerMove, { passive: true });
		window.addEventListener('pointerup', onWindowPointerEnd);
		window.addEventListener('pointercancel', onWindowPointerCancel);
		window.addEventListener('blur', onWindowBlur);
	}

	function detachGlobalListeners(): void {
		if (typeof window === 'undefined') return;
		window.removeEventListener('pointermove', onWindowPointerMove);
		window.removeEventListener('pointerup', onWindowPointerEnd);
		window.removeEventListener('pointercancel', onWindowPointerCancel);
		window.removeEventListener('blur', onWindowBlur);
	}

	function beginDrag(e: PointerEvent): void {
		if (committedMode || (e.pointerType === 'mouse' && e.button !== 0)) return;
		e.preventDefault();
		measureTrack();
		dragging = true;
		activePointerId = e.pointerId;
		const handleRect = handleEl?.getBoundingClientRect();
		const handleCenter = handleRect ? handleRect.left + handleRect.width / 2 : trackCenterX;
		grabOffsetX = e.clientX - handleCenter;
		try {
			handleEl?.setPointerCapture(e.pointerId);
		} catch {
			// Window listeners ensure drag never freezes even without pointer capture
		}
		attachGlobalListeners();
		updateTargetFromClientX(e.clientX);
	}

	function onWindowPointerMove(e: PointerEvent): void {
		if (!dragging || e.pointerId !== activePointerId) return;
		updateTargetFromClientX(e.clientX);
	}

	function onWindowPointerEnd(e: PointerEvent): void {
		if (!dragging || e.pointerId !== activePointerId) return;
		finishDrag();
	}

	function onWindowPointerCancel(e: PointerEvent): void {
		if (!dragging || e.pointerId !== activePointerId) return;
		cancelDrag();
	}

	function onWindowBlur(): void {
		if (dragging) cancelDrag();
	}

	function releaseDragPointer(): void {
		dragging = false;
		if (activePointerId !== null) {
			try {
				if (handleEl?.hasPointerCapture(activePointerId)) {
					handleEl.releasePointerCapture(activePointerId);
				}
			} catch {
				// ignore
			}
		}
		activePointerId = null;
		grabOffsetX = 0;
		detachGlobalListeners();
	}

	function cancelDrag(): void {
		if (!dragging) return;
		releaseDragPointer();
		targetP = 0;
		ariaValue = 0;
		ensureAnimating();
	}

	function finishDrag(): void {
		if (!dragging) return;
		releaseDragPointer();

		if (targetP <= -ACTIVATION_THRESHOLD) {
			commitMode('files');
		} else if (targetP >= ACTIVATION_THRESHOLD) {
			commitMode('links');
		} else {
			// Smooth spring return to center
			targetP = 0;
			ariaValue = 0;
			ensureAnimating();
		}
	}

	function updateTargetFromClientX(clientX: number): void {
		const raw = (clientX - grabOffsetX - trackCenterX) / maxTravelPx;
		targetP = Math.max(-1, Math.min(1, raw));
		ariaValue = Math.round(targetP * 100);
		ensureAnimating();
	}

	function commitMode(mode: 'files' | 'links'): void {
		if (committedMode) return;
		measureTrack();
		committedMode = mode;
		hasNotifiedSelect = false;
		targetP = mode === 'files' ? -1 : 1;
		leftActive = mode === 'files';
		rightActive = mode === 'links';
		ariaValue = mode === 'files' ? -100 : 100;
		ensureAnimating();
	}

	function handleKeydown(e: KeyboardEvent): void {
		if (committedMode) return;
		if (e.key === 'ArrowLeft') {
			e.preventDefault();
			commitMode('files');
		} else if (e.key === 'ArrowRight') {
			e.preventDefault();
			commitMode('links');
		}
	}

	onDestroy(() => {
		detachGlobalListeners();
		if (rafId) cancelAnimationFrame(rafId);
	});
</script>

<div class="freeze-selector-wrap">
	<div
		class="freeze-track"
		bind:this={trackEl}
		class:dragging
		class:left-lit={leftActive}
		class:right-lit={rightActive}
		role="group"
		aria-label="Choose between File Sharing and Link Shortener"
	>
		<!-- Soft directional frost glow (zero rail/line) -->
		<div bind:this={auraLeftEl} class="frost-aura frost-aura-left" aria-hidden="true"></div>
		<div bind:this={auraRightEl} class="frost-aura frost-aura-right" aria-hidden="true"></div>

		<!-- Left target: File Sharing -->
		<button
			type="button"
			bind:this={leftPillEl}
			class="side-target side-left"
			class:active={leftActive}
			class:faded={committedMode === 'links'}
			aria-label={t('selector.files')}
			on:click={() => commitMode('files')}
		>
			<MaterialIcons name="folder" size={19} />
			<span>{t('selector.files')}</span>
		</button>

		<!-- Centered GPU-composited Snowflake Thumb -->
		<div class="handle-anchor">
			<button
				type="button"
				bind:this={handleEl}
				class="snowflake-handle"
				class:dragging
				class:lit={leftActive || rightActive}
				role="slider"
				aria-label="Freeze Selector. Drag left for File Sharing or right for Link Shortener."
				aria-valuemin={-100}
				aria-valuemax={100}
				aria-valuenow={ariaValue}
				aria-valuetext={leftActive
					? 'File Sharing selected'
					: rightActive
						? 'Link Shortener selected'
						: 'Center'}
				on:pointerdown={beginDrag}
				on:keydown={handleKeydown}
			>
				<SnowflakeIcon size={26} />
			</button>
		</div>

		<!-- Right target: Link Shortener -->
		<button
			type="button"
			bind:this={rightPillEl}
			class="side-target side-right"
			class:active={rightActive}
			class:faded={committedMode === 'files'}
			aria-label={t('selector.links')}
			on:click={() => commitMode('links')}
		>
			<span>{t('selector.links')}</span>
			<MaterialIcons name="link" size={19} />
		</button>
	</div>

	<p class="selector-hint">{t('selector.hint')}</p>
</div>

<style>
	.freeze-selector-wrap {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 1rem;
		width: 100%;
		max-width: 580px;
		margin: 0 auto;
	}

	.freeze-track {
		position: relative;
		overflow: hidden;
		display: grid;
		grid-template-columns: minmax(0, 1fr) 64px minmax(0, 1fr);
		align-items: center;
		width: 100%;
		height: 74px;
		padding: 0 9px;
		border-radius: 999px;
		background: var(--md-surface-container);
		border: 1px solid var(--md-outline-variant);
		box-shadow: var(--md-elevation-1);
		touch-action: pan-y;
		user-select: none;
		transition:
			border-color 240ms var(--md-ease-emphasized),
			box-shadow 240ms var(--md-ease-emphasized);
	}

	:global([data-theme='light']) .freeze-track {
		background: var(--md-surface);
	}

	.freeze-track.left-lit,
	.freeze-track.right-lit {
		border-color: var(--md-primary);
		box-shadow:
			inset 0 1px 0 rgba(221, 243, 255, 0.14),
			0 8px 32px rgba(121, 184, 215, 0.18);
	}

	.frost-aura {
		position: absolute;
		inset: 0;
		opacity: 0;
		pointer-events: none;
		will-change: opacity;
	}

	.frost-aura-left {
		background: radial-gradient(
			62% 130% at 14% 50%,
			rgba(166, 222, 255, 0.22),
			transparent 70%
		);
	}

	.frost-aura-right {
		background: radial-gradient(
			62% 130% at 86% 50%,
			rgba(166, 222, 255, 0.22),
			transparent 70%
		);
	}

	.handle-anchor {
		position: absolute;
		left: 50%;
		top: 50%;
		transform: translate(-50%, -50%);
		z-index: 5;
		pointer-events: none;
	}

	.snowflake-handle {
		pointer-events: auto;
		width: 56px;
		height: 56px;
		border-radius: 50%;
		border: 1.5px solid var(--md-outline);
		background: var(--md-surface-container-highest);
		color: var(--md-primary-bright);
		display: grid;
		place-items: center;
		cursor: grab;
		box-shadow:
			0 4px 18px rgba(0, 0, 0, 0.36),
			inset 0 1px 0 rgba(221, 243, 255, 0.16);
		will-change: transform;
		touch-action: none;
		transition:
			background-color 180ms var(--md-ease-emphasized),
			border-color 180ms var(--md-ease-emphasized),
			box-shadow 180ms var(--md-ease-emphasized);
	}

	.snowflake-handle:hover {
		border-color: var(--md-primary-bright);
		box-shadow:
			0 4px 22px var(--frost-glow),
			inset 0 1px 0 rgba(221, 243, 255, 0.22);
	}

	.snowflake-handle.dragging {
		cursor: grabbing;
		border-color: var(--md-primary-bright);
		background: var(--md-primary-container);
		box-shadow: 0 0 28px var(--frost-glow);
	}

	.snowflake-handle.lit {
		background: var(--md-primary);
		border-color: var(--md-primary-bright);
		color: var(--md-on-primary);
		box-shadow: 0 0 30px var(--frost-glow);
	}

	.side-target {
		position: relative;
		z-index: 2;
		min-width: 0;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: 0.5rem;
		height: 54px;
		padding: 0 1rem;
		border-radius: 999px;
		border: 1px solid transparent;
		background: transparent;
		color: var(--md-on-surface-variant);
		font-weight: 500;
		font-size: 0.9rem;
		letter-spacing: 0.005em;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
		will-change: opacity;
		transition:
			background-color 200ms var(--md-ease-emphasized),
			color 200ms var(--md-ease-emphasized),
			border-color 200ms var(--md-ease-emphasized);
	}

	.side-right {
		grid-column: 3;
	}

	.side-target:hover {
		background: var(--md-state-hover);
		color: var(--md-on-surface);
	}

	.side-target.active {
		background: var(--md-primary-container);
		border-color: rgba(166, 222, 255, 0.34);
		color: var(--md-on-primary-container);
	}

	.side-target.faded {
		opacity: 0 !important;
		pointer-events: none;
	}

	.selector-hint {
		font-size: 0.8rem;
		color: var(--md-on-surface-variant);
		letter-spacing: 0.015em;
		text-align: center;
	}

	@media (max-width: 560px) {
		.freeze-track {
			height: 68px;
			padding: 0 6px;
			grid-template-columns: minmax(0, 1fr) 58px minmax(0, 1fr);
		}
		.side-target {
			padding: 0 0.55rem;
			font-size: 0.84rem;
			gap: 0.32rem;
		}
		.snowflake-handle {
			width: 50px;
			height: 50px;
		}
	}

	@media (max-width: 430px) {
		.side-target {
			padding-inline: 4px;
			gap: 4px;
			font-size: 0.82rem;
		}
		.side-target :global(svg) {
			display: none;
		}
	}
</style>
