<script lang="ts">
	import { onDestroy } from 'svelte';
	import { fade, scale } from 'svelte/transition';
	import { cubicOut } from 'svelte/easing';
	import SnowflakeIcon from './SnowflakeIcon.svelte';

	export let active = false;
	export let label = 'Freezing...';

	let canvasEl: HTMLCanvasElement | null = null;
	let rafId = 0;

	$: if (active && canvasEl) {
		startSnowParticles(canvasEl);
	} else {
		stopSnowParticles();
	}

	function startSnowParticles(canvas: HTMLCanvasElement) {
		if (
			typeof window === 'undefined' ||
			window.matchMedia('(prefers-reduced-motion: reduce)').matches
		) {
			return;
		}
		const ctx = canvas.getContext('2d');
		if (!ctx) return;

		canvas.width = window.innerWidth;
		canvas.height = window.innerHeight;

		const particles = Array.from({ length: 48 }, (_, i) => {
			const angle = (i / 48) * Math.PI * 2;
			const speed = 1.4 + (i % 5) * 0.55;
			return {
				x: canvas.width * 0.5 + Math.cos(angle) * 32,
				y: canvas.height * 0.5 + Math.sin(angle) * 32,
				vx: Math.cos(angle) * speed,
				vy: Math.sin(angle) * speed - 0.35,
				r: 1.4 + (i % 3) * 0.85,
				alpha: 0.9
			};
		});

		const draw = () => {
			ctx.clearRect(0, 0, canvas.width, canvas.height);
			for (const p of particles) {
				p.x += p.vx;
				p.y += p.vy;
				p.vx *= 0.988;
				p.vy *= 0.988;
				p.alpha = Math.max(0.12, p.alpha - 0.011);
				ctx.beginPath();
				ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
				ctx.fillStyle = `rgba(166, 222, 255, ${p.alpha})`;
				ctx.fill();
			}
			rafId = requestAnimationFrame(draw);
		};
		rafId = requestAnimationFrame(draw);
	}

	function stopSnowParticles() {
		if (rafId) {
			cancelAnimationFrame(rafId);
			rafId = 0;
		}
	}

	onDestroy(stopSnowParticles);

	function portalToBody(node: HTMLElement) {
		if (typeof document !== 'undefined') {
			document.body.appendChild(node);
		}
		return {
			destroy() {
				node.remove();
			}
		};
	}
</script>

<div use:portalToBody class="portal-host">
	{#if active}
		<div
			class="freeze-overlay"
			role="status"
			aria-live="polite"
			transition:fade={{ duration: 200, easing: cubicOut }}
		>
			<canvas bind:this={canvasEl} class="freeze-canvas"></canvas>
			<div class="frost-core" transition:scale={{ start: 0.92, duration: 240, easing: cubicOut }}>
				<div class="spin-flake">
					<SnowflakeIcon size={40} />
				</div>
				<span>{label}</span>
			</div>
		</div>
	{/if}
</div>

<style>
	.portal-host {
		display: contents;
	}
	.freeze-overlay {
		position: fixed;
		inset: 0;
		width: 100vw;
		height: 100vh;
		z-index: 90;
		display: grid;
		place-items: center;
		background: radial-gradient(circle at center, rgba(121, 184, 215, 0.14), rgba(8, 14, 22, 0.74));
		backdrop-filter: blur(8px);
	}

	:global([data-theme='light']) .freeze-overlay {
		background: radial-gradient(circle at center, rgba(26, 105, 143, 0.1), rgba(244, 248, 252, 0.78));
	}

	.freeze-canvas {
		position: absolute;
		inset: 0;
		width: 100%;
		height: 100%;
		pointer-events: none;
	}

	.frost-core {
		position: relative;
		z-index: 2;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.75rem;
		padding: 1.4rem 2.1rem;
		border-radius: 20px;
		background: var(--md-surface-container);
		border: 1px solid var(--md-outline);
		box-shadow: var(--md-elevation-2);
		color: var(--md-primary-bright);
		font-size: 0.92rem;
		font-weight: 500;
		letter-spacing: -0.01em;
	}

	:global([data-theme='light']) .frost-core {
		background: var(--md-surface);
	}

	.spin-flake {
		animation: crystalSpin 760ms cubic-bezier(0.2, 0, 0, 1) infinite alternate;
	}

	@keyframes crystalSpin {
		from {
			transform: rotate(0deg) scale(0.95);
		}
		to {
			transform: rotate(60deg) scale(1.06);
		}
	}
</style>
