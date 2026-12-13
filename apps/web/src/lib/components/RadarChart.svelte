<script lang="ts" module>
	export interface RadarAxisItem {
		label: string;
		count: number;
	}
</script>

<script lang="ts">
	export let items: RadarAxisItem[] = [];

	const CX = 132;
	const CY = 112;
	const R = 76;
	const RINGS = [0.25, 0.5, 0.75, 1];

	let activeIndex: number | null = null;

	// Ensure at least 5 axes for a balanced radar geometry
	$: axes = items.slice(0, 6);
	$: total = axes.reduce((s, a) => s + a.count, 0);
	$: maxVal = Math.max(1, ...axes.map((a) => a.count));

	function polar(index: number, count: number, radius: number): { x: number; y: number } {
		const angle = -Math.PI / 2 + (index / Math.max(1, count)) * Math.PI * 2;
		return {
			x: CX + Math.cos(angle) * radius,
			y: CY + Math.sin(angle) * radius
		};
	}

	$: vertices = axes.map((item, i) => {
		const ratio = total > 0 ? Math.max(0.08, item.count / maxVal) : 0.06;
		const pt = polar(i, axes.length, R * ratio);
		const edge = polar(i, axes.length, R);
		const lbl = polar(i, axes.length, R + 17);
		const share = total > 0 ? Math.round((item.count / total) * 100) : 0;
		return { ...item, ...pt, edgeX: edge.x, edgeY: edge.y, lblX: lbl.x, lblY: lbl.y, share, i };
	});

	$: polygonPoints = vertices.map((v) => `${v.x.toFixed(1)},${v.y.toFixed(1)}`).join(' ');
</script>

<div class="radar-layout">
	<div class="radar-canvas">
		<svg viewBox="0 0 264 224" class="radar-svg" role="img" aria-label="Platform distribution radar chart">
			<!-- Concentric rings -->
			{#each RINGS as ratio}
				<circle cx={CX} cy={CY} r={R * ratio} class="radar-ring" />
			{/each}

			<!-- Radial spokes -->
			{#each vertices as v}
				<line x1={CX} y1={CY} x2={v.edgeX} y2={v.edgeY} class="radar-spoke" />
			{/each}

			<!-- Data polygon -->
			{#if vertices.length >= 3}
				<polygon points={polygonPoints} class="radar-poly" />
			{/if}

			<!-- Data vertices (decorative; accessible values are in the numeric legend below) -->
			{#each vertices as v}
				<!-- svelte-ignore a11y_no_static_element_interactions -->
				<g
					class="radar-vertex"
					class:active={activeIndex === v.i}
					on:mouseenter={() => (activeIndex = v.i)}
					on:mouseleave={() => (activeIndex = null)}
				>
					{#if activeIndex === v.i}
						<circle cx={v.x} cy={v.y} r="7.5" class="v-halo" />
					{/if}
					<circle cx={v.x} cy={v.y} r={activeIndex === v.i ? 4 : 2.8} class="v-dot" />
				</g>
			{/each}

			<!-- Axis labels -->
			{#each vertices as v}
				{@const anchor =
					Math.abs(v.lblX - CX) < 12 ? 'middle' : v.lblX > CX ? 'start' : 'end'}
				<text
					x={v.lblX}
					y={v.lblY + 3.5}
					text-anchor={anchor}
					class="radar-label"
					class:active={activeIndex === v.i}
				>
					{v.label.length > 11 ? `${v.label.slice(0, 10)}…` : v.label}
				</text>
			{/each}
		</svg>
	</div>

	<ul class="radar-legend">
		{#each vertices as v}
			<li
				class:active={activeIndex === v.i}
				on:mouseenter={() => (activeIndex = v.i)}
				on:mouseleave={() => (activeIndex = null)}
			>
				<span class="leg-left">
					<span class="leg-dot" class:nonzero={v.count > 0}></span>
					<span class="leg-name">{v.label}</span>
				</span>
				<span class="leg-right mono-id">
					<strong>{v.count}</strong>
					<span class="leg-pct">{v.share}%</span>
				</span>
			</li>
		{/each}
	</ul>
</div>

<style>
	.radar-layout {
		width: 100%;
		min-width: 0;
		display: grid;
		grid-template-columns: minmax(210px, 1.15fr) minmax(135px, 0.85fr);
		align-items: center;
		gap: 0.75rem;
	}
	@container (max-width: 375px) {
		.radar-layout {
			grid-template-columns: minmax(0, 1fr);
		}
	}
	@media (max-width: 560px) {
		.radar-layout {
			grid-template-columns: minmax(0, 1fr);
		}
	}
	.radar-canvas {
		width: 100%;
		display: flex;
		justify-content: center;
	}
	.radar-svg {
		width: 100%;
		max-width: 264px;
		height: auto;
		overflow: visible;
	}
	.radar-ring {
		fill: none;
		stroke: var(--md-outline-variant);
		stroke-width: 1;
		opacity: 0.65;
	}
	.radar-spoke {
		stroke: var(--md-outline-variant);
		stroke-width: 1;
		opacity: 0.5;
	}
	.radar-poly {
		fill: var(--md-primary-container);
		stroke: var(--md-primary-bright);
		stroke-width: 1.75;
		stroke-linejoin: round;
		transition: all 240ms var(--md-ease-emphasized);
	}
	.radar-vertex {
		cursor: pointer;
	}
	.v-halo {
		fill: var(--md-primary-bright);
		opacity: 0.22;
	}
	.v-dot {
		fill: var(--md-primary-bright);
		stroke: var(--md-surface-container);
		stroke-width: 1.5;
	}
	.radar-label {
		fill: var(--md-on-surface-variant);
		font-size: 10px;
		font-weight: 500;
		transition: fill 150ms var(--md-ease-emphasized);
	}
	.radar-label.active {
		fill: var(--md-on-surface);
		font-weight: 600;
	}

	.radar-legend {
		list-style: none;
		display: flex;
		flex-direction: column;
		gap: 0.42rem;
	}
	.radar-legend li {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.5rem;
		padding: 0.28rem 0.5rem;
		border-radius: 10px;
		font-size: 0.82rem;
		color: var(--md-on-surface-variant);
		transition:
			background-color 140ms var(--md-ease-emphasized),
			color 140ms var(--md-ease-emphasized);
	}
	.radar-legend li:hover,
	.radar-legend li.active {
		background: var(--md-state-hover);
		color: var(--md-on-surface);
	}
	.leg-left {
		display: inline-flex;
		align-items: center;
		gap: 0.45rem;
		min-width: 0;
	}
	.leg-dot {
		width: 7px;
		height: 7px;
		border-radius: 50%;
		background: var(--md-outline);
		flex-shrink: 0;
	}
	.leg-dot.nonzero {
		background: var(--md-primary-bright);
	}
	.leg-name {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.leg-right {
		display: inline-flex;
		align-items: baseline;
		gap: 0.35rem;
		font-size: 0.76rem;
		flex-shrink: 0;
	}
	.leg-right strong {
		color: var(--md-on-surface);
		font-weight: 600;
	}
	.leg-pct {
		opacity: 0.68;
		font-size: 0.7rem;
	}
</style>
