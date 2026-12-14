<script lang="ts" module>
	export interface AreaChartSlot {
		ts: number;
		opens: number;
		blocked: number;
		shortLabel: string;
		fullLabel: string;
		showTick: boolean;
	}
</script>

<script lang="ts">
	export let slots: AreaChartSlot[] = [];
	export let loading = false;

	const W = 520;
	const H = 196;
	const PAD_L = 34;
	const PAD_R = 12;
	const PAD_T = 14;
	const PAD_B = 28;
	const PLOT_W = W - PAD_L - PAD_R;
	const PLOT_H = H - PAD_T - PAD_B;

	let hoverIndex: number | null = null;

	$: maxVal = Math.max(4, ...slots.map((s) => Math.max(s.opens, s.blocked)));
	$: yStep = niceMax(maxVal);
	$: yTicks = [0, Math.round(yStep * 0.25), Math.round(yStep * 0.5), Math.round(yStep * 0.75), yStep];

	function niceMax(v: number): number {
		if (v <= 4) return 4;
		if (v <= 10) return 10;
		const pow = Math.pow(10, Math.floor(Math.log10(v)));
		const norm = v / pow;
		const mult = norm <= 1.2 ? 1.2 : norm <= 2 ? 2 : norm <= 4 ? 4 : norm <= 5 ? 5 : norm <= 8 ? 8 : 10;
		return Math.ceil(mult * pow);
	}

	function xAt(i: number, len: number): number {
		if (len <= 1) return PAD_L + PLOT_W / 2;
		return PAD_L + (i / (len - 1)) * PLOT_W;
	}

	function yAt(val: number, maxY: number): number {
		return PAD_T + PLOT_H - (val / Math.max(1, maxY)) * PLOT_H;
	}

	$: opensCoords = slots.map((s, i) => ({
		x: xAt(i, slots.length),
		y: yAt(s.opens, yStep),
		slot: s,
		index: i
	}));

	$: blockedCoords = slots.map((s, i) => ({
		x: xAt(i, slots.length),
		y: yAt(s.blocked, yStep)
	}));

	$: hasBlocked = slots.some((s) => s.blocked > 0);

	$: opensLinePath =
		opensCoords.length > 0
			? opensCoords
					.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`)
					.join(' ')
			: '';

	$: opensAreaPath =
		opensCoords.length > 0
			? `${opensLinePath} L${opensCoords[opensCoords.length - 1].x.toFixed(1)},${(PAD_T + PLOT_H).toFixed(1)} L${opensCoords[0].x.toFixed(1)},${(PAD_T + PLOT_H).toFixed(1)} Z`
			: '';

	$: blockedLinePath =
		hasBlocked && blockedCoords.length > 0
			? blockedCoords
					.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`)
					.join(' ')
			: '';

	$: defaultPeakIdx = (() => {
		let best = -1;
		let bestVal = 0;
		for (let i = 0; i < slots.length; i++) {
			if (slots[i].opens > bestVal) {
				bestVal = slots[i].opens;
				best = i;
			}
		}
		return best;
	})();

	$: activeIdx = hoverIndex !== null ? hoverIndex : defaultPeakIdx;
	$: activePoint = activeIdx >= 0 && activeIdx < opensCoords.length ? opensCoords[activeIdx] : null;

	function handlePointerMove(e: PointerEvent) {
		if (slots.length === 0) return;
		const svg = e.currentTarget as SVGSVGElement;
		const rect = svg.getBoundingClientRect();
		const relX = ((e.clientX - rect.left) / rect.width) * W;
		const ratio = Math.max(0, Math.min(1, (relX - PAD_L) / PLOT_W));
		hoverIndex = Math.round(ratio * (slots.length - 1));
	}
</script>

<div class="area-wrap" class:loading>
	<div class="area-readout mono-id" aria-live="polite">
		{#if activePoint}
			<span class="rd-time">{activePoint.slot.fullLabel}</span>
			<span class="rd-sep">·</span>
			<span class="rd-opens">{activePoint.slot.opens} opens</span>
			{#if activePoint.slot.blocked > 0}
				<span class="rd-sep">·</span>
				<span class="rd-blocked">{activePoint.slot.blocked} blocked</span>
			{/if}
		{:else}
			<span class="rd-time">Hover timeline to inspect buckets</span>
		{/if}
	</div>

	<svg
		class="area-svg"
		viewBox={`0 0 ${W} ${H}`}
		role="img"
		aria-label="Visits over time area line chart"
		on:pointermove={handlePointerMove}
		on:pointerleave={() => (hoverIndex = null)}
	>
		<defs>
			<linearGradient id="icedAreaGrad" x1="0" y1="0" x2="0" y2="1">
				<stop offset="0%" stop-color="var(--md-primary-bright)" stop-opacity="0.30" />
				<stop offset="100%" stop-color="var(--md-primary)" stop-opacity="0.01" />
			</linearGradient>
		</defs>

		<!-- Horizontal guide hairlines & Y ticks -->
		{#each yTicks as tick}
			{@const y = yAt(tick, yStep)}
			<line x1={PAD_L} y1={y} x2={W - PAD_R} y2={y} class="grid-line" />
			<text x={PAD_L - 8} y={y + 3.5} text-anchor="end" class="axis-text">{tick}</text>
		{/each}

		<!-- Area wash -->
		{#if opensAreaPath}
			<path d={opensAreaPath} fill="url(#icedAreaGrad)" />
		{/if}

		<!-- Optional blocked line -->
		{#if blockedLinePath}
			<path d={blockedLinePath} class="blocked-line" />
		{/if}

		<!-- Primary opens line -->
		{#if opensLinePath}
			<path d={opensLinePath} class="opens-line" />
		{/if}

		<!-- Active crosshair + glowing node dot (signature Dribbble style) -->
		{#if activePoint}
			<line
				x1={activePoint.x}
				y1={PAD_T}
				x2={activePoint.x}
				y2={PAD_T + PLOT_H}
				class="crosshair"
			/>
			<circle cx={activePoint.x} cy={activePoint.y} r="9" class="node-halo" />
			<circle cx={activePoint.x} cy={activePoint.y} r="4.8" class="node-ring" />
			<circle cx={activePoint.x} cy={activePoint.y} r="2.6" class="node-core" />
		{/if}

		<!-- X-axis sparse labels -->
		{#each opensCoords as pt}
			{#if pt.slot.showTick}
				<text
					x={pt.x}
					y={H - 8}
					text-anchor={pt.index === 0 ? 'start' : pt.index === slots.length - 1 ? 'end' : 'middle'}
					class="axis-text"
				>
					{pt.slot.shortLabel}
				</text>
			{/if}
		{/each}
	</svg>
</div>

<style>
	.area-wrap {
		display: flex;
		flex-direction: column;
		gap: 0.3rem;
		transition: opacity 180ms var(--md-ease-emphasized);
	}
	.area-wrap.loading {
		opacity: 0.52;
	}
	.area-readout {
		display: flex;
		align-items: center;
		justify-content: flex-end;
		gap: 0.35rem;
		font-size: 0.74rem;
		min-height: 1.2rem;
		color: var(--md-on-surface-variant);
		flex-wrap: wrap;
	}
	.rd-sep {
		opacity: 0.4;
	}
	.rd-opens {
		color: var(--md-primary-bright);
		font-weight: 600;
	}
	.rd-blocked {
		color: var(--warning);
		font-weight: 600;
	}
	.area-svg {
		width: 100%;
		height: auto;
		display: block;
		cursor: crosshair;
		overflow: visible;
	}
	.grid-line {
		stroke: var(--md-outline-variant);
		stroke-width: 1;
		opacity: 0.55;
	}
	.axis-text {
		fill: var(--md-on-surface-variant);
		font-size: 10.5px;
		font-variant-numeric: tabular-nums;
	}
	.opens-line {
		fill: none;
		stroke: var(--md-primary-bright);
		stroke-width: 2;
		stroke-linejoin: round;
		stroke-linecap: round;
	}
	.blocked-line {
		fill: none;
		stroke: var(--warning);
		stroke-width: 1.4;
		stroke-dasharray: 4 3;
		opacity: 0.85;
	}
	.crosshair {
		stroke: var(--md-primary);
		stroke-width: 1;
		stroke-dasharray: 2 3;
		opacity: 0.45;
	}
	.node-halo {
		fill: var(--md-primary-bright);
		opacity: 0.2;
	}
	.node-ring {
		fill: var(--md-surface-container);
		stroke: var(--md-primary-bright);
		stroke-width: 2;
	}
	.node-core {
		fill: var(--md-primary-bright);
	}
</style>
