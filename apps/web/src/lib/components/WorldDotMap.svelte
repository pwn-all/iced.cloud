<script lang="ts" module>
	import { ISO_COUNTRIES } from '$lib/api';

	const ALL_NAMES = new Map<string, string>(ISO_COUNTRIES.map((c) => [c.code, c.name]));

	export interface CountryStat {
		label: string;
		count: number;
	}

	export interface CountryMeta {
		name: string;
		lon: number;
		lat: number;
	}

	export const COUNTRY_META: Record<string, CountryMeta> = {
		US: { name: 'United States', lon: -98.5, lat: 39.8 },
		CA: { name: 'Canada', lon: -106.3, lat: 56.1 },
		MX: { name: 'Mexico', lon: -102.5, lat: 23.6 },
		BR: { name: 'Brazil', lon: -51.9, lat: -14.2 },
		AR: { name: 'Argentina', lon: -63.6, lat: -38.4 },
		CL: { name: 'Chile', lon: -71.5, lat: -35.7 },
		CO: { name: 'Colombia', lon: -74.3, lat: 4.6 },
		PE: { name: 'Peru', lon: -75.0, lat: -9.2 },
		GB: { name: 'United Kingdom', lon: -2.6, lat: 54.5 },
		IE: { name: 'Ireland', lon: -8.2, lat: 53.4 },
		FR: { name: 'France', lon: 2.2, lat: 46.2 },
		DE: { name: 'Germany', lon: 10.4, lat: 51.2 },
		NL: { name: 'Netherlands', lon: 5.3, lat: 52.1 },
		BE: { name: 'Belgium', lon: 4.5, lat: 50.5 },
		CH: { name: 'Switzerland', lon: 8.2, lat: 46.8 },
		AT: { name: 'Austria', lon: 14.5, lat: 47.5 },
		ES: { name: 'Spain', lon: -3.7, lat: 40.4 },
		PT: { name: 'Portugal', lon: -8.2, lat: 39.4 },
		IT: { name: 'Italy', lon: 12.6, lat: 41.9 },
		PL: { name: 'Poland', lon: 19.1, lat: 51.9 },
		CZ: { name: 'Czechia', lon: 15.5, lat: 49.8 },
		SK: { name: 'Slovakia', lon: 19.7, lat: 48.7 },
		HU: { name: 'Hungary', lon: 19.5, lat: 47.2 },
		RO: { name: 'Romania', lon: 25.0, lat: 45.9 },
		BG: { name: 'Bulgaria', lon: 25.5, lat: 42.7 },
		GR: { name: 'Greece', lon: 21.8, lat: 39.1 },
		SE: { name: 'Sweden', lon: 18.6, lat: 60.1 },
		NO: { name: 'Norway', lon: 8.5, lat: 60.5 },
		FI: { name: 'Finland', lon: 25.7, lat: 61.9 },
		DK: { name: 'Denmark', lon: 9.5, lat: 56.3 },
		IS: { name: 'Iceland', lon: -19.0, lat: 64.9 },
		EE: { name: 'Estonia', lon: 25.0, lat: 58.6 },
		LV: { name: 'Latvia', lon: 24.6, lat: 56.9 },
		LT: { name: 'Lithuania', lon: 23.9, lat: 55.2 },
		UA: { name: 'Ukraine', lon: 31.2, lat: 48.4 },
		BY: { name: 'Belarus', lon: 27.9, lat: 53.7 },
		RU: { name: 'Russia', lon: 94.0, lat: 61.5 },
		TR: { name: 'Turkey', lon: 35.2, lat: 38.9 },
		IL: { name: 'Israel', lon: 34.8, lat: 31.0 },
		AE: { name: 'United Arab Emirates', lon: 53.8, lat: 23.4 },
		SA: { name: 'Saudi Arabia', lon: 45.1, lat: 23.9 },
		QA: { name: 'Qatar', lon: 51.2, lat: 25.3 },
		EG: { name: 'Egypt', lon: 30.8, lat: 26.8 },
		MA: { name: 'Morocco', lon: -7.1, lat: 31.8 },
		NG: { name: 'Nigeria', lon: 8.7, lat: 9.1 },
		KE: { name: 'Kenya', lon: 37.9, lat: -0.0 },
		ZA: { name: 'South Africa', lon: 22.9, lat: -30.6 },
		KZ: { name: 'Kazakhstan', lon: 66.9, lat: 48.0 },
		IN: { name: 'India', lon: 78.9, lat: 20.6 },
		PK: { name: 'Pakistan', lon: 69.3, lat: 30.4 },
		BD: { name: 'Bangladesh', lon: 90.4, lat: 23.7 },
		TH: { name: 'Thailand', lon: 100.9, lat: 15.9 },
		VN: { name: 'Vietnam', lon: 108.3, lat: 14.1 },
		MY: { name: 'Malaysia', lon: 101.9, lat: 4.2 },
		SG: { name: 'Singapore', lon: 103.8, lat: 1.35 },
		ID: { name: 'Indonesia', lon: 113.9, lat: -0.8 },
		PH: { name: 'Philippines', lon: 121.8, lat: 12.9 },
		CN: { name: 'China', lon: 104.2, lat: 35.9 },
		HK: { name: 'Hong Kong', lon: 114.2, lat: 22.3 },
		TW: { name: 'Taiwan', lon: 121.0, lat: 23.7 },
		KR: { name: 'South Korea', lon: 127.8, lat: 35.9 },
		JP: { name: 'Japan', lon: 138.3, lat: 36.2 },
		AU: { name: 'Australia', lon: 133.8, lat: -25.3 },
		NZ: { name: 'New Zealand', lon: 174.9, lat: -40.9 },
		GE: { name: 'Georgia', lon: 43.4, lat: 42.3 },
		AM: { name: 'Armenia', lon: 45.0, lat: 40.1 },
		RS: { name: 'Serbia', lon: 21.0, lat: 44.0 },
		HR: { name: 'Croatia', lon: 15.2, lat: 45.1 },
		SI: { name: 'Slovenia', lon: 14.9, lat: 46.2 },
		CY: { name: 'Cyprus', lon: 33.4, lat: 35.1 }
	};

	export function countryName(code: string): string {
		const up = code.toUpperCase();
		return COUNTRY_META[up]?.name ?? ALL_NAMES.get(up) ?? up;
	}

	export function countryFlag(code: string): string {
		const up = code.toUpperCase();
		if (!/^[A-Z]{2}$/.test(up)) return '🌐';
		return String.fromCodePoint(0x1f1e6 + up.charCodeAt(0) - 65, 0x1f1e6 + up.charCodeAt(1) - 65);
	}
</script>

<script lang="ts">
	export let countries: CountryStat[] = [];
	export let totalOpens = 0;
	export let activeCode: string | null = null;
	export let onSelect: (code: string | null) => void = () => {};

	const MAP_ROWS = [
		'..............................#########.................................................',
		'.............................##########...........................######................',
		'.....#.................###....########......................##################..........',
		'....##################.#####..#######..........#######.###############################..',
		'...####################........####...........#########################################.',
		'...#####################.....................########################################...',
		'....#......#############...##.............##..######################################....',
		'............##################............##.##################################..##.....',
		'.............#################.............###################################..........',
		'.............################..............###################################..........',
		'.............##############...............###..#.############################.#.........',
		'..............############................##.....#.######################..#..#.........',
		'..............###########.................#####......#####################...#..........',
		'................#########.................################################..............',
		'................#####....................###########.#####################..............',
		'.................###....................##################...#############..............',
		'..................##.##.................#############.####....###..####.................',
		'....................###.................#################.....###...###.................',
		'......................#.................##############.........#....##....#.............',
		'.......................#.####............###############.............#....#.............',
		'.........................#####............#..###########.............#..................',
		'........................#######...............#########..............#.##...............',
		'........................#########..............#######.................##...............',
		'........................###########............#######...............#.......###........',
		'.........................##########............#######.........................##.......',
		'.........................##########............#######......................##..........',
		'..........................########.............#######.#...................#####........',
		'..........................########.............######..#.................#######........',
		'..........................#######...............#####..#................#########.......',
		'..........................######................####....................##########......',
		'..........................#####.................###.....................##########......',
		'..........................#####..............................................####.......',
		'..........................####.........................................................#',
		'..........................##....................................................#.....#.',
		'..........................##.........................................................#..',
		'..........................##............................................................',
		'..........................##............................................................',
		'........................................................................................'
	];

	const COLS = 88;
	const ROWS = 38;
	const STEP = 10;
	const WIDTH = COLS * STEP;
	const HEIGHT = ROWS * STEP;

	const landDots: Array<{ x: number; y: number }> = [];
	for (let r = 0; r < MAP_ROWS.length; r++) {
		const row = MAP_ROWS[r];
		for (let c = 0; c < row.length; c++) {
			if (row[c] === '#') {
				landDots.push({ x: c * STEP + STEP / 2, y: r * STEP + STEP / 2 });
			}
		}
	}

	function project(lon: number, lat: number): { x: number; y: number } {
		const c = ((lon + 176) / 352) * (COLS - 1);
		const r = ((78 - lat) / 134) * (ROWS - 1);
		return {
			x: Math.max(12, Math.min(WIDTH - 12, c * STEP + STEP / 2)),
			y: Math.max(12, Math.min(HEIGHT - 12, r * STEP + STEP / 2))
		};
	}

	interface MarkerPoint {
		code: string;
		name: string;
		flag: string;
		count: number;
		share: number;
		x: number;
		y: number;
	}

	let zoom = 1;
	$: denom = Math.max(1, totalOpens || countries.reduce((s, c) => s + c.count, 0));

	$: markers = countries
		.map((c): MarkerPoint | null => {
			const code = c.label.toUpperCase();
			const meta = COUNTRY_META[code];
			if (!meta) return null;
			const pt = project(meta.lon, meta.lat);
			return {
				code,
				name: meta.name,
				flag: countryFlag(code),
				count: c.count,
				share: Math.round((c.count / denom) * 100),
				x: pt.x,
				y: pt.y
			};
		})
		.filter((m): m is MarkerPoint => m !== null);

	$: effectiveCode = activeCode ?? (markers.length > 0 ? markers[0].code : null);
	$: activeMarker = markers.find((m) => m.code === effectiveCode) ?? null;

	$: viewW = WIDTH / zoom;
	$: viewH = HEIGHT / zoom;
	$: focusX = activeMarker && zoom > 1 ? activeMarker.x : WIDTH / 2;
	$: focusY = activeMarker && zoom > 1 ? activeMarker.y : HEIGHT / 2;
	$: viewX = Math.max(0, Math.min(WIDTH - viewW, focusX - viewW / 2));
	$: viewY = Math.max(0, Math.min(HEIGHT - viewH, focusY - viewH / 2));

	$: tooltipLeftPct = activeMarker ? ((activeMarker.x - viewX) / viewW) * 100 : 50;
	$: tooltipTopPct = activeMarker ? ((activeMarker.y - viewY) / viewH) * 100 : 50;
	$: tooltipFlipX = tooltipLeftPct > 62;
	$: tooltipFlipY = tooltipTopPct > 65;

	function zoomIn() {
		zoom = Math.min(2.2, Number((zoom + 0.4).toFixed(1)));
	}
	function zoomOut() {
		zoom = Math.max(1, Number((zoom - 0.4).toFixed(1)));
	}
</script>

<div class="map-wrap">
	<div class="map-shell">
		<svg
			class="world-svg"
			viewBox={`${viewX} ${viewY} ${viewW} ${viewH}`}
			preserveAspectRatio="xMidYMid meet"
			role="img"
			aria-label="Global visit distribution dot map"
		>
			<g class="land-dots">
				{#each landDots as dot}
					<circle cx={dot.x} cy={dot.y} r="2.25" />
				{/each}
			</g>

			<g class="beacons">
				{#each markers as m (m.code)}
					{@const isSelected = activeMarker?.code === m.code}
					<g
						class="beacon"
						class:selected={isSelected}
						transform={`translate(${m.x}, ${m.y})`}
						role="button"
						tabindex="0"
						aria-label={`${m.name}: ${m.count} opens (${m.share}%)`}
						on:mouseenter={() => onSelect(m.code)}
						on:focus={() => onSelect(m.code)}
						on:click={() => onSelect(m.code)}
						on:keydown={(e) => {
							if (e.key === 'Enter' || e.key === ' ') {
								e.preventDefault();
								onSelect(m.code);
							}
						}}
					>
						<circle class="beacon-halo" r={isSelected ? 15 : 11} />
						<circle class="beacon-ring" r={isSelected ? 7.5 : 5.8} />
						<circle class="beacon-core" r={isSelected ? 3.8 : 3} />
					</g>
				{/each}
			</g>
		</svg>

		{#if activeMarker}
			<div
				class="map-popover desktop-popover"
				class:flip-x={tooltipFlipX}
				class:flip-y={tooltipFlipY}
				style={`left:${Math.max(8, Math.min(92, tooltipLeftPct))}%;top:${Math.max(14, Math.min(86, tooltipTopPct))}%`}
			>
				<div class="pop-head">
					<span class="pop-flag" aria-hidden="true">{activeMarker.flag}</span>
					<span class="pop-name">{activeMarker.name}</span>
				</div>
				<div class="pop-metrics">
					<strong class="pop-count">{activeMarker.count.toLocaleString()}</strong>
					<span class="pop-share">{activeMarker.share}% share</span>
				</div>
			</div>
		{:else}
			<div class="map-empty-pill">No regional opens recorded yet</div>
		{/if}

		<div class="zoom-stack" aria-label="Map zoom controls">
			<button
				type="button"
				class="zoom-btn"
				aria-label="Zoom in"
				disabled={zoom >= 2.2}
				on:click={zoomIn}
			>
				+
			</button>
			<button
				type="button"
				class="zoom-btn"
				aria-label="Zoom out"
				disabled={zoom <= 1}
				on:click={zoomOut}
			>
				−
			</button>
		</div>
	</div>

	{#if activeMarker}
		<div class="mobile-bar" aria-live="polite">
			<div class="pop-head mobile-head">
				<span class="pop-flag" aria-hidden="true">{activeMarker.flag}</span>
				<span class="pop-name">{activeMarker.name}</span>
			</div>
			<div class="pop-metrics">
				<strong class="pop-count mobile-count">{activeMarker.count.toLocaleString()}</strong>
				<span class="pop-share">{activeMarker.share}% share</span>
			</div>
		</div>
	{/if}
</div>

<style>
	.map-wrap {
		width: 100%;
		max-width: 100%;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: 0.55rem;
	}
	.map-shell {
		position: relative;
		width: 100%;
		max-width: 100%;
		min-width: 0;
		aspect-ratio: 88 / 38;
		overflow: hidden;
		border-radius: 16px;
		user-select: none;
	}
	.world-svg {
		width: 100%;
		max-width: 100%;
		height: 100%;
		display: block;
		transition: all 280ms var(--md-ease-emphasized);
	}
	.land-dots circle {
		fill: var(--md-outline);
		opacity: 0.72;
	}
	.beacon {
		cursor: pointer;
		outline: none;
	}
	.beacon-halo {
		fill: var(--md-primary-bright);
		opacity: 0.16;
		transition:
			r 200ms var(--md-ease-spring),
			opacity 200ms var(--md-ease-emphasized);
	}
	.beacon-ring {
		fill: var(--md-surface-container);
		stroke: var(--md-primary-bright);
		stroke-width: 1.8;
		opacity: 0.92;
		transition: r 200ms var(--md-ease-spring);
	}
	.beacon-core {
		fill: var(--md-primary-bright);
		transition: r 200ms var(--md-ease-spring);
	}
	.beacon.selected .beacon-halo {
		opacity: 0.28;
	}
	.beacon.selected .beacon-ring {
		fill: var(--md-primary-container);
		stroke-width: 2.2;
	}
	.beacon:focus-visible .beacon-ring {
		stroke: var(--md-on-surface);
		stroke-width: 2.5;
	}

	.map-popover {
		position: absolute;
		z-index: 4;
		pointer-events: none;
		transform: translate(14px, -50%);
		min-width: 142px;
		padding: 0.65rem 0.85rem;
		border-radius: 14px;
		background: var(--md-surface-container-high);
		border: 1px solid var(--md-outline);
		box-shadow: var(--md-elevation-3);
		backdrop-filter: blur(10px);
		transition:
			left 200ms var(--md-ease-emphasized),
			top 200ms var(--md-ease-emphasized);
	}
	.map-popover.flip-x {
		transform: translate(calc(-100% - 14px), -50%);
	}
	.map-popover.flip-y {
		transform: translate(14px, -95%);
	}
	.map-popover.flip-x.flip-y {
		transform: translate(calc(-100% - 14px), -95%);
	}
	.pop-head {
		display: flex;
		align-items: center;
		gap: 0.45rem;
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
		margin-bottom: 0.2rem;
	}
	.pop-flag {
		font-size: 0.95rem;
		line-height: 1;
	}
	.pop-name {
		font-weight: 500;
		color: var(--md-on-surface);
		white-space: nowrap;
	}
	.pop-metrics {
		display: flex;
		align-items: baseline;
		gap: 0.5rem;
	}
	.pop-count {
		font-size: 1.35rem;
		font-weight: 700;
		line-height: 1.1;
		color: var(--md-on-surface);
		font-variant-numeric: tabular-nums;
	}
	.pop-share {
		font-size: 0.72rem;
		font-weight: 600;
		color: var(--success);
		padding: 0.12rem 0.42rem;
		border-radius: 999px;
		background: var(--md-success-container);
	}

	.map-empty-pill {
		position: absolute;
		right: 0.75rem;
		bottom: 0.75rem;
		font-size: 0.76rem;
		color: var(--md-on-surface-variant);
		background: var(--md-surface-container-low);
		border: 1px solid var(--md-outline-variant);
		padding: 0.3rem 0.65rem;
		border-radius: 999px;
	}

	.zoom-stack {
		position: absolute;
		left: 0.5rem;
		bottom: 0.5rem;
		display: flex;
		flex-direction: column;
		background: var(--md-surface-container-low);
		border: 1px solid var(--md-outline-variant);
		border-radius: 12px;
		overflow: hidden;
		box-shadow: var(--md-elevation-1);
	}
	.zoom-btn {
		width: 30px;
		height: 30px;
		border: none;
		background: transparent;
		color: var(--md-primary-bright);
		font-size: 1rem;
		font-weight: 600;
		line-height: 1;
		display: grid;
		place-items: center;
		transition: background-color 140ms var(--md-ease-emphasized);
	}
	.zoom-btn + .zoom-btn {
		border-top: 1px solid var(--md-outline-variant);
	}
	.zoom-btn:hover:not(:disabled) {
		background: var(--md-state-hover);
	}
	.zoom-btn:disabled {
		opacity: 0.35;
		cursor: default;
	}

	.mobile-bar {
		display: none;
	}

	@media (max-width: 640px) {
		.desktop-popover {
			display: none;
		}
		.mobile-bar {
			display: flex;
			align-items: center;
			justify-content: space-between;
			gap: 0.75rem;
			padding: 0.55rem 0.85rem;
			border-radius: 12px;
			background: var(--md-surface-container-low);
			border: 1px solid var(--md-outline-variant);
		}
		.mobile-head {
			margin-bottom: 0;
			min-width: 0;
		}
		.mobile-head .pop-name {
			overflow: hidden;
			text-overflow: ellipsis;
		}
		.mobile-count {
			font-size: 1.05rem;
		}
		.zoom-stack {
			left: 0.35rem;
			bottom: 0.35rem;
			border-radius: 10px;
		}
		.zoom-btn {
			width: 28px;
			height: 28px;
			font-size: 0.92rem;
		}
		.map-empty-pill {
			right: 0.5rem;
			bottom: 0.5rem;
			font-size: 0.7rem;
			padding: 0.22rem 0.55rem;
		}
	}
</style>
