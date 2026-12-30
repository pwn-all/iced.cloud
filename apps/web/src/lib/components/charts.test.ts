import { mount, tick, unmount } from 'svelte';
import { afterEach, expect, it, vi } from 'vitest';
import RadarChart from './RadarChart.svelte';
import VisitsAreaChart from './VisitsAreaChart.svelte';
import WorldDotMap, { countryFlag, countryName } from './WorldDotMap.svelte';

let app: Record<string, unknown>;
afterEach(async () => { await unmount(app); });
const readout = () => document.querySelector('[aria-live=polite]')?.textContent!.replace(/\s+/g, ' ').trim();
const slot = (ts: number, opens: number, blocked: number) => ({
	ts, opens, blocked, shortLabel: ts + 'h', fullLabel: ts + ':00 UTC', showTick: ts !== 2
});

it('scales for blocked visits but highlights peak opens until the pointer selects another bucket', async () => {
	app = mount(VisitsAreaChart, { target: document.body, props: {
		slots: [slot(1, 0, 19), slot(2, 8, 0), slot(3, 5, 2)]
	} });
	const svg = document.querySelector('svg')!;
	// The first bucket is at the baseline for opens and near the top for blocks.
	const firstY = (series: string) => Number(svg.querySelector(series)!.getAttribute('d')!.split(' ')[0].split(',')[1]);
	expect(firstY('.blocked-line')).toBeLessThan(firstY('.opens-line'));
	const ticks = [...svg.querySelectorAll('text')].map((t) => t.textContent);
	expect(ticks).toContain('20');
	expect(ticks).not.toContain('2h');
	expect(ticks).toContain('3h');
	expect(readout()).toBe('2:00 UTC · 8 opens');
	vi.spyOn(svg, 'getBoundingClientRect').mockReturnValue(new DOMRect(100, 0, 260, 98));
	for (const [clientX, expected] of [[100, '1:00 UTC · 0 opens · 19 blocked'], [360, '3:00 UTC · 5 opens · 2 blocked']] as const) {
		svg.dispatchEvent(new MouseEvent('pointermove', { clientX }));
		await tick();
		expect(readout()).toBe(expected);
	}
	svg.dispatchEvent(new Event('pointerleave'));
	await tick();
	expect(readout()).toBe('2:00 UTC · 8 opens');
});

it('centers a single bucket and omits the blocked series when there are no blocks', () => {
	app = mount(VisitsAreaChart, { target: document.body, props: { slots: [slot(1, 6, 0)] } });
	expect(readout()).toBe('1:00 UTC · 6 opens');
	const [guide] = document.querySelectorAll('line');
	const midpoint = (Number(guide.getAttribute('x1')) + Number(guide.getAttribute('x2'))) / 2;
	expect(Number(document.querySelector('circle')?.getAttribute('cx'))).toBe(midpoint);
	expect(document.querySelector('.blocked-line')).toBeNull();
});

it('limits the radar to six platforms, scales vertices by count and links the legend to hover', async () => {
	const items = ['Long platform name', 'Linux', 'iOS', 'Mac', 'Windows', 'Android', 'Other']
		.map((label, i) => ({ label, count: [6, 3, 1, 0, 0, 0, 100][i] }));
	app = mount(RadarChart, { target: document.body, props: { items } });
	const legend = document.querySelectorAll('li');
	expect(legend).toHaveLength(6);
	expect(document.body.textContent).not.toContain('Other');
	expect(legend[0].textContent).toContain('Long platform name');
	expect(legend[0].textContent).toContain('60%');
	expect(legend[1].textContent).toContain('30%');
	expect(document.querySelector('text')?.textContent).toContain('Long platf…');
	const spoke = document.querySelector('line')!;
	const cx = Number(spoke.getAttribute('x1')), cy = Number(spoke.getAttribute('y1'));
	const radii = document.querySelector('polygon')!.getAttribute('points')!.split(' ').map((point) => {
		const [x, y] = point.split(',').map(Number);
		return Math.hypot(x - cx, y - cy);
	});
	expect(radii[1]).toBeCloseTo(radii[0] / 2, 1);
	legend[1].dispatchEvent(new MouseEvent('mouseenter'));
	await tick();
	expect(document.querySelector('text.active')?.textContent).toBe('Linux');
	legend[1].dispatchEvent(new MouseEvent('mouseleave'));
	await tick();
	expect(document.querySelector('text.active')).toBeNull();
	const vertex = document.querySelector('svg g')!;
	vertex.dispatchEvent(new MouseEvent('mouseenter'));
	await tick();
	expect(document.querySelector('li.active')).toBe(legend[0]);
	vertex.dispatchEvent(new MouseEvent('mouseleave'));
	await tick();
	expect(document.querySelector('li.active')).toBeNull();
});

it('displays zero shares without drawing a degenerate polygon', () => {
	app = mount(RadarChart, { target: document.body, props: { items: [{ label: 'Linux', count: 0 }] } });
	expect(document.querySelector('li .leg-pct')?.textContent).toBe('0%');
	expect(document.querySelector('polygon')).toBeNull();
});

it('counts unmapped visits in the share and makes mapped regions selectable by keyboard and pointer', () => {
	const onSelect = vi.fn();
	const countries = [{ label: 'ca', count: 2 }, { label: 'NZ', count: 3 }, { label: 'unknown', count: 5 }];
	app = mount(WorldDotMap, { target: document.body, props: { countries, onSelect } });
	expect(readout()).toContain('Canada');
	expect(readout()).toContain('20% share');
	const markers = document.querySelectorAll('svg [role=button]');
	expect(markers).toHaveLength(2);
	expect(markers[1].getAttribute('aria-label')).toBe('New Zealand: 3 opens (30%)');
	for (const key of ['Tab', 'Enter', ' ']) {
		markers[1].dispatchEvent(new KeyboardEvent('keydown', { key }));
	}
	markers[0].dispatchEvent(new Event('focus'));
	markers[1].dispatchEvent(new MouseEvent('mouseenter'));
	markers[0].dispatchEvent(new MouseEvent('click', { bubbles: true }));
	expect(onSelect.mock.calls).toEqual([['NZ'], ['NZ'], ['CA'], ['NZ'], ['CA']]);
});

it('zooms towards the selected region without panning beyond the world or overshooting the limits', async () => {
	const countries = [{ label: 'CA', count: 2 }, { label: 'NZ', count: 3 }];
	app = mount(WorldDotMap, { target: document.body, props: { countries, activeCode: 'NZ', totalOpens: 12 } });
	expect(readout()).toContain('New Zealand');
	expect(readout()).toContain('25% share');
	const view = () => document.querySelector('svg')!.getAttribute('viewBox')!.split(' ').map(Number);
	const initial = view();
	const [more, less] = document.querySelectorAll('button');
	expect(less.disabled).toBe(true);
	for (let i = 0; i < 3; i++) { more.click(); await tick(); }
	expect(more.disabled).toBe(true);
	const [x, y, width, height] = view();
	expect(width).toBeCloseTo(initial[2] / 2.2);
	expect(x + width).toBeCloseTo(initial[2]);
	expect(y + height).toBeCloseTo(initial[3]);
	for (let i = 0; i < 3; i++) { less.click(); await tick(); }
	expect(less.disabled).toBe(true);
	expect(view()).toEqual(initial);
});

it('offers a readable fallback for missing coordinates without placing an invented marker', () => {
	app = mount(WorldDotMap, { target: document.body, props: { countries: [{ label: 'AF', count: 1 }] } });
	expect(countryName('af')).toBe('Afghanistan');
	expect(countryName('zz')).toBe('ZZ');
	expect(countryFlag('unknown')).toBe('🌐');
	expect(document.querySelector('svg [role=button]')).toBeNull();
	expect(document.body.textContent).toContain('No regional opens recorded yet');
});
