import { mount, unmount } from 'svelte';
import { expect, it } from 'vitest';
import MaterialIcons from './MaterialIcons.svelte';

it.each(['upload', 'download'] as const)('points the %s arrow in the transfer direction', async (name) => {
	const app = mount(MaterialIcons, { target: document.body, props: { name, size: 16 } });
	const svg = document.querySelector('svg')!;
	expect(svg.getAttribute('aria-hidden')).toBe('true');
	expect(svg.getAttribute('width')).toBe('16');
	expect(svg.getAttribute('height')).toBe('16');
	const [, left, , tip, , right] = svg.querySelector('polyline')!.getAttribute('points')!.split(' ').map(Number);
	expect(left).toBe(right);
	if (name === 'upload') expect(tip).toBeLessThan(left);
	else expect(tip).toBeGreaterThan(left);
	await unmount(app);
});

it.each(['pause', 'play'] as const)('distinguishes the %s control at the default size', async (name) => {
	const app = mount(MaterialIcons, { target: document.body, props: { name } });
	const svg = document.querySelector('svg')!;
	expect(svg.getAttribute('width')).toBe('20');
	expect(svg.querySelectorAll('rect')).toHaveLength(name === 'pause' ? 2 : 0);
	expect(svg.querySelectorAll('polygon')).toHaveLength(name === 'play' ? 1 : 0);
	await unmount(app);
});
