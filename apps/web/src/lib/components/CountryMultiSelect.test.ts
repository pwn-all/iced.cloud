import { mount, tick, unmount } from 'svelte';
import { afterEach, expect, it, vi } from 'vitest';
import CountryMultiSelect from './CountryMultiSelect.svelte';

let app: Record<string, unknown>;
const onChange = vi.fn();
const input = () => document.querySelector('input')!;
const options = () => [...document.querySelectorAll<HTMLButtonElement>('[role=option]')];
const active = () => document.getElementById(input().getAttribute('aria-activedescendant')!);
function open(disabled = false) {
	HTMLElement.prototype.scrollIntoView ??= () => {};
	app = mount(CountryMultiSelect, {
		target: document.body, props: { label: 'Allowed countries', selected: ['CA', 'FI'], disabled, onChange }
	});
}
async function search(value: string) {
	input().value = value;
	input().dispatchEvent(new Event('input', { bubbles: true }));
	await tick();
}
async function key(key: string) {
	input().dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
	await tick();
}
afterEach(async () => {
	await unmount(app);
	onChange.mockClear();
});

it('ranks exact codes ahead of prefixes and substrings and wraps the keyboard selection', async () => {
	open();
	await search(' In ');
	const matches = options();
	expect(matches[0].textContent).toContain('India');
	expect(matches[1].textContent).toContain('Indonesia');
	expect(matches.some((m) => m.textContent!.includes('Argentina'))).toBe(true);
	expect(active()).toBe(matches[0]);
	await key('ArrowUp');
	expect(active()).toBe(matches.at(-1));
	await key('ArrowDown');
	expect(active()).toBe(matches[0]);
	await key('Enter');
	expect(onChange).toHaveBeenCalledWith(['CA', 'FI', 'IN']);
	expect(input().value).toBe('');
	expect(document.activeElement).toBe(input());
	await key('Escape');
	expect(input().getAttribute('aria-expanded')).toBe('false');
	expect(document.querySelector('[role=listbox]')).toBeNull();
});

it('can deselect by option, chip or empty backspace and clear the whole list', async () => {
	open();
	await search('Canada');
	const [canada] = options();
	expect(canada.getAttribute('aria-selected')).toBe('true');
	canada.click();
	await tick();
	expect(onChange).toHaveBeenNthCalledWith(1, ['FI']);
	await key('Backspace');
	expect(onChange).toHaveBeenNthCalledWith(2, ['CA']);
	document.querySelector<HTMLButtonElement>('[aria-label="Remove Canada"]')!.click();
	expect(onChange).toHaveBeenNthCalledWith(3, ['FI']);
	[...document.querySelectorAll('button')].find((b) => b.textContent!.includes('Clear (2)'))!.click();
	expect(onChange).toHaveBeenNthCalledWith(4, []);
});

it('does not select a stale result and closes on Tab, outside press or focus loss', async () => {
	open();
	await search('aus');
	options()[1].dispatchEvent(new MouseEvent('mouseenter'));
	await tick();
	expect(active()?.textContent).toContain('Austria');
	await search('zzzz');
	expect(document.body.textContent).toContain('No matching countries');
	await key('Enter');
	await key('Backspace');
	expect(onChange).not.toHaveBeenCalled();
	await key('Tab');
	expect(input().getAttribute('aria-expanded')).toBe('false');
	document.querySelector<HTMLButtonElement>('[aria-label="Open country selector"]')!.click();
	await tick();
	expect(input().getAttribute('aria-expanded')).toBe('true');
	document.body.dispatchEvent(new Event('pointerdown', { bubbles: true }));
	await tick();
	expect(input().getAttribute('aria-expanded')).toBe('false');
	await search('Iceland');
	expect(options()).toHaveLength(1);
	input().blur();
	await tick();
	expect(options()).toHaveLength(0);
});

it('locks all edits while the opposite country list is active', async () => {
	open(true);
	expect(input().disabled).toBe(true);
	expect(input().placeholder).toContain('opposite country list');
	expect(document.querySelectorAll('button:enabled')).toHaveLength(0);
	await key('Backspace');
	expect(onChange).not.toHaveBeenCalled();
});
