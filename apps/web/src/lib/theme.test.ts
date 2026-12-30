import { afterEach, expect, it, vi } from 'vitest';
import { applyThemeMode, loadThemeMode } from './theme';

afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	localStorage.clear();
	document.documentElement.removeAttribute('data-theme');
});

it('applies a theme when the browser blocks storage', () => {
	vi.spyOn(window, 'localStorage', 'get').mockImplementation(() => {
		throw new DOMException('Access is denied.', 'SecurityError');
	});
	expect(loadThemeMode()).toBe('system');
	applyThemeMode('light');
	expect(document.documentElement.getAttribute('data-theme')).toBe('light');
});

it('keeps the system preference across changes in the browser color scheme', () => {
	localStorage.setItem('iced_theme_mode', 'invalid');
	expect(loadThemeMode()).toBe('system');
	vi.stubGlobal('matchMedia', (q: string) => ({ matches: q === '(prefers-color-scheme: light)' }));
	applyThemeMode('system');
	expect(localStorage.getItem('iced_theme_mode')).toBe('system');
	expect(document.documentElement.dataset.theme).toBe('light');
	vi.stubGlobal('matchMedia', () => ({ matches: false }));
	applyThemeMode(loadThemeMode());
	expect(document.documentElement.dataset.theme).toBe('dark');
	applyThemeMode('light');
	expect(loadThemeMode()).toBe('light');
	expect(document.documentElement.dataset.theme).toBe('light');
});
