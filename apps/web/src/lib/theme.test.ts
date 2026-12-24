import { afterEach, expect, it, vi } from 'vitest';
import { applyThemeMode, loadThemeMode } from './theme';

afterEach(() => { vi.restoreAllMocks(); });

it('applies a theme when the browser blocks storage', () => {
	vi.spyOn(window, 'localStorage', 'get').mockImplementation(() => {
		throw new DOMException('Access is denied.', 'SecurityError');
	});
	expect(loadThemeMode()).toBe('system');
	applyThemeMode('light');
	expect(document.documentElement.getAttribute('data-theme')).toBe('light');
});
