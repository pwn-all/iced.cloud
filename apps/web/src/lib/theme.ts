export type ThemeMode = 'dark' | 'light' | 'system';

const STORAGE_KEY = 'iced_theme_mode';

export function resolveTheme(mode: ThemeMode): 'dark' | 'light' {
	if (mode === 'system') {
		if (typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: light)').matches) {
			return 'light';
		}
		return 'dark';
	}
	return mode;
}

export function loadThemeMode(): ThemeMode {
	if (typeof window === 'undefined') return 'system';
	try {
		const stored = window.localStorage.getItem(STORAGE_KEY);
		if (stored === 'dark' || stored === 'light' || stored === 'system') {
			return stored;
		}
	} catch {
		// storage blocked
	}
	return 'system';
}

export function applyThemeMode(mode: ThemeMode): void {
	if (typeof window === 'undefined') return;
	try {
		window.localStorage.setItem(STORAGE_KEY, mode);
	} catch {
		// storage blocked
	}
	document.documentElement.setAttribute('data-theme', resolveTheme(mode));
}
