import { expect, it } from 'vitest';
import { setLocale, t } from './index';

it('shows English link errors and keeps missing keys readable', () => {
	setLocale('en');
	expect(t('links.geoBlocked')).toBe('This link is not available in your region.');
	expect(t('links.missing')).toBe('links.missing');
});
