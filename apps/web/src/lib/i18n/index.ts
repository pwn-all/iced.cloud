export type Locale = 'en';

const dictionaries: Record<Locale, Record<string, string>> = {
	en: {
		brand: 'iced.cloud',
		tagline: 'Freeze. Share. Disappear.',
		'selector.files': 'File Sharing',
		'selector.links': 'Link Shortener',
		'selector.hint': 'Drag the snowflake left or right, click a side, or use arrow keys',
		'files.drop': 'Drop files or folders here',
		'files.selectFiles': 'Select files',
		'files.selectFolder': 'Select folder',
		'links.placeholder': 'https://example.com',
		'links.continue': 'Continue',
		'links.freeze': 'Freeze',
		'links.meltedTitle': 'This link has melted.',
		'links.meltedSubtitle': 'This link has expired or is no longer available.',
		'links.geoBlocked': 'This link is not available in your region.',
		'links.keepSecretWarning':
			'Keep your private link secret. Anyone with this key can manage your link.',
		'room.frozenTitle': 'Room temporarily frozen',
		'room.frozenMessage':
			'Three unsuccessful authentication attempts have been detected. New connections have been suspended to protect your transfer.'
	}
};

let currentLocale: Locale = 'en';

export function t(key: string): string {
	return dictionaries[currentLocale]?.[key] ?? key;
}

export function setLocale(locale: Locale): void {
	currentLocale = locale;
}
