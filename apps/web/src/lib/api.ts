export interface ApiErrorPayload {
	error: {
		code: string;
		message: string;
		details?: Record<string, unknown>;
	};
}

export class ApiClientError extends Error {
	code: string;
	status: number;
	details?: Record<string, unknown>;

	constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
		super(message);
		this.name = 'ApiClientError';
		this.status = status;
		this.code = code;
		this.details = details;
	}
}

const API_BASE_STORAGE_KEY = 'iced_api_base_url';
const COMPILE_TIME_DEFAULT_API_BASE = (
	(import.meta.env?.VITE_DEFAULT_API_BASE as string | undefined) ?? ''
)
	.trim()
	.replace(/\/+$/, '');

/** The CSP of the server build allows API requests to its own origin only. */
export const CAN_CHOOSE_BACKEND = typeof __ICED_STATIC_PAGES__ === 'boolean' && __ICED_STATIC_PAGES__;

export function isStaticStandaloneBuild(): boolean {
	return COMPILE_TIME_DEFAULT_API_BASE.length > 0;
}

export function normalizeApiBaseUrl(raw: string): string | null {
	const trimmed = raw.trim().replace(/\/+$/, '');
	if (!trimmed) return '';
	try {
		const u = new URL(trimmed);
		// Not [::1]: a content security policy cannot allow an IPv6 address.
		const isLocal = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
		if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLocal)) {
			return null;
		}
		if (u.username || u.password) return null;
		return u.origin;
	} catch {
		return null;
	}
}

// This tab's backend. A choice made in another tab must not send the tokens
// of a room or page that is open here to a different server.
let activeApiBase: string | null = null;

export function getApiBaseUrl(): string {
	if (typeof window === 'undefined') return COMPILE_TIME_DEFAULT_API_BASE;
	activeApiBase ??= storedApiBaseUrl();
	return activeApiBase;
}

function storedApiBaseUrl(): string {
	try {
		const stored = window.localStorage.getItem(API_BASE_STORAGE_KEY);
		if (stored !== null) {
			const norm = normalizeApiBaseUrl(stored);
			if (norm !== null) return norm;
		}
	} catch {
		// storage blocked
	}
	return COMPILE_TIME_DEFAULT_API_BASE;
}

export function setApiBaseUrl(raw: string): string {
	const norm = normalizeApiBaseUrl(raw);
	if (norm === null) {
		throw new Error('Backend URL must be a valid https:// origin (or http://localhost).');
	}
	activeApiBase = norm;
	if (typeof window !== 'undefined') {
		try {
			if (!norm && !COMPILE_TIME_DEFAULT_API_BASE) {
				window.localStorage.removeItem(API_BASE_STORAGE_KEY);
			} else {
				window.localStorage.setItem(API_BASE_STORAGE_KEY, norm);
			}
		} catch {
			// ignore
		}
	}
	return norm;
}

export function resetApiBaseUrl(): string {
	activeApiBase = COMPILE_TIME_DEFAULT_API_BASE;
	if (typeof window !== 'undefined') {
		try {
			window.localStorage.removeItem(API_BASE_STORAGE_KEY);
		} catch {
			// ignore
		}
	}
	return COMPILE_TIME_DEFAULT_API_BASE;
}

export function resolveApiUrl(path: string, base = getApiBaseUrl()): string {
	if (/^https?:\/\//i.test(path)) return path;
	return base ? `${base}${path}` : path;
}

export function resolveSignalingWsUrl(base = getApiBaseUrl()): string {
	if (base) {
		const u = new URL(base);
		const proto = u.protocol === 'https:' ? 'wss:' : 'ws:';
		return `${proto}//${u.host}/api/v1/signaling`;
	}
	const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
	return `${proto}//${window.location.host}/api/v1/signaling`;
}

export async function apiRequest<T>(
	path: string,
	options: {
		method?: string;
		body?: unknown;
		csrfToken?: string;
		signal?: AbortSignal;
		/** Backend that owns the room or link. Defaults to the selected one. */
		base?: string;
	} = {}
): Promise<T> {
	const headers: Record<string, string> = {};
	if (options.body !== undefined) {
		headers['Content-Type'] = 'application/json';
	}
	if (options.csrfToken) {
		headers['X-CSRF-Token'] = options.csrfToken;
	}

	const res = await fetch(resolveApiUrl(path, options.base), {
		method: options.method ?? 'GET',
		signal: options.signal,
		headers,
		credentials: 'include',
		body: options.body !== undefined ? JSON.stringify(options.body) : undefined
	});

	const text = await res.text();
	let parsed: unknown = null;
	try {
		parsed = text ? JSON.parse(text) : null;
	} catch {
		parsed = null;
	}

	if (!res.ok) {
		const err = (parsed as ApiErrorPayload | null)?.error;
		throw new ApiClientError(
			res.status,
			err?.code ?? 'INTERNAL_ERROR',
			err?.message ?? `Request failed (${res.status})`,
			err?.details
		);
	}

	return parsed as T;
}

export interface PowChallenge {
	challenge_id: string;
	operation: string;
	resource_id: string;
	client_session: string;
	salt_hex: string;
	difficulty_bits: number;
	expires_at_unix: number;
	signature_hex: string;
}

export interface PowSolution {
	challenge: PowChallenge;
	nonce: number;
}

export interface CountryOption {
	code: string;
	name: string;
}

export function countryFlagEmoji(code: string): string {
	const up = code.toUpperCase();
	if (!/^[A-Z]{2}$/.test(up)) return '🌐';
	return String.fromCodePoint(0x1f1e6 + up.charCodeAt(0) - 65, 0x1f1e6 + up.charCodeAt(1) - 65);
}

export const ISO_COUNTRIES: CountryOption[] = [
	{ code: 'AF', name: 'Afghanistan' },
	{ code: 'AL', name: 'Albania' },
	{ code: 'DZ', name: 'Algeria' },
	{ code: 'AD', name: 'Andorra' },
	{ code: 'AO', name: 'Angola' },
	{ code: 'AG', name: 'Antigua and Barbuda' },
	{ code: 'AR', name: 'Argentina' },
	{ code: 'AM', name: 'Armenia' },
	{ code: 'AU', name: 'Australia' },
	{ code: 'AT', name: 'Austria' },
	{ code: 'AZ', name: 'Azerbaijan' },
	{ code: 'BS', name: 'Bahamas' },
	{ code: 'BH', name: 'Bahrain' },
	{ code: 'BD', name: 'Bangladesh' },
	{ code: 'BB', name: 'Barbados' },
	{ code: 'BY', name: 'Belarus' },
	{ code: 'BE', name: 'Belgium' },
	{ code: 'BZ', name: 'Belize' },
	{ code: 'BJ', name: 'Benin' },
	{ code: 'BT', name: 'Bhutan' },
	{ code: 'BO', name: 'Bolivia' },
	{ code: 'BA', name: 'Bosnia and Herzegovina' },
	{ code: 'BW', name: 'Botswana' },
	{ code: 'BR', name: 'Brazil' },
	{ code: 'BN', name: 'Brunei' },
	{ code: 'BG', name: 'Bulgaria' },
	{ code: 'BF', name: 'Burkina Faso' },
	{ code: 'BI', name: 'Burundi' },
	{ code: 'CV', name: 'Cabo Verde' },
	{ code: 'KH', name: 'Cambodia' },
	{ code: 'CM', name: 'Cameroon' },
	{ code: 'CA', name: 'Canada' },
	{ code: 'CF', name: 'Central African Republic' },
	{ code: 'TD', name: 'Chad' },
	{ code: 'CL', name: 'Chile' },
	{ code: 'CN', name: 'China' },
	{ code: 'CO', name: 'Colombia' },
	{ code: 'KM', name: 'Comoros' },
	{ code: 'CG', name: 'Congo' },
	{ code: 'CD', name: 'Congo (DRC)' },
	{ code: 'CR', name: 'Costa Rica' },
	{ code: 'CI', name: "Côte d'Ivoire" },
	{ code: 'HR', name: 'Croatia' },
	{ code: 'CU', name: 'Cuba' },
	{ code: 'CY', name: 'Cyprus' },
	{ code: 'CZ', name: 'Czechia' },
	{ code: 'DK', name: 'Denmark' },
	{ code: 'DJ', name: 'Djibouti' },
	{ code: 'DM', name: 'Dominica' },
	{ code: 'DO', name: 'Dominican Republic' },
	{ code: 'EC', name: 'Ecuador' },
	{ code: 'EG', name: 'Egypt' },
	{ code: 'SV', name: 'El Salvador' },
	{ code: 'GQ', name: 'Equatorial Guinea' },
	{ code: 'ER', name: 'Eritrea' },
	{ code: 'EE', name: 'Estonia' },
	{ code: 'SZ', name: 'Eswatini' },
	{ code: 'ET', name: 'Ethiopia' },
	{ code: 'FJ', name: 'Fiji' },
	{ code: 'FI', name: 'Finland' },
	{ code: 'FR', name: 'France' },
	{ code: 'GA', name: 'Gabon' },
	{ code: 'GM', name: 'Gambia' },
	{ code: 'GE', name: 'Georgia' },
	{ code: 'DE', name: 'Germany' },
	{ code: 'GH', name: 'Ghana' },
	{ code: 'GR', name: 'Greece' },
	{ code: 'GD', name: 'Grenada' },
	{ code: 'GT', name: 'Guatemala' },
	{ code: 'GN', name: 'Guinea' },
	{ code: 'GW', name: 'Guinea-Bissau' },
	{ code: 'GY', name: 'Guyana' },
	{ code: 'HT', name: 'Haiti' },
	{ code: 'HN', name: 'Honduras' },
	{ code: 'HK', name: 'Hong Kong' },
	{ code: 'HU', name: 'Hungary' },
	{ code: 'IS', name: 'Iceland' },
	{ code: 'IN', name: 'India' },
	{ code: 'ID', name: 'Indonesia' },
	{ code: 'IR', name: 'Iran' },
	{ code: 'IQ', name: 'Iraq' },
	{ code: 'IE', name: 'Ireland' },
	{ code: 'IL', name: 'Israel' },
	{ code: 'IT', name: 'Italy' },
	{ code: 'JM', name: 'Jamaica' },
	{ code: 'JP', name: 'Japan' },
	{ code: 'JO', name: 'Jordan' },
	{ code: 'KZ', name: 'Kazakhstan' },
	{ code: 'KE', name: 'Kenya' },
	{ code: 'KI', name: 'Kiribati' },
	{ code: 'KP', name: 'North Korea' },
	{ code: 'KR', name: 'South Korea' },
	{ code: 'KW', name: 'Kuwait' },
	{ code: 'KG', name: 'Kyrgyzstan' },
	{ code: 'LA', name: 'Laos' },
	{ code: 'LV', name: 'Latvia' },
	{ code: 'LB', name: 'Lebanon' },
	{ code: 'LS', name: 'Lesotho' },
	{ code: 'LR', name: 'Liberia' },
	{ code: 'LY', name: 'Libya' },
	{ code: 'LI', name: 'Liechtenstein' },
	{ code: 'LT', name: 'Lithuania' },
	{ code: 'LU', name: 'Luxembourg' },
	{ code: 'MO', name: 'Macao' },
	{ code: 'MG', name: 'Madagascar' },
	{ code: 'MW', name: 'Malawi' },
	{ code: 'MY', name: 'Malaysia' },
	{ code: 'MV', name: 'Maldives' },
	{ code: 'ML', name: 'Mali' },
	{ code: 'MT', name: 'Malta' },
	{ code: 'MH', name: 'Marshall Islands' },
	{ code: 'MR', name: 'Mauritania' },
	{ code: 'MU', name: 'Mauritius' },
	{ code: 'MX', name: 'Mexico' },
	{ code: 'FM', name: 'Micronesia' },
	{ code: 'MD', name: 'Moldova' },
	{ code: 'MC', name: 'Monaco' },
	{ code: 'MN', name: 'Mongolia' },
	{ code: 'ME', name: 'Montenegro' },
	{ code: 'MA', name: 'Morocco' },
	{ code: 'MZ', name: 'Mozambique' },
	{ code: 'MM', name: 'Myanmar' },
	{ code: 'NA', name: 'Namibia' },
	{ code: 'NR', name: 'Nauru' },
	{ code: 'NP', name: 'Nepal' },
	{ code: 'NL', name: 'Netherlands' },
	{ code: 'NZ', name: 'New Zealand' },
	{ code: 'NI', name: 'Nicaragua' },
	{ code: 'NE', name: 'Niger' },
	{ code: 'NG', name: 'Nigeria' },
	{ code: 'MK', name: 'North Macedonia' },
	{ code: 'NO', name: 'Norway' },
	{ code: 'OM', name: 'Oman' },
	{ code: 'PK', name: 'Pakistan' },
	{ code: 'PW', name: 'Palau' },
	{ code: 'PS', name: 'Palestine' },
	{ code: 'PA', name: 'Panama' },
	{ code: 'PG', name: 'Papua New Guinea' },
	{ code: 'PY', name: 'Paraguay' },
	{ code: 'PE', name: 'Peru' },
	{ code: 'PH', name: 'Philippines' },
	{ code: 'PL', name: 'Poland' },
	{ code: 'PT', name: 'Portugal' },
	{ code: 'PR', name: 'Puerto Rico' },
	{ code: 'QA', name: 'Qatar' },
	{ code: 'RO', name: 'Romania' },
	{ code: 'RU', name: 'Russia' },
	{ code: 'RW', name: 'Rwanda' },
	{ code: 'KN', name: 'Saint Kitts and Nevis' },
	{ code: 'LC', name: 'Saint Lucia' },
	{ code: 'VC', name: 'Saint Vincent and the Grenadines' },
	{ code: 'WS', name: 'Samoa' },
	{ code: 'SM', name: 'San Marino' },
	{ code: 'ST', name: 'Sao Tome and Principe' },
	{ code: 'SA', name: 'Saudi Arabia' },
	{ code: 'SN', name: 'Senegal' },
	{ code: 'RS', name: 'Serbia' },
	{ code: 'SC', name: 'Seychelles' },
	{ code: 'SL', name: 'Sierra Leone' },
	{ code: 'SG', name: 'Singapore' },
	{ code: 'SK', name: 'Slovakia' },
	{ code: 'SI', name: 'Slovenia' },
	{ code: 'SB', name: 'Solomon Islands' },
	{ code: 'SO', name: 'Somalia' },
	{ code: 'ZA', name: 'South Africa' },
	{ code: 'SS', name: 'South Sudan' },
	{ code: 'ES', name: 'Spain' },
	{ code: 'LK', name: 'Sri Lanka' },
	{ code: 'SD', name: 'Sudan' },
	{ code: 'SR', name: 'Suriname' },
	{ code: 'SE', name: 'Sweden' },
	{ code: 'CH', name: 'Switzerland' },
	{ code: 'SY', name: 'Syria' },
	{ code: 'TW', name: 'Taiwan' },
	{ code: 'TJ', name: 'Tajikistan' },
	{ code: 'TZ', name: 'Tanzania' },
	{ code: 'TH', name: 'Thailand' },
	{ code: 'TL', name: 'Timor-Leste' },
	{ code: 'TG', name: 'Togo' },
	{ code: 'TO', name: 'Tonga' },
	{ code: 'TT', name: 'Trinidad and Tobago' },
	{ code: 'TN', name: 'Tunisia' },
	{ code: 'TR', name: 'Turkey' },
	{ code: 'TM', name: 'Turkmenistan' },
	{ code: 'TV', name: 'Tuvalu' },
	{ code: 'UG', name: 'Uganda' },
	{ code: 'UA', name: 'Ukraine' },
	{ code: 'AE', name: 'United Arab Emirates' },
	{ code: 'GB', name: 'United Kingdom' },
	{ code: 'US', name: 'United States' },
	{ code: 'UY', name: 'Uruguay' },
	{ code: 'UZ', name: 'Uzbekistan' },
	{ code: 'VU', name: 'Vanuatu' },
	{ code: 'VA', name: 'Vatican City' },
	{ code: 'VE', name: 'Venezuela' },
	{ code: 'VN', name: 'Vietnam' },
	{ code: 'YE', name: 'Yemen' },
	{ code: 'ZM', name: 'Zambia' },
	{ code: 'ZW', name: 'Zimbabwe' }
];

export const OS_PLATFORMS: Array<{ id: string; label: string }> = [
	{ id: 'windows', label: 'Windows' },
	{ id: 'macos', label: 'macOS' },
	{ id: 'linux', label: 'Linux' },
	{ id: 'android', label: 'Android' },
	{ id: 'ios', label: 'iPhone / iPadOS' },
	{ id: 'other', label: 'Other / Unknown' }
];

export function formatBytes(bytes: number): string {
	if (bytes === 0) return '0 B';
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
	const val = bytes / Math.pow(1024, i);
	return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function formatDuration(seconds: number): string {
	if (seconds <= 0) return '0s';
	const h = Math.floor(seconds / 3600);
	const m = Math.floor((seconds % 3600) / 60);
	const s = Math.floor(seconds % 60);
	if (h > 0) return `${h}h ${m}m`;
	if (m > 0) return `${m}m ${s}s`;
	return `${s}s`;
}
