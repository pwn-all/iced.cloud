import { building } from '$app/env';
import { CAN_CHOOSE_BACKEND } from '@lib/api';

export interface RouteSeo {
	title: string;
	description: string;
	canonicalUrl: string | null;
	robots: string;
	ogType: 'website' | 'article';
	jsonLd: string | null;
	suppressTitle?: boolean;
}

const SITE_ORIGIN = 'https://iced.cloud';

/** The address of the server behind this page. Pages that are built in advance cannot know it. */
export const siteOrigin = (url: Pick<URL, 'origin'>) => (building || CAN_CHOOSE_BACKEND ? SITE_ORIGIN : url.origin);

/** The documents are written for iced.cloud. On another server they have to name that one. */
export const forSite = (text: string, url: Pick<URL, 'origin'>) => text.replaceAll(SITE_ORIGIN, siteOrigin(url));

export const OG_IMAGE_PATH = '/og-image.jpg';
export const OG_IMAGE_WIDTH = '1344';
export const OG_IMAGE_HEIGHT = '756';
export const OG_IMAGE_ALT =
	'iced.cloud — Ephemeral URL Shortener and Post-Quantum P2P File Sharing';

function safeJsonLd(data: unknown): string {
	// Escape `<` so JSON-LD can never break out of a `<script>` tag
	return JSON.stringify(data).replace(/</g, '\\u003c');
}

function buildCoreGraph() {
	return [
		{
			'@type': 'Organization',
			'@id': `${SITE_ORIGIN}/#organization`,
			name: 'iced.cloud',
			url: SITE_ORIGIN,
			logo: `${SITE_ORIGIN}/favicon.svg`
		},
		{
			'@type': 'WebSite',
			'@id': `${SITE_ORIGIN}/#website`,
			url: SITE_ORIGIN,
			name: 'iced.cloud',
			description:
				'Privacy-first ephemeral URL shortener and zero-storage post-quantum end-to-end encrypted P2P file sharing.',
			publisher: { '@id': `${SITE_ORIGIN}/#organization` }
		},
		{
			'@type': 'WebApplication',
			'@id': `${SITE_ORIGIN}/#app`,
			name: 'iced.cloud',
			url: SITE_ORIGIN,
			applicationCategory: 'SecurityApplication',
			operatingSystem: 'Any (Web Browser)',
			isAccessibleForFree: true,
			offers: {
				'@type': 'Offer',
				price: '0',
				priceCurrency: 'USD'
			},
			featureList: [
				'Envelope-encrypted ephemeral URL shortening with auto-expiry and one-time links',
				'Server-side GeoIP, Tor, VPN, and OS access policies',
				'5-layer anti-phishing and anti-malware URL screening',
				'Zero-storage direct WebRTC P2P file and folder sharing',
				'Hybrid post-quantum end-to-end encryption (SPAKE2 + X25519 + ML-KEM-768 + XChaCha20-Poly1305)',
				'Machine-readable AI agent instructions (/llms.txt and /llms-full.txt)'
			],
			publisher: { '@id': `${SITE_ORIGIN}/#organization` }
		}
	];
}

function buildBreadcrumb(name: string, path: string) {
	return {
		'@type': 'BreadcrumbList',
		itemListElement: [
			{
				'@type': 'ListItem',
				position: 1,
				name: 'Home',
				item: `${SITE_ORIGIN}/`
			},
			{
				'@type': 'ListItem',
				position: 2,
				name,
				item: `${SITE_ORIGIN}${path}`
			}
		]
	};
}

/** `origin` is the address that serves the page: search engines drop a site that names another one as its own. */
export function resolveRouteSeo(rawPathname: string, origin = SITE_ORIGIN): RouteSeo {
	const seo = routeSeo(rawPathname);
	return {
		...seo,
		canonicalUrl: seo.canonicalUrl?.replace(SITE_ORIGIN, origin) ?? null,
		jsonLd: seo.jsonLd?.replaceAll(SITE_ORIGIN, origin) ?? null
	};
}

function routeSeo(rawPathname: string): RouteSeo {
	const pathname = rawPathname === '/' ? '/' : rawPathname.replace(/\/+$/, '');

	// Hidden admin routes manage their own anti-enumeration title & noindex tag
	if (pathname === '/admin/setup' || pathname.endsWith('/admin')) {
		return {
			title: 'iced.cloud',
			description: 'Privacy-first ephemeral URL shortening and P2P file sharing.',
			canonicalUrl: null,
			robots: 'noindex, nofollow',
			ogType: 'website',
			jsonLd: null,
			suppressTitle: true
		};
	}

	// Ephemeral link/room shells & account routes: generic safe OG for previews, strictly noindex
	if (
		pathname === '/l' ||
		pathname === '/f' ||
		pathname === '/account' ||
		pathname === '/account/links'
	) {
		return {
			title: 'iced.cloud — Freeze. Share. Disappear.',
			description:
				'Privacy-first ephemeral URL shortening and direct end-to-end encrypted P2P file sharing.',
			canonicalUrl: null,
			robots: 'noindex, nofollow',
			ogType: 'website',
			jsonLd: null
		};
	}

	switch (pathname) {
		case '/':
			return {
				title: 'iced.cloud — Ephemeral URL Shortener & Post-Quantum P2P File Sharing',
				description:
					'Freeze, share, and disappear. Create envelope-encrypted auto-expiring short links with GeoIP/Tor/VPN controls and transfer files directly browser-to-browser with hybrid post-quantum E2EE (X25519 + ML-KEM-768). Zero tracking, zero file storage.',
				canonicalUrl: `${SITE_ORIGIN}/`,
				robots: 'index, follow',
				ogType: 'website',
				jsonLd: safeJsonLd({
					'@context': 'https://schema.org',
					'@graph': buildCoreGraph()
				})
			};

		case '/link':
			return {
				title: 'Ephemeral URL Shortener — iced.cloud',
				description:
					'Shorten URLs with envelope encryption, automatic expiry, one-time open limits, GeoIP/Tor/VPN/OS access policies, tracking parameter removal, and 5-layer anti-phishing defense.',
				canonicalUrl: `${SITE_ORIGIN}/link`,
				robots: 'index, follow',
				ogType: 'website',
				jsonLd: safeJsonLd({
					'@context': 'https://schema.org',
					'@graph': [...buildCoreGraph(), buildBreadcrumb('URL Shortener', '/link')]
				})
			};

		case '/file':
			return {
				title: 'Post-Quantum P2P File Sharing — iced.cloud',
				description:
					'Send files and folders directly browser-to-browser over WebRTC DataChannels with zero server storage. End-to-end encrypted in Rust/WASM using SPAKE2 + X25519 + ML-KEM-768 (FIPS 203).',
				canonicalUrl: `${SITE_ORIGIN}/file`,
				robots: 'index, follow',
				ogType: 'website',
				jsonLd: safeJsonLd({
					'@context': 'https://schema.org',
					'@graph': [...buildCoreGraph(), buildBreadcrumb('P2P File Sharing', '/file')]
				})
			};

		case '/security':
			return {
				title: 'Security & Post-Quantum Cryptography — iced.cloud',
				description:
					'Technical architecture of iced.cloud: hybrid X25519 + ML-KEM-768 P2P encryption, SPAKE2 PAKE, envelope-encrypted short links, 5-layer threat defense, and honest security boundaries.',
				canonicalUrl: `${SITE_ORIGIN}/security`,
				robots: 'index, follow',
				ogType: 'article',
				jsonLd: safeJsonLd({
					'@context': 'https://schema.org',
					'@graph': [buildBreadcrumb('Security & Cryptography', '/security')]
				})
			};

		case '/ai':
			return {
				title: 'AI Agent & REST API Guide (llms.txt) — iced.cloud',
				description:
					'Machine-readable documentation (/llms.txt and /llms-full.txt) enabling AI agents and developers to preview, shorten, resolve, and manage ephemeral iced.cloud links with SHA-256 Proof-of-Work.',
				canonicalUrl: `${SITE_ORIGIN}/ai`,
				robots: 'index, follow',
				ogType: 'article',
				jsonLd: safeJsonLd({
					'@context': 'https://schema.org',
					'@graph': [
						{
							'@type': 'TechArticle',
							headline: 'iced.cloud AI Agent & REST API Guide',
							url: `${SITE_ORIGIN}/ai`,
							description:
								'Complete instructions for AI agents and developers to interact with the iced.cloud ephemeral URL shortener API, SHA-256 Mini Proof-of-Work, and safety rules.',
							publisher: { '@id': `${SITE_ORIGIN}/#organization` }
						},
						buildBreadcrumb('AI Agent & API Guide', '/ai')
					]
				})
			};

		case '/privacy':
			return {
				title: 'Privacy Policy — iced.cloud',
				description:
					'Zero third-party trackers, minimal retention limits, envelope-encrypted temporary URLs, and zero server-side file storage on iced.cloud.',
				canonicalUrl: `${SITE_ORIGIN}/privacy`,
				robots: 'index, follow',
				ogType: 'article',
				jsonLd: safeJsonLd({
					'@context': 'https://schema.org',
					'@graph': [buildBreadcrumb('Privacy Policy', '/privacy')]
				})
			};

		case '/terms':
			return {
				title: 'Terms of Service & Disclaimer — iced.cloud',
				description:
					'Disclaimer of operator liability, acceptable use policy, anti-abuse rules, and ephemeral availability terms for iced.cloud.',
				canonicalUrl: `${SITE_ORIGIN}/terms`,
				robots: 'index, follow',
				ogType: 'article',
				jsonLd: safeJsonLd({
					'@context': 'https://schema.org',
					'@graph': [buildBreadcrumb('Terms of Service & Disclaimer', '/terms')]
				})
			};

		case '/abuse':
			return {
				title: 'Report Abuse — iced.cloud',
				description:
					'Report phishing, malware, scam, spam, or illegal content linked via iced.cloud for human moderation review.',
				canonicalUrl: `${SITE_ORIGIN}/abuse`,
				robots: 'index, follow',
				ogType: 'website',
				jsonLd: safeJsonLd({
					'@context': 'https://schema.org',
					'@graph': [buildBreadcrumb('Report Abuse', '/abuse')]
				})
			};

		default:
			return {
				title: 'iced.cloud — Freeze. Share. Disappear.',
				description:
					'Privacy-first ephemeral URL shortening and direct end-to-end encrypted P2P file sharing.',
				canonicalUrl: null,
				robots: 'noindex, nofollow',
				ogType: 'website',
				jsonLd: null
			};
	}
}
