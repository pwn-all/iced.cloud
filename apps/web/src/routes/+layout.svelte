<script lang="ts">
	import '../app.css';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { applyThemeMode, loadThemeMode } from '@lib/theme';
	import {
		OG_IMAGE_ALT,
		OG_IMAGE_HEIGHT,
		OG_IMAGE_URL,
		OG_IMAGE_WIDTH,
		resolveRouteSeo
	} from '@lib/seo';

	$: seo = resolveRouteSeo(page.url.pathname);
	$: jsonLdTag = seo.jsonLd
		? `<script type="application/ld+json">${seo.jsonLd}<` + `/script>`
		: '';

	onMount(() => {
		const theme = loadThemeMode();
		applyThemeMode(theme);
		const mq = window.matchMedia('(prefers-color-scheme: light)');
		const onChange = () => {
			if (loadThemeMode() === 'system') applyThemeMode('system');
		};
		mq.addEventListener('change', onChange);
		return () => mq.removeEventListener('change', onChange);
	});
</script>

<svelte:head>
	{#if !seo.suppressTitle}
		<title>{seo.title}</title>
		<meta name="description" content={seo.description} />
		<meta name="robots" content={seo.robots} />
		{#if seo.canonicalUrl}
			<link rel="canonical" href={seo.canonicalUrl} />
		{/if}
		<meta property="og:site_name" content="iced.cloud" />
		<meta property="og:locale" content="en_US" />
		<meta property="og:type" content={seo.ogType} />
		<meta property="og:title" content={seo.title} />
		<meta property="og:description" content={seo.description} />
		{#if seo.canonicalUrl}
			<meta property="og:url" content={seo.canonicalUrl} />
		{/if}
		<meta property="og:image" content={OG_IMAGE_URL} />
		<meta property="og:image:width" content={OG_IMAGE_WIDTH} />
		<meta property="og:image:height" content={OG_IMAGE_HEIGHT} />
		<meta property="og:image:alt" content={OG_IMAGE_ALT} />
		<meta name="twitter:card" content="summary_large_image" />
		<meta name="twitter:title" content={seo.title} />
		<meta name="twitter:description" content={seo.description} />
		<meta name="twitter:image" content={OG_IMAGE_URL} />
		<meta name="twitter:image:alt" content={OG_IMAGE_ALT} />
		{#if jsonLdTag}
			<!-- eslint-disable-next-line svelte/no-at-html-tags -->
			{@html jsonLdTag}
		{/if}
	{/if}
</svelte:head>

<div class="app-shell">
	<main class="main-content">
		<slot />
	</main>

	<footer class="footer-wrap">
		<nav class="footer" aria-label="Footer navigation">
			{#if page.url.pathname !== '/'}
				<a href="/">Home</a>
				<span class="dot" aria-hidden="true">·</span>
			{/if}
			<a href="/security">Security</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href="/privacy">Privacy</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href="/terms">Terms</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href="/terms#disclaimer">Disclaimer</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href="/ai">AI / API</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href="/abuse">Report Abuse</a>
		</nav>
		<p class="footer-disclaimer">
			iced.cloud is an independent, ephemeral utility provided &ldquo;as is&rdquo;. The site operator
			does not endorse, verify, or assume any responsibility or liability for user-generated links,
			third-party destinations, or encrypted P2P file transfers &mdash; use at your own risk.
			<a href="/terms#disclaimer">Read full disclaimer</a>.
		</p>
	</footer>
</div>

<style>
	.app-shell {
		min-height: 100vh;
		min-height: 100dvh;
		display: flex;
		flex-direction: column;
	}

	.main-content {
		flex: 1;
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		padding: 2rem 1.25rem 2.25rem;
	}

	.footer-wrap {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.35rem;
		padding: 0.75rem 1rem 1.35rem;
	}

	.footer {
		display: flex;
		justify-content: center;
		align-items: center;
		gap: 0.25rem 0.5rem;
		font-size: 0.8rem;
		color: var(--md-on-surface-variant);
		flex-wrap: wrap;
	}

	.footer-disclaimer {
		max-width: 680px;
		margin: 0;
		text-align: center;
		font-size: 0.71rem;
		line-height: 1.5;
		color: var(--md-on-surface-variant);
		opacity: 0.76;
		padding: 0 0.5rem;
	}

	.footer-disclaimer a {
		color: var(--md-on-surface-variant);
		text-decoration: underline;
		text-underline-offset: 2px;
	}

	.footer-disclaimer a:hover {
		color: var(--md-primary-bright);
	}

	.footer a {
		display: inline-flex;
		align-items: center;
		min-height: var(--target-size);
		color: var(--md-on-surface-variant);
		padding: 0 0.6rem;
		border-radius: 999px;
		transition:
			color 160ms var(--md-ease-emphasized),
			background-color 160ms var(--md-ease-emphasized);
	}

	.footer a:hover {
		color: var(--md-primary-bright);
		background: var(--md-state-hover);
	}

	.dot {
		opacity: 0.35;
	}

	@media (max-width: 480px) {
		.dot {
			display: none;
		}
	}
</style>
