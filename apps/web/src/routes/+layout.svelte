<script lang="ts">
	import '../app.css';
	import { onMount } from 'svelte';
	import { building } from '$app/env';
	import { afterNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import {
		CAN_CHOOSE_BACKEND,
		getApiBaseUrl,
		isStaticStandaloneBuild,
		normalizeApiBaseUrl,
		resetApiBaseUrl,
		setApiBaseUrl
	} from '@lib/api';
	import { applyThemeMode, loadThemeMode } from '@lib/theme';
	import { sweepStaleTempFiles } from '@lib/webrtc/opfsTemp';
	import { appPath, stripBasePath } from '@lib/paths';
	import {
		OG_IMAGE_ALT,
		OG_IMAGE_HEIGHT,
		OG_IMAGE_PATH,
		OG_IMAGE_WIDTH,
		SITE_ORIGIN,
		resolveRouteSeo
	} from '@lib/seo';

	const href = (p: string) => appPath(p);

	// `$:` does not track $app/state.
	let normalizedPath = stripBasePath(page.url.pathname);
	afterNavigate(() => (normalizedPath = stripBasePath(page.url.pathname)));
	// Pages that are built in advance do not know which address will serve them.
	const siteOrigin = building || CAN_CHOOSE_BACKEND ? SITE_ORIGIN : page.url.origin;
	$: seo = resolveRouteSeo(normalizedPath, siteOrigin);
	$: jsonLdTag = seo.jsonLd
		? `<script type="application/ld+json">${seo.jsonLd}<` + `/script>`
		: '';

	let currentApiBase = '';
	let instanceModalOpen = false;
	let instanceInput = '';
	let instanceError = '';
	let instanceStatus = '';
	let testingInstance = false;

	$: activeInstanceLabel = (() => {
		if (!currentApiBase) return 'Same-origin';
		try {
			return new URL(currentApiBase).host;
		} catch {
			return currentApiBase;
		}
	})();

	function openInstanceModal() {
		instanceInput = currentApiBase;
		instanceError = '';
		instanceStatus = '';
		instanceModalOpen = true;
	}

	async function testAndSaveInstance() {
		instanceError = '';
		instanceStatus = '';
		const norm = normalizeApiBaseUrl(instanceInput);
		if (norm === null) {
			instanceError = 'Enter a valid https:// instance origin (or http://localhost for dev).';
			return;
		}
		if (!norm && isStaticStandaloneBuild()) {
			instanceError = 'Standalone static frontend requires an explicit https:// backend URL.';
			return;
		}

		testingInstance = true;
		try {
			const probeUrl = norm ? `${norm}/healthz` : '/healthz';
			const res = await fetch(probeUrl, { method: 'GET', mode: norm ? 'cors' : 'same-origin' });
			if (!res.ok) {
				throw new Error(`Backend responded with HTTP ${res.status}.`);
			}
			currentApiBase = setApiBaseUrl(norm);
			instanceStatus = norm
				? `Connected to ${norm}`
				: 'Switched back to same-origin backend.';
			instanceModalOpen = false;
		} catch (err) {
			instanceError =
				err instanceof Error
					? `Could not reach backend (${err.message}). Ensure the server allows this origin in ICED_ALLOWED_ORIGINS.`
					: 'Could not reach backend.';
		} finally {
			testingInstance = false;
		}
	}

	function handleResetInstance() {
		currentApiBase = resetApiBaseUrl();
		instanceInput = currentApiBase;
		instanceError = '';
		instanceStatus = '';
		instanceModalOpen = false;
	}

	onMount(() => {
		currentApiBase = getApiBaseUrl();
		void sweepStaleTempFiles();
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
		<meta property="og:image" content={siteOrigin + OG_IMAGE_PATH} />
		<meta property="og:image:width" content={OG_IMAGE_WIDTH} />
		<meta property="og:image:height" content={OG_IMAGE_HEIGHT} />
		<meta property="og:image:alt" content={OG_IMAGE_ALT} />
		<meta name="twitter:card" content="summary_large_image" />
		<meta name="twitter:title" content={seo.title} />
		<meta name="twitter:description" content={seo.description} />
		<meta name="twitter:image" content={siteOrigin + OG_IMAGE_PATH} />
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
			{#if normalizedPath !== '/'}
				<a href={href('/')}>Home</a>
				<span class="dot" aria-hidden="true">·</span>
			{/if}
			<a href={href('/security')}>Security</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href={href('/privacy')}>Privacy</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href={href('/terms')}>Terms</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href={href('/terms#disclaimer')}>Disclaimer</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href={href('/ai')}>AI / API</a>
			<span class="dot" aria-hidden="true">·</span>
			<a href={href('/abuse')}>Report Abuse</a>
			{#if CAN_CHOOSE_BACKEND}
				<span class="dot" aria-hidden="true">·</span>
				<button
					type="button"
					class="footer-btn"
					on:click={openInstanceModal}
					title="Configure custom iced.cloud backend instance"
				>
					Backend: {activeInstanceLabel}
				</button>
			{/if}
		</nav>
		<p class="footer-disclaimer">
			iced.cloud is an independent, ephemeral utility provided &ldquo;as is&rdquo;. The site operator
			does not endorse, verify, or assume any responsibility or liability for user-generated links,
			third-party destinations, or encrypted P2P file transfers &mdash; use at your own risk.
			<a href={href('/terms#disclaimer')}>Read full disclaimer</a>.
		</p>
	</footer>
</div>

{#if instanceModalOpen}
	<div
		class="instance-backdrop"
		role="presentation"
		on:click|self={() => (instanceModalOpen = false)}
	>
		<div class="exec-card instance-modal" role="dialog" aria-modal="true" aria-label="Backend instance settings">
			<div class="instance-head">
				<h2>Backend Instance</h2>
				<button
					type="button"
					class="btn btn-sm"
					on:click={() => (instanceModalOpen = false)}
				>
					Close
				</button>
			</div>
			<p class="instance-copy">
				Connect this frontend to any self-hosted <code>iced.cloud</code> API server (for example,
				when running from GitHub Pages or a downloaded static bundle). The target server must list
				this frontend origin in <code>ICED_ALLOWED_ORIGINS</code>.
			</p>
			<form class="instance-form" on:submit|preventDefault={testAndSaveInstance}>
				<label>
					<span class="instance-label">API Server Origin</span>
					<input
						type="url"
						class="field-input"
						bind:value={instanceInput}
						placeholder="https://iced.cloud (leave blank for same-origin)"
					/>
				</label>
				{#if instanceError}
					<div class="alert alert-error" role="alert">{instanceError}</div>
				{/if}
				{#if instanceStatus}
					<div class="alert alert-success" role="status">{instanceStatus}</div>
				{/if}
				<div class="instance-actions">
					<button type="button" class="btn btn-sm" on:click={handleResetInstance}>
						Reset Default
					</button>
					<button type="submit" class="btn btn-primary btn-sm" disabled={testingInstance}>
						{testingInstance ? 'Checking /healthz...' : 'Verify & Connect'}
					</button>
				</div>
			</form>
		</div>
	</div>
{/if}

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

	.footer a,
	.footer-btn {
		display: inline-flex;
		align-items: center;
		min-height: var(--target-size);
		color: var(--md-on-surface-variant);
		padding: 0 0.6rem;
		border-radius: 999px;
		background: transparent;
		border: none;
		font: inherit;
		cursor: pointer;
		transition:
			color 160ms var(--md-ease-emphasized),
			background-color 160ms var(--md-ease-emphasized);
	}

	.footer a:hover,
	.footer-btn:hover {
		color: var(--md-primary-bright);
		background: var(--md-state-hover);
	}

	.dot {
		opacity: 0.35;
	}

	.instance-backdrop {
		position: fixed;
		inset: 0;
		background: rgba(5, 10, 18, 0.72);
		backdrop-filter: blur(6px);
		display: grid;
		place-items: center;
		padding: 1rem;
		z-index: 90;
	}

	.instance-modal {
		width: 100%;
		max-width: 460px;
		padding: 1.35rem 1.5rem;
		display: flex;
		flex-direction: column;
		gap: 0.9rem;
	}

	.instance-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.75rem;
	}

	.instance-head h2 {
		font-size: 1.05rem;
		font-weight: 600;
	}

	.instance-copy {
		font-size: 0.82rem;
		line-height: 1.55;
		color: var(--md-on-surface-variant);
	}

	.instance-form {
		display: flex;
		flex-direction: column;
		gap: 0.75rem;
	}

	.instance-label {
		display: block;
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
		margin-bottom: 0.3rem;
	}

	.instance-actions {
		display: flex;
		justify-content: flex-end;
		gap: 0.5rem;
		flex-wrap: wrap;
	}

	@media (max-width: 480px) {
		.dot {
			display: none;
		}
	}
</style>
