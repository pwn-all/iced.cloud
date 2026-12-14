<script lang="ts">
	import { page } from '$app/state';
	import { appPath } from '@lib/paths';
	import SnowflakeIcon from '@lib/components/SnowflakeIcon.svelte';
</script>

<section class="err-panel exec-card">
	<span class="status-pill"><span class="status-dot"></span>HTTP {page.status}</span>
	<div class="icon">
		<SnowflakeIcon size={32} />
	</div>
	<h1>{page.status === 404 ? 'Page not found' : `Error ${page.status}`}</h1>
	<p class="muted">
		{page.error?.message || 'This page does not exist or has already melted away.'}
	</p>
	<a href={appPath('/')} class="btn btn-primary btn-sm">Return to iced.cloud</a>
</section>

<style>
	.err-panel {
		max-width: 420px;
		width: 100%;
		padding: 1.75rem;
		text-align: center;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.8rem;
	}
	h1 {
		font-size: 1.2rem;
		font-weight: 600;
		letter-spacing: -0.02em;
	}
	.icon {
		color: var(--md-primary-bright);
	}
	.muted {
		color: var(--md-on-surface-variant);
		font-size: 0.85rem;
	}
</style>
