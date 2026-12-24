<script lang="ts">
	import { onMount } from 'svelte';
	import { apiRequest, ApiClientError, formatDuration } from '@lib/api';
	import { appPath } from '@lib/paths';

	interface UserLink {
		id: string;
		status: string;
		expires_at: string;
		remaining_seconds: number;
		successful_opens: number;
		max_opens: number | null;
	}

	let links: UserLink[] = [];
	let csrfToken = '';
	let loading = true;
	let errorMsg = '';
	let rotatedUrl = '';

	onMount(async () => {
		try {
			const me = await apiRequest<{ csrf_token: string }>('/api/v1/accounts/me');
			csrfToken = me.csrf_token;
			const res = await apiRequest<{ links: UserLink[] }>('/api/v1/accounts/links');
			links = res.links;
		} catch (err) {
			errorMsg = !(err instanceof ApiClientError)
				? 'Failed to load links.'
				: err.status === 401
					? 'Please sign in at /account to view your link history.'
					: err.message;
		} finally {
			loading = false;
		}
	});

	async function rotateKey(id: string) {
		errorMsg = '';
		try {
			const res = await apiRequest<{ admin_url: string }>(
				`/api/v1/manage/links/${id}/rotate-key`,
				{ method: 'POST', csrfToken }
			);
			rotatedUrl = res.admin_url;
		} catch (err) {
			errorMsg =
				err instanceof ApiClientError && err.status < 500
					? err.message
					: `The server did not answer, so the private management link of #${id} may no longer work. Press Reissue Key again to get a new one.`;
		}
	}

	async function removeLink(id: string) {
		if (!confirm(`Delete link #${id} permanently?`)) return;
		errorMsg = '';
		try {
			await apiRequest(`/api/v1/manage/links/${id}`, { method: 'DELETE', csrfToken });
			links = links.filter((l) => l.id !== id);
		} catch (err) {
			errorMsg = err instanceof ApiClientError ? err.message : 'Failed to delete link.';
		}
	}
</script>

<section class="page-shell">
	<header class="page-head">
		<div class="page-identity">
			<div class="page-title-row">
				<span class="status-pill accent"><span class="status-dot"></span>HISTORY</span>
				<h1 class="page-title">My Links</h1>
			</div>
			<p class="page-sub">
				<span>{links.length} link{links.length === 1 ? '' : 's'}</span>
				<span class="sub-sep">·</span>
				<span>Reissue management keys or delete anytime</span>
			</p>
		</div>
		<div class="page-actions">
			<a href={appPath('/account')} class="btn btn-sm">Account</a>
			<a href={appPath('/')} class="btn btn-primary btn-sm">New Link</a>
		</div>
	</header>

	{#if errorMsg}<div class="alert alert-error">{errorMsg}</div>{/if}
	{#if rotatedUrl}
		<div class="alert alert-warning">
			<div>
				<strong>Reissued management link (save now):</strong><br />
				<code class="mono-id">{rotatedUrl}</code>
			</div>
		</div>
	{/if}

	<article class="exec-card wrap-card">
		<div class="card-head">
			<h2 class="card-title">Active &amp; Recent Links</h2>
			<span class="muted-tag">{links.length} total</span>
		</div>

		{#if loading}
			<p class="muted">Loading your links...</p>
		{:else if links.length === 0}
			<p class="muted">No active or recently expired links found.</p>
		{:else}
			<div class="list">
				{#each links as link}
					<div class="item">
						<div class="item-info">
							<div class="item-top">
								<strong class="mono-id">#{link.id}</strong>
								<span class="status-pill" class:active={link.status === 'active'}>
									<span class="status-dot"></span>
									{link.status}
								</span>
							</div>
							<div class="muted">
								Opens: {link.successful_opens}{link.max_opens ? ` / ${link.max_opens}` : ''} ·
								Remaining: {formatDuration(link.remaining_seconds)}
							</div>
						</div>
						<div class="row">
							<button type="button" class="btn md-btn-tonal btn-sm" on:click={() => rotateKey(link.id)}>
								Reissue Key
							</button>
							<button type="button" class="btn btn-danger btn-sm" on:click={() => removeLink(link.id)}>
								Delete
							</button>
						</div>
					</div>
				{/each}
			</div>
		{/if}
	</article>
</section>

<style>
	.wrap-card {
		padding: 1.45rem 1.65rem;
		display: flex;
		flex-direction: column;
		gap: 0.95rem;
	}
	.list {
		display: flex;
		flex-direction: column;
		border-top: 1px solid var(--md-outline-variant);
	}
	.item {
		padding: 0.85rem 0.35rem;
		border-bottom: 1px solid var(--md-outline-variant);
		border-radius: 10px;
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 1rem;
		flex-wrap: wrap;
		transition: background-color 140ms var(--md-ease-emphasized);
	}
	.item:last-child {
		border-bottom: none;
	}
	.item:hover {
		background: var(--md-state-hover);
	}
	.item-info {
		display: flex;
		flex-direction: column;
		gap: 0.25rem;
	}
	.item-top {
		display: flex;
		align-items: center;
		gap: 0.55rem;
	}
	.row {
		display: flex;
		gap: 0.45rem;
	}
	.muted {
		color: var(--md-on-surface-variant);
		font-size: 0.82rem;
	}
</style>
