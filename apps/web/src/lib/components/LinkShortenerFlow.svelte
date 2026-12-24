<script lang="ts">
	import { fade } from 'svelte/transition';
	import { apiRequest, ApiClientError, OS_PLATFORMS, type PowSolution } from '@lib/api';
	import { appPath } from '@lib/paths';
	import {
		generateClientSession,
		solvePowInWorker,
		type PowChallengeEnvelope
	} from '@lib/powClient';
	import CountryMultiSelect from './CountryMultiSelect.svelte';
	import FreezeOverlay from './FreezeOverlay.svelte';
	import MaterialIcons from './MaterialIcons.svelte';
	import QrModal from './QrModal.svelte';
	import SettingsModal from './SettingsModal.svelte';
	import { t } from '@lib/i18n';

	export let onBack: () => void;

	interface PreviewResponse {
		cleaned_url: string;
		removed_tracking_params: string[];
		is_http: boolean;
		warnings: string[];
		has_sensitive_params: boolean;
		max_lifetime_days?: number;
	}

	interface CreateResponse {
		id: string;
		public_url: string;
		admin_url: string;
		admin_secret: string;
		cleaned_url: string;
		removed_tracking_params: string[];
		expires_at: string;
		max_expires_at: string;
		max_opens: number | null;
		warnings: string[];
	}

	let step: 'input' | 'settings' | 'created' = 'input';
	let rawUrl = '';
	let preview: PreviewResponse | null = null;
	let created: CreateResponse | null = null;

	// Policies
	let geoAllow: string[] = [];
	let geoBlock: string[] = [];
	let blockTor = false;
	let blockVpn = false;
	let allowedOs: string[] = OS_PLATFORMS.map((o) => o.id);
	let maxOpensInput: number | string | null = null;
	let customExpiryLocal = '';
	let allowExternalScan = false;
	let settingsOpen = false;

	export function handleEscape(): boolean {
		if (qrModal.open) {
			qrModal = { ...qrModal, open: false };
			return true;
		}
		if (settingsOpen) {
			settingsOpen = false;
			return true;
		}
		// The page shows the only copy of the private link. Leaving it takes a button.
		if (step === 'created') return true;
		if (step === 'settings') {
			step = 'input';
			return true;
		}
		onBack();
		return true;
	}

	let loading = false;
	let freezing = false;
	let errorMsg = '';
	let copiedWhich: '' | 'public' | 'admin' = '';
	let qrModal: {
		open: boolean;
		url: string;
		title: string;
		subtitle: string;
		warning: string;
		filename: string;
	} = {
		open: false,
		url: '',
		title: '',
		subtitle: '',
		warning: '',
		filename: 'iced-link-qr.svg'
	};

	function openQr(kind: 'public' | 'admin') {
		if (!created) return;
		if (kind === 'public') {
			qrModal = {
				open: true,
				url: created.public_url,
				title: `Link #${created.id}`,
				subtitle: 'Scan to open shortened link',
				warning: '',
				filename: `iced-link-${created.id}.svg`
			};
		} else {
			qrModal = {
				open: true,
				url: created.admin_url,
				title: `Private Admin #${created.id}`,
				subtitle: 'Private analytics & management capability',
				warning: t('links.keepSecretWarning'),
				filename: `iced-admin-${created.id}.svg`
			};
		}
	}

	$: allowDisabled = geoBlock.length > 0;
	$: blockDisabled = geoAllow.length > 0;
	$: maxLifetimeDays = preview?.max_lifetime_days ?? 1;
	$: maxLifetimeShort = maxLifetimeDays === 1 ? '24h' : `${maxLifetimeDays}d`;
	$: maxLifetimeVerbose = maxLifetimeDays === 1 ? '24h' : `${maxLifetimeDays} days`;

	$: hasCustomSettings =
		geoAllow.length > 0 ||
		geoBlock.length > 0 ||
		blockTor ||
		blockVpn ||
		allowedOs.length < OS_PLATFORMS.length ||
		(maxOpensInput !== null && String(maxOpensInput).trim() !== '') ||
		customExpiryLocal !== '' ||
		allowExternalScan;

	async function handleContinue() {
		errorMsg = '';
		loading = true;
		const url = rawUrl.trim();
		try {
			const checked = await apiRequest<PreviewResponse>('/api/v1/links/preview', {
				method: 'POST',
				body: { url }
			});
			// The field stays editable. Freeze only an address the user has reviewed.
			if (rawUrl.trim() !== url) return;
			preview = checked;
			step = 'settings';
		} catch (err) {
			errorMsg = err instanceof ApiClientError ? err.message : 'Unable to validate URL.';
		} finally {
			loading = false;
		}
	}

	function toggleOs(id: string) {
		if (allowedOs.includes(id)) {
			if (allowedOs.length > 1) {
				allowedOs = allowedOs.filter((o) => o !== id);
			}
		} else {
			allowedOs = [...allowedOs, id];
		}
	}

	async function handleFreeze() {
		if (freezing) return;
		errorMsg = '';
		freezing = true;
		const started = performance.now();

		try {
			let maxOpens: number | null = null;
			if (maxOpensInput !== null && maxOpensInput !== '') {
				const rawStr = String(maxOpensInput).trim();
				if (rawStr !== '') {
					const parsed = Number(rawStr);
					if (!Number.isInteger(parsed) || parsed < 1 || parsed > 10_000_000) {
						throw new Error('Maximum opens must be a whole number between 1 and 10,000,000.');
					}
					maxOpens = parsed;
				}
			}

			let expiresAt: string | null = null;
			if (customExpiryLocal) {
				const dt = new Date(customExpiryLocal);
				if (Number.isNaN(dt.getTime())) {
					throw new Error('Invalid expiration date and time.');
				}
				expiresAt = dt.toISOString();
			}

			// Dynamic zero-restart Proof-of-Work challenge for link creation
			const clientSession = generateClientSession();
			const chEnv = await apiRequest<PowChallengeEnvelope>('/api/v1/links/create-challenge', {
				method: 'POST',
				body: { client_session: clientSession }
			});
			let pow: PowSolution | undefined = undefined;
			if (chEnv.required && chEnv.challenge) {
				pow = await solvePowInWorker(chEnv.challenge);
			}

			const res = await apiRequest<CreateResponse>('/api/v1/links', {
				method: 'POST',
				body: {
					url: rawUrl.trim(),
					geo_allow_countries: geoAllow,
					geo_block_countries: geoBlock,
					block_tor: blockTor,
					block_vpn: blockVpn,
					allowed_os: allowedOs,
					max_opens: maxOpens,
					expires_at: expiresAt,
					allow_external_scan_of_sensitive_url: Boolean(
						preview?.has_sensitive_params && allowExternalScan
					),
					client_session: clientSession,
					pow
				}
			});

			const elapsed = performance.now() - started;
			const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
			if (!reduced && elapsed < 220) {
				await new Promise((r) => setTimeout(r, 220 - elapsed));
			}

			created = res;
			step = 'created';
		} catch (err) {
			errorMsg =
				err instanceof ApiClientError
					? err.message
					: err instanceof Error
						? err.message
						: 'Failed to freeze link.';
		} finally {
			freezing = false;
		}
	}

	async function copyText(text: string, which: 'public' | 'admin') {
		try {
			await navigator.clipboard.writeText(text);
			copiedWhich = which;
			setTimeout(() => {
				if (copiedWhich === which) copiedWhich = '';
			}, 2000);
		} catch {
			errorMsg = 'Clipboard access denied. Select and copy the link manually.';
		}
	}
</script>

<FreezeOverlay active={freezing} label="Freezing link & verifying safety..." />
<QrModal
	open={qrModal.open}
	url={qrModal.url}
	title={qrModal.title}
	subtitle={qrModal.subtitle}
	warning={qrModal.warning}
	filename={qrModal.filename}
	onClose={() => (qrModal = { ...qrModal, open: false })}
/>

<SettingsModal
	open={settingsOpen}
	title="Link Settings"
	subtitle="Expiration, geo-blocking, network & OS policies · Applied immediately"
	maxWidth={620}
	onClose={() => (settingsOpen = false)}
>
	<div class="grid-2">
		<label class="field-block">
			<span class="label">Delete after X opens (optional)</span>
			<input
				type="number"
				min="1"
				max="10000000"
				class="field-input"
				bind:value={maxOpensInput}
				placeholder="Unlimited within lifetime"
			/>
		</label>
		<label class="field-block">
			<span class="label">Delete at date &amp; time (max {maxLifetimeVerbose})</span>
			<input type="datetime-local" class="field-input" bind:value={customExpiryLocal} />
		</label>
	</div>

	<div class="grid-2">
		<CountryMultiSelect
			label="Allow only these countries"
			selected={geoAllow}
			disabled={allowDisabled}
			disabledPlaceholder="Clear blocked countries to enable"
			onChange={(next) => (geoAllow = next)}
		/>

		<CountryMultiSelect
			label="Block these countries"
			selected={geoBlock}
			disabled={blockDisabled}
			disabledPlaceholder="Clear allowed countries to enable"
			onChange={(next) => (geoBlock = next)}
		/>
	</div>

	<div class="grid-2">
		<label class="md-switch-row">
			<span class="md-switch-copy">
				<span class="md-switch-title">Block Tor exit nodes</span>
				<span class="md-switch-sub">Reject Tor exit network traffic</span>
			</span>
			<span class="md-switch">
				<input type="checkbox" role="switch" bind:checked={blockTor} />
				<span class="md-switch-track"><span class="md-switch-thumb"></span></span>
			</span>
		</label>

		<label class="md-switch-row">
			<span class="md-switch-copy">
				<span class="md-switch-title">Block VPNs</span>
				<span class="md-switch-sub">Reject commercial VPN proxies</span>
			</span>
			<span class="md-switch">
				<input type="checkbox" role="switch" bind:checked={blockVpn} />
				<span class="md-switch-track"><span class="md-switch-thumb"></span></span>
			</span>
		</label>
	</div>

	<div class="section-row">
		<span class="label">Allowed operating systems</span>
		<div class="chip-grid os-grid">
			{#each OS_PLATFORMS as os}
				<button
					type="button"
					class="md-chip"
					class:selected={allowedOs.includes(os.id)}
					aria-pressed={allowedOs.includes(os.id)}
					on:click={() => toggleOs(os.id)}
				>
					{#if allowedOs.includes(os.id)}<MaterialIcons name="check" size={14} />{/if}
					<span>{os.label}</span>
				</button>
			{/each}
		</div>
	</div>

	{#if preview?.has_sensitive_params}
		<label class="md-switch-row">
			<span class="md-switch-copy">
				<span class="md-switch-title">Scan signed URL externally</span>
				<span class="md-switch-sub">URL contains signed/token parameters; local checks run automatically</span>
			</span>
			<span class="md-switch">
				<input type="checkbox" role="switch" bind:checked={allowExternalScan} />
				<span class="md-switch-track"><span class="md-switch-thumb"></span></span>
			</span>
		</label>
	{/if}
</SettingsModal>

<section class="panel md-card" inert={freezing} aria-busy={freezing}>
	<div class="panel-header">
		<div class="title-group">
			<span class="title-icon"><MaterialIcons name="link" size={20} /></span>
			<div>
				<h2>Link Shortener</h2>
				<p class="subtitle">
					{step === 'input'
						? 'Paste a destination URL to sanitize and protect'
						: step === 'settings'
							? 'Review destination and freeze your link'
							: 'Your link is frozen and ready to share'}
				</p>
			</div>
		</div>
		{#if step !== 'created'}
			<button
				type="button"
				class="md-icon-btn settings-trigger"
				aria-label="Link settings"
				title="Expiration & access policy settings"
				on:click={() => (settingsOpen = true)}
			>
				<MaterialIcons name="settings" size={19} />
				{#if hasCustomSettings}
					<span class="settings-dot" aria-hidden="true"></span>
				{/if}
			</button>
		{/if}
	</div>

	{#if errorMsg}
		<div class="alert alert-error" role="alert">
			<MaterialIcons name="warning" size={18} />
			<span>{errorMsg}</span>
		</div>
	{/if}

	{#if step === 'input'}
		<form class="url-row" on:submit|preventDefault={handleContinue} in:fade={{ duration: 180 }}>
			<input
				type="url"
				class="field-input"
				bind:value={rawUrl}
				maxlength="2048"
				on:input={() => {
					preview = null;
					allowExternalScan = false;
				}}
				placeholder={t('links.placeholder')}
				aria-label="Destination URL"
				required
			/>
			<button type="submit" class="btn btn-primary" disabled={loading || !rawUrl.trim()}>
				<span>{loading ? 'Checking...' : t('links.continue')}</span>
				<MaterialIcons name="arrow_forward" size={18} />
			</button>
		</form>
	{:else if step === 'settings' && preview}
		<div class="step-body" in:fade={{ duration: 180 }}>
			<div class="preview-box md-card-tonal">
				<span class="label">Cleaned destination URL</span>
				<code class="mono-id url-clean">{preview.cleaned_url}</code>
				{#if preview.removed_tracking_params.length > 0}
					<p class="muted">
						Stripped tracking parameters: <strong>{preview.removed_tracking_params.join(', ')}</strong>
					</p>
				{/if}
				{#each preview.warnings as w}
					<div class="alert alert-warning" role="status">
						<MaterialIcons name="warning" size={18} />
						<span>{w}</span>
					</div>
				{/each}
			</div>

			<div class="policy-summary">
				<button type="button" class="summary-pill" on:click={() => (settingsOpen = true)}>
					<MaterialIcons name="settings" size={14} />
					<span>
						{#if hasCustomSettings}
							{[
								maxOpensInput !== null && String(maxOpensInput).trim() !== ''
									? `Max ${maxOpensInput} opens`
									: '',
								customExpiryLocal ? 'Custom expiry' : '',
								geoAllow.length > 0 ? `Allow ${geoAllow.length} countries` : '',
								geoBlock.length > 0 ? `Block ${geoBlock.length} countries` : '',
								blockTor ? 'No Tor' : '',
								blockVpn ? 'No VPN' : '',
								allowedOs.length < OS_PLATFORMS.length ? `${allowedOs.length} OS` : '',
								preview?.has_sensitive_params && allowExternalScan ? 'External scan' : ''
							]
								.filter(Boolean)
								.join(' · ')}
						{:else}
							Default policies ({maxLifetimeShort} · all countries &amp; platforms)
						{/if}
					</span>
				</button>
			</div>

			<div class="actions">
				<button type="button" class="btn md-btn-text" on:click={() => (step = 'input')}>Edit URL</button>
				<button type="button" class="btn btn-primary" disabled={freezing} on:click={handleFreeze}>
					<MaterialIcons name="shield" size={18} />
					<span>{t('links.freeze')} Link</span>
				</button>
			</div>
		</div>
	{:else if step === 'created' && created}
		<div class="result-stack" in:fade={{ duration: 180 }}>
			<div class="link-box md-card-tonal">
				<span class="label">Public Link</span>
				<div class="copy-row">
					<code class="mono-id public-url">{created.public_url}</code>
					<div class="btn-pair">
						<button
							type="button"
							class="btn md-btn-tonal btn-sm"
							aria-label="Show QR code for public link"
							on:click={() => openQr('public')}
						>
							<MaterialIcons name="qr" size={15} />
							<span>QR</span>
						</button>
						<button
							type="button"
							class="btn btn-primary btn-sm"
							on:click={() => copyText(created!.public_url, 'public')}
						>
							<MaterialIcons name={copiedWhich === 'public' ? 'check' : 'copy'} size={15} />
							<span>{copiedWhich === 'public' ? 'Copied' : 'Copy'}</span>
						</button>
					</div>
				</div>
			</div>

			<div class="link-box md-card-tonal">
				<span class="label">Private Analytics &amp; Management Link</span>
				<div class="copy-row">
					<code class="mono-id secret-url">{created.admin_url}</code>
					<div class="btn-pair">
						<button
							type="button"
							class="btn btn-sm"
							aria-label="Show QR code for private analytics link"
							on:click={() => openQr('admin')}
						>
							<MaterialIcons name="qr" size={15} />
							<span>QR</span>
						</button>
						<button
							type="button"
							class="btn md-btn-tonal btn-sm"
							on:click={() => copyText(created!.admin_url, 'admin')}
						>
							<MaterialIcons name={copiedWhich === 'admin' ? 'check' : 'copy'} size={15} />
							<span>{copiedWhich === 'admin' ? 'Copied' : 'Copy'}</span>
						</button>
					</div>
				</div>
			</div>

			<div class="alert alert-warning" role="alert">
				<MaterialIcons name="key" size={18} />
				<span><strong>{t('links.keepSecretWarning')}</strong></span>
			</div>

			<div class="meta-line">
				<span class="badge">Expires {new Date(created.expires_at).toLocaleString()}</span>
				{#if created.max_opens}
					<span class="badge">Max opens: {created.max_opens}</span>
				{/if}
			</div>

			<div class="actions">
				<button
					type="button"
					class="btn md-btn-text"
					on:click={() => {
						step = 'input';
						rawUrl = '';
						preview = null;
						allowExternalScan = false;
						created = null;
					}}
				>
					Create another
				</button>
				<a class="btn btn-primary" href={appPath(`/l#${created.id}!${created.admin_secret}`)}>
					<span>Open Private Analytics</span>
					<MaterialIcons name="arrow_forward" size={18} />
				</a>
			</div>
		</div>
	{/if}
</section>

<style>
	.panel {
		width: 100%;
		max-width: 680px;
		padding: 1.45rem 1.65rem;
		display: flex;
		flex-direction: column;
		gap: 1.15rem;
	}
	.panel-header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.85rem;
		padding-bottom: 0.85rem;
		border-bottom: 1px solid var(--md-outline-variant);
	}
	.title-group {
		display: flex;
		align-items: center;
		gap: 0.7rem;
	}
	.title-icon {
		width: 34px;
		height: 34px;
		border-radius: 10px;
		background: var(--md-primary-container);
		color: var(--md-primary-bright);
		display: grid;
		place-items: center;
		flex-shrink: 0;
	}
	.panel-header h2 {
		font-size: 1.04rem;
		font-weight: 600;
		letter-spacing: -0.015em;
		color: var(--md-primary-bright);
		line-height: 1.25;
	}
	.subtitle {
		font-size: 0.8rem;
		color: var(--md-on-surface-variant);
	}
	.url-row {
		display: flex;
		gap: 0.6rem;
	}
	.step-body {
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}
	.preview-box {
		display: flex;
		flex-direction: column;
		gap: 0.5rem;
		padding: 0.9rem 1rem;
	}
	.url-clean {
		word-break: break-all;
		color: var(--md-primary-bright);
		font-size: 0.86rem;
	}
	.label {
		display: block;
		font-size: 0.78rem;
		font-weight: 500;
		color: var(--md-on-surface-variant);
		margin-bottom: 0.3rem;
	}
	.muted {
		font-size: 0.8rem;
		color: var(--md-on-surface-variant);
	}
	.settings-trigger {
		position: relative;
	}
	.settings-dot {
		position: absolute;
		top: 6px;
		right: 6px;
		width: 6px;
		height: 6px;
		border-radius: 50%;
		background: var(--md-primary-bright);
	}
	.policy-summary {
		display: flex;
		align-items: center;
	}
	.summary-pill {
		display: inline-flex;
		align-items: center;
		gap: 0.4rem;
		padding: 0.28rem 0.72rem;
		border-radius: 999px;
		border: 1px solid var(--md-outline-variant);
		background: var(--md-surface-container-low);
		color: var(--md-on-surface-variant);
		font-size: 0.76rem;
		transition:
			border-color 150ms var(--md-ease-emphasized),
			color 150ms var(--md-ease-emphasized);
	}
	.summary-pill:hover {
		border-color: var(--md-outline);
		color: var(--md-primary-bright);
	}
	.grid-2 {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 1rem;
	}
	.chip-grid {
		display: flex;
		flex-wrap: wrap;
		gap: 0.4rem;
		max-height: 120px;
		overflow-y: auto;
		padding: 0.65rem;
		border-radius: 14px;
		border: 1px solid var(--md-outline-variant);
		background: var(--md-surface-container-low);
	}
	.os-grid {
		max-height: none;
	}
	.actions {
		display: flex;
		justify-content: flex-end;
		align-items: center;
		gap: 0.75rem;
		flex-wrap: wrap;
		padding-top: 0.35rem;
	}
	.result-stack {
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}
	.link-box {
		padding: 1.05rem;
	}
	.copy-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.85rem;
		flex-wrap: wrap;
	}
	.btn-pair {
		display: inline-flex;
		align-items: center;
		gap: 0.45rem;
		flex-shrink: 0;
	}
	.public-url {
		font-size: 1rem;
		color: var(--md-primary-bright);
	}
	.secret-url {
		overflow-wrap: anywhere;
		font-size: 0.82rem;
		flex: 1 1 220px;
		min-width: 0;
	}
	.meta-line {
		display: flex;
		gap: 0.65rem;
		flex-wrap: wrap;
	}
	@media (max-width: 640px) {
		.panel {
			padding: 1.35rem;
		}
		.grid-2 {
			grid-template-columns: 1fr;
		}
		.url-row {
			flex-direction: column;
		}
	}
</style>
