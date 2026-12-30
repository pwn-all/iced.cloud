<script lang="ts">
	import { onMount } from 'svelte';
	import { fade, slide } from 'svelte/transition';
	import { cubicOut } from 'svelte/easing';
	import { goto, preloadCode } from '$app/navigation';
	import { appPath } from '@lib/paths';
	import { apiRequest, ApiClientError, formatBytes, getApiBaseUrl } from '@lib/api';
	import { generateRandomPin, validatePinOrPassword } from '@lib/crypto/p2pCrypto';
	import { loadAsyncCryptoEngine } from '@lib/crypto/cryptoWorkerClient';
	import {
		checkFileSelection,
		collectDroppedFiles,
		collectFileList,
		setPendingHostRoom,
		type SelectedFileItem
	} from '@lib/webrtc/transferEngine';
	import { hasTurnServer } from '@lib/webrtc/iceHelpers';
	import FreezeOverlay from './FreezeOverlay.svelte';
	import MaterialIcons from './MaterialIcons.svelte';
	import SettingsModal from './SettingsModal.svelte';
	import { t } from '@lib/i18n';

	export let onBack: () => void;
	export let initialFiles: SelectedFileItem[] = [];

	let files: SelectedFileItem[] = [...initialFiles];
	let step: 'select' | 'security' = initialFiles.length > 0 ? 'security' : 'select';
	let appliedInitialRef: SelectedFileItem[] | null = initialFiles.length > 0 ? initialFiles : null;

	// Ingest newly dropped homepage files ONCE per drop reference (clearing files will NOT resurrect them!)
	$: if (initialFiles.length > 0 && initialFiles !== appliedInitialRef) {
		appliedInitialRef = initialFiles;
		files = [...initialFiles];
		step = 'security';
	}

	let credKind: 'pin' | 'password' = 'pin';
	let credential = '';

	// Single primary mode: Direct P2P (LAN-first), with STUN/TURN fallback ON by default
	let fallbackEnabled = true;
	let fallbackProvider: 'hosted' | 'custom' = 'hosted';
	let customIceUrl = '';
	let customIceUsername = '';
	let customIceCredential = '';
	let settingsOpen = false;

	export function handleEscape(): boolean {
		if (settingsOpen) {
			settingsOpen = false;
			return true;
		}
		if (step === 'security') {
			step = 'select';
			return true;
		}
		onBack();
		return true;
	}

	let dragActive = false;
	let freezing = false;
	let errorMsg = '';

	let fileInputEl: HTMLInputElement | null = null;
	let folderInputEl: HTMLInputElement | null = null;

	onMount(() => {
		// Preload `/f` route chunk early so navigating after Freeze Room stays in SPA memory
		// and never falls back to a hard browser reload that drops in-memory File handles.
		void preloadCode('/f').catch(() => {});
	});

	// Reuse the worker for preflight and the room. Load it only after a file is
	// selected, while the sender chooses a PIN. Freeze retries failed warmups.
	$: if (files.length && typeof window !== 'undefined') {
		void loadAsyncCryptoEngine().catch(() => {});
	}

	$: totalBytes = files.reduce((sum, f) => sum + f.size, 0);
	$: credValidation = credential ? validatePinOrPassword(credential, credKind) : null;

	function addItems(items: SelectedFileItem[]) {
		if (items.length === 0) return;
		const offset = files.length;
		const reindexed = items.map((it, idx) => ({ ...it, fileId: offset + idx + 1 }));
		files = [...files, ...reindexed];
	}

	function removeFile(fileId: number) {
		files = files.filter((f) => f.fileId !== fileId).map((f, i) => ({ ...f, fileId: i + 1 }));
	}

	async function onDrop(e: DragEvent) {
		e.preventDefault();
		dragActive = false;
		if (!e.dataTransfer) return;
		const dropped = await collectDroppedFiles(e.dataTransfer);
		addItems(dropped);
	}

	function onPickFiles(e: Event) {
		const input = e.currentTarget as HTMLInputElement;
		if (input.files) addItems(collectFileList(input.files));
		input.value = '';
	}

	function handleGeneratePin() {
		credKind = 'pin';
		credential = generateRandomPin(8);
	}

	function parseCustomIceServers(): RTCIceServer[] | null {
		const urls = customIceUrl
			.split(',')
			.map((u) => u.trim())
			.filter(Boolean);
		if (urls.length === 0) return null;
		const validScheme = /^(stuns?|turns?):[^\s]+$/i;
		for (const u of urls) {
			if (!validScheme.test(u)) return null;
		}
		// Separate STUN and TURN URLs so Stage 2 (Direct P2P) keeps custom STUN even when mixed with TURN
		const stunUrls = urls.filter((u) => /^stuns?:/i.test(u));
		const turnUrls = urls.filter((u) => /^turns?:/i.test(u));
		const servers: RTCIceServer[] = [];
		if (stunUrls.length > 0) {
			servers.push({ urls: stunUrls });
		}
		if (turnUrls.length > 0) {
			const turnServer: RTCIceServer = { urls: turnUrls };
			if (customIceUsername.trim()) turnServer.username = customIceUsername.trim();
			if (customIceCredential.trim()) turnServer.credential = customIceCredential.trim();
			servers.push(turnServer);
		}
		return servers;
	}

	async function handleFreezeRoom() {
		if (freezing) return;
		errorMsg = '';
		const check = validatePinOrPassword(credential, credKind);
		if (!check.valid) {
			errorMsg = check.error ?? 'Invalid PIN or password.';
			return;
		}

		let customIce: RTCIceServer[] | null = null;
		if (fallbackEnabled && fallbackProvider === 'custom') {
			customIce = parseCustomIceServers();
			if (!customIce) {
				errorMsg = 'Enter a valid STUN/TURN URL starting with stun:, stuns:, turn:, or turns:';
				return;
			}
			// Browsers refuse such a server, and with it every connection of the room.
			if (hasTurnServer(customIce) && !(customIceUsername.trim() && customIceCredential.trim())) {
				errorMsg = 'A TURN server needs a username and a credential. Enter both, or use only a STUN URL.';
				return;
			}
		}

		freezing = true;
		try {
			// Validate manifest via Rust/WASM BEFORE creating room (catches duplicate paths, reserved Windows names, etc. early!)
			try {
				const crypto = await loadAsyncCryptoEngine();
				await checkFileSelection(files, (json) => crypto.validateManifestJson(json));
			} catch (e) {
				errorMsg = e instanceof Error ? e.message : 'Invalid file names or duplicate paths in selection.';
				return;
			}

			// Hosted fallback is on for new rooms. Direct-only keeps STUN.
			// Custom ICE servers are added on the host after room creation.
			const backendConnectionMode = 'automatic_direct';
			const backendRelayConsent = fallbackEnabled && fallbackProvider === 'hosted';

			const apiBase = getApiBaseUrl();
			const res = await apiRequest<{
				room_id: string;
				share_url: string;
				host_token: string;
				host_peer_id: string;
				connection_mode: string;
				ice_servers: RTCIceServer[];
			}>('/api/v1/rooms', {
				base: apiBase,
				method: 'POST',
				body: {
					connection_mode: backendConnectionMode,
					explicit_relay_consent: backendRelayConsent
				}
			});

			// Merge custom STUN/TURN locally on Host (never leaks credentials to server)
			const effectiveIceServers = customIce ? [...res.ice_servers, ...customIce] : res.ice_servers;

			const displayMode = !fallbackEnabled
				? 'Direct P2P (LAN-first)'
				: fallbackProvider === 'hosted'
					? 'Direct P2P + iced.cloud STUN/TURN fallback'
					: 'Direct P2P + Custom STUN/TURN fallback';

			setPendingHostRoom({
				roomId: res.room_id,
				hostToken: res.host_token,
				hostPeerId: res.host_peer_id,
				shareUrl: res.share_url,
				apiBase,
				pinOrPassword: credential,
				connectionMode: displayMode,
				fallbackEnabled,
				hostedRelay: backendRelayConsent,
				iceServers: effectiveIceServers,
				customIce: customIce ?? undefined,
				files
			});

			await goto(appPath(`/f#${res.room_id}`));
		} catch (err) {
			errorMsg = err instanceof ApiClientError ? err.message : 'Failed to create room.';
		} finally {
			freezing = false;
		}
	}
</script>

<FreezeOverlay active={freezing} label="Freezing encrypted P2P room..." />

<SettingsModal
	open={settingsOpen}
	title="File Sharing Settings"
	subtitle="Network route & relay settings · Applied immediately"
	maxWidth={520}
	onClose={() => (settingsOpen = false)}
>
	<div class="network-mode-head">
		<div class="network-title">
			<MaterialIcons name="public" size={18} />
			<span><strong>Direct P2P</strong> (LAN-first)</span>
		</div>
		<span class="badge badge-pq">End-to-End PQ Encrypted</span>
	</div>

	<label class="md-switch-row">
		<span class="md-switch-copy">
			<span class="md-switch-title">Allow relays (TURN / WebSocket)</span>
			<span class="md-switch-sub">Use encrypted TURN or WebSocket relays when UDP is blocked, when the route is long, or when no direct connection is ready in time. Turning this off keeps STUN for direct connections.</span>
		</span>
		<span class="md-switch">
			<input type="checkbox" role="switch" bind:checked={fallbackEnabled} />
			<span class="md-switch-track"><span class="md-switch-thumb"></span></span>
		</span>
	</label>

	{#if fallbackEnabled}
		<div class="fallback-config" transition:slide={{ duration: 180, easing: cubicOut }}>
			<div class="md-segmented" role="group" aria-label="TURN/STUN Provider">
				<button
					type="button"
					aria-pressed={fallbackProvider === 'hosted'}
					class:active={fallbackProvider === 'hosted'}
					on:click={() => (fallbackProvider = 'hosted')}
				>
					<span>iced.cloud (Ours)</span>
				</button>
				<button
					type="button"
					aria-pressed={fallbackProvider === 'custom'}
					class:active={fallbackProvider === 'custom'}
					on:click={() => (fallbackProvider = 'custom')}
				>
					<span>Custom STUN / TURN</span>
				</button>
			</div>

			{#if fallbackProvider === 'hosted'}
				<p class="muted">
					The browser can use the backend’s STUN, TURN and WebSocket relays. Transfers run over
					the WebSocket relay when one of you is much farther from the server than the other (up to
					64 MiB), on routes with a round trip above 50 ms, and when no direct connection is ready
					in time. File traffic stays end-to-end
					encrypted with ML-KEM-768 + XChaCha20-Poly1305; the WebSocket relay sees only traffic
					timing and total volume, not file names, contents, or the number of files.
				</p>
			{:else}
				<div class="custom-ice-fields" transition:slide={{ duration: 160, easing: cubicOut }}>
					<input
						type="text"
						class="field-input mono-id"
						bind:value={customIceUrl}
						placeholder="stun:stun.example.com:3478, turns:turn.example.com:5349"
						aria-label="Custom STUN or TURN URLs"
					/>
					<div class="grid-2">
						<input
							type="text"
							class="field-input"
							bind:value={customIceUsername}
							placeholder="TURN username"
							autocomplete="off"
						/>
						<input
							type="password"
							class="field-input"
							bind:value={customIceCredential}
							placeholder="TURN credential"
							autocomplete="off"
						/>
					</div>
					<p class="muted">
						Custom TURN credentials stay in your browser memory and are never sent to iced.cloud
						servers.
					</p>
				</div>
			{/if}
		</div>
	{/if}
</SettingsModal>

<section class="panel md-card" inert={freezing} aria-busy={freezing}>
	<div class="panel-header">
		<div class="title-group">
			<span class="title-icon"><MaterialIcons name="folder" size={20} /></span>
			<div>
				<h2>File Sharing</h2>
				<p class="subtitle">
					{step === 'select'
						? 'Direct peer-to-peer transfer · Zero server storage'
						: 'Protect your room with a PIN or passphrase'}
				</p>
			</div>
		</div>
		<button
			type="button"
			class="md-icon-btn settings-trigger"
			aria-label="File sharing settings"
			title="Network & STUN/TURN settings"
			on:click={() => (settingsOpen = true)}
		>
			<MaterialIcons name="settings" size={19} />
			{#if fallbackEnabled}
				<span class="settings-dot" aria-hidden="true"></span>
			{/if}
		</button>
	</div>

	{#if errorMsg}
		<div class="alert alert-error" role="alert">
			<MaterialIcons name="warning" size={18} />
			<span>{errorMsg}</span>
		</div>
	{/if}

	{#if step === 'select'}
		<div class="step-body" in:fade={{ duration: 180 }}>
			<div
				class="drop-zone"
				class:drag-active={dragActive}
				role="region"
				aria-label="Drop files or folders here"
				on:dragover|preventDefault={() => (dragActive = true)}
				on:dragleave={() => (dragActive = false)}
				on:drop={onDrop}
			>
				<div class="drop-icon">
					<MaterialIcons name="upload" size={28} />
				</div>
				<p class="drop-title">{t('files.drop')}</p>
				<p class="muted">
					Encrypted in-browser via ML-KEM-768 + X25519 + XChaCha20-Poly1305 before leaving your device.
				</p>
				<div class="pick-buttons">
					<button type="button" class="btn btn-primary" on:click={() => fileInputEl?.click()}>
						<MaterialIcons name="upload" size={18} />
						<span>{t('files.selectFiles')}</span>
					</button>
					<button type="button" class="btn md-btn-tonal" on:click={() => folderInputEl?.click()}>
						<MaterialIcons name="folder" size={18} />
						<span>{t('files.selectFolder')}</span>
					</button>
				</div>
				<input bind:this={fileInputEl} type="file" multiple hidden on:change={onPickFiles} />
				<input bind:this={folderInputEl} type="file" multiple webkitdirectory hidden on:change={onPickFiles} />
			</div>

			{#if files.length > 0}
				<div class="summary-box md-card-tonal" transition:fade={{ duration: 150 }}>
					<div class="summary-top">
						<strong>{files.length} {files.length === 1 ? 'file' : 'files'} selected</strong>
						<span class="badge mono-id">{formatBytes(totalBytes)}</span>
					</div>
					<ul class="file-list">
						{#each files.slice(0, 8) as f}
							<li>
								<span class="path">{f.relativePath}</span>
								<div class="file-meta">
									<span class="muted">{formatBytes(f.size)}</span>
									<button
										type="button"
										class="remove-btn"
										aria-label={`Remove ${f.relativePath}`}
										on:click={() => removeFile(f.fileId)}
									>
										<MaterialIcons name="close" size={15} />
									</button>
								</div>
							</li>
						{/each}
						{#if files.length > 8}
							<li class="muted">+ {files.length - 8} more files</li>
						{/if}
					</ul>
					<div class="actions">
						<button type="button" class="btn md-btn-text" on:click={() => (files = [])}>Clear all</button>
						<button type="button" class="btn btn-primary" on:click={() => (step = 'security')}>
							<span>Set PIN / Password</span>
							<MaterialIcons name="arrow_forward" size={18} />
						</button>
					</div>
				</div>
			{/if}
		</div>
	{:else}
		<div class="step-body" in:fade={{ duration: 180 }}>
			<div class="summary-strip md-card-tonal">
				<span><strong>{files.length} files</strong> · {formatBytes(totalBytes)}</span>
				<button type="button" class="btn md-btn-text" on:click={() => (step = 'select')}>Change files</button>
			</div>

			<div class="md-segmented" role="group" aria-label="Room credential type">
				<button
					type="button"
					aria-pressed={credKind === 'pin'}
					class:active={credKind === 'pin'}
					on:click={() => {
						credKind = 'pin';
						credential = '';
					}}
				>
					<MaterialIcons name="key" size={16} />
					<span>Numeric PIN</span>
				</button>
				<button
					type="button"
					aria-pressed={credKind === 'password'}
					class:active={credKind === 'password'}
					on:click={() => {
						credKind = 'password';
						credential = '';
					}}
				>
					<MaterialIcons name="lock" size={16} />
					<span>Passphrase / Password</span>
				</button>
			</div>

			<div class="cred-row">
				<input
					type="text"
					autocomplete="off"
					class="field-input mono-id"
					bind:value={credential}
					placeholder={credKind === 'pin' ? 'At least 6 digits (e.g. 849203)' : 'Recommended 12+ character passphrase'}
					aria-label={credKind === 'pin' ? 'Room PIN' : 'Room Password'}
				/>
				{#if credKind === 'pin'}
					<button type="button" class="btn md-btn-tonal" on:click={handleGeneratePin}>
						<MaterialIcons name="refresh" size={17} />
						<span>Generate</span>
					</button>
				{/if}
			</div>

			{#if credValidation}
				{#if !credValidation.valid}
					<div class="alert alert-error">
						<MaterialIcons name="warning" size={18} />
						<span>{credValidation.error}</span>
					</div>
				{:else if credValidation.advisory}
					<div class="alert alert-warning">
						<MaterialIcons name="shield" size={18} />
						<span>{credValidation.advisory}</span>
					</div>
				{:else}
					<div class="alert alert-success">
						<MaterialIcons name="shield" size={18} />
						<span>Strong credential ready. Verified peer-to-peer via SPAKE2; never sent to server.</span>
					</div>
				{/if}
			{/if}

			<p class="muted privacy-note">
				Direct P2P connections may reveal your IP address to the peer you explicitly approve.
				Both devices must stay online during transfer.
			</p>

			<div class="actions">
				<button
					type="button"
					class="btn btn-primary"
					disabled={freezing || !credValidation?.valid}
					on:click={handleFreezeRoom}
				>
					<MaterialIcons name="shield" size={18} />
					<span>Freeze Room</span>
				</button>
			</div>
		</div>
	{/if}
</section>

<style>
	.panel {
		width: 100%;
		max-width: 660px;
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
	.step-body {
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}
	.drop-zone {
		border: 1px dashed var(--md-outline);
		border-radius: 16px;
		padding: 2rem 1.4rem;
		text-align: center;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.6rem;
		background: var(--md-surface-container-low);
		transition:
			border-color 160ms var(--md-ease-emphasized),
			background-color 160ms var(--md-ease-emphasized),
			transform 160ms var(--md-ease-emphasized);
	}
	.drop-zone.drag-active {
		border-color: var(--md-primary-bright);
		background: var(--md-primary-container);
		transform: scale(1.008);
	}
	.drop-icon {
		width: 46px;
		height: 46px;
		border-radius: 14px;
		background: var(--md-surface-container-high);
		color: var(--md-primary-bright);
		display: grid;
		place-items: center;
		margin-bottom: 0.15rem;
	}
	.drop-title {
		font-size: 1.02rem;
		font-weight: 600;
		letter-spacing: -0.01em;
	}
	.pick-buttons {
		display: flex;
		gap: 0.6rem;
		margin-top: 0.45rem;
		flex-wrap: wrap;
		justify-content: center;
	}
	.summary-box {
		padding: 0.95rem 1.05rem;
		display: flex;
		flex-direction: column;
		gap: 0.7rem;
	}
	.summary-top,
	.summary-strip {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.65rem;
		flex-wrap: wrap;
		font-size: 0.88rem;
	}
	.summary-strip {
		padding: 0.55rem 0.9rem;
	}
	.file-list {
		list-style: none;
		display: flex;
		flex-direction: column;
		gap: 0;
		max-height: 170px;
		overflow-y: auto;
	}
	.file-list li {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.85rem;
		font-size: 0.83rem;
		padding: 0.44rem 0.25rem;
		border-bottom: 1px solid var(--md-outline-variant);
		background: transparent;
		border-radius: 0;
	}
	.file-list li:last-child {
		border-bottom: none;
	}
	.file-meta {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		flex-shrink: 0;
	}
	.remove-btn {
		display: inline-grid;
		place-items: center;
		width: var(--target-size);
		height: var(--target-size);
		margin: -6px -8px -6px 0;
		border-radius: 50%;
		border: none;
		background: transparent;
		color: var(--md-on-surface-variant);
	}
	.remove-btn:hover {
		background: var(--md-state-hover);
		color: var(--error);
	}
	.path {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.cred-row {
		display: flex;
		gap: 0.65rem;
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
	.network-mode-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.75rem;
		flex-wrap: wrap;
	}
	.network-title {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		font-size: 0.94rem;
		color: var(--md-on-surface);
	}
	.fallback-config {
		display: flex;
		flex-direction: column;
		gap: 0.75rem;
	}
	.custom-ice-fields {
		display: flex;
		flex-direction: column;
		gap: 0.65rem;
	}
	.grid-2 {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 0.65rem;
	}
	.muted {
		font-size: 0.82rem;
		color: var(--md-on-surface-variant);
	}
	.privacy-note {
		line-height: 1.5;
	}
	.actions {
		display: flex;
		justify-content: flex-end;
		align-items: center;
		gap: 0.75rem;
	}
	@media (max-width: 540px) {
		.panel {
			padding: 1.35rem;
		}
		.cred-row,
		.grid-2 {
			grid-template-columns: 1fr;
			flex-direction: column;
		}
	}
</style>
