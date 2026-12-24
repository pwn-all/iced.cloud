<script lang="ts">
	import { onMount } from 'svelte';
	import { apiRequest, ApiClientError } from '@lib/api';
	import { appPath } from '@lib/paths';

	interface AccountMe {
		user_id: string;
		handle: string;
		display_name: string;
		csrf_token: string;
		passkey_count: number;
		max_link_lifetime_days: number;
	}

	const REGISTRATION_ENABLED = false;

	let me: AccountMe | null = null;
	let loading = true;
	let handle = '';
	let displayName = '';
	let errorMsg = '';
	let noticeMsg = '';
	let busy = false;

	onMount(async () => {
		try {
			me = await apiRequest<AccountMe>('/api/v1/accounts/me');
		} catch {
			me = null;
		} finally {
			loading = false;
		}
	});

	function b64urlToBuf(s: string): ArrayBuffer {
		const pad = '='.repeat((4 - (s.length % 4)) % 4);
		const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
		const arr = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
		return arr.buffer;
	}

	function bufToB64url(buf: ArrayBuffer): string {
		const bytes = new Uint8Array(buf);
		let bin = '';
		for (const b of bytes) bin += String.fromCharCode(b);
		return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
	}

	async function registerPasskey() {
		errorMsg = '';
		noticeMsg = '';
		if (!window.PublicKeyCredential) {
			errorMsg = 'Passkeys / WebAuthn are not supported in this browser.';
			return;
		}
		busy = true;
		try {
			const start = await apiRequest<{ state_id: string; public_key: { publicKey: Record<string, unknown> } }>(
				'/api/v1/accounts/register/start',
				{
					method: 'POST',
					body: { handle: handle.trim(), display_name: displayName.trim() || undefined }
				}
			);
			const pk = start.public_key.publicKey as Record<string, unknown>;
			const userObj = pk.user as { id: string; name: string; displayName: string };
			const opts: CredentialCreationOptions = {
				publicKey: {
					...(pk as unknown as PublicKeyCredentialCreationOptions),
					challenge: b64urlToBuf(String(pk.challenge)),
					user: {
						...userObj,
						id: b64urlToBuf(userObj.id)
					}
				}
			};
			const cred = (await navigator.credentials.create(opts)) as PublicKeyCredential | null;
			if (!cred) throw new Error('Passkey creation cancelled.');
			const resp = cred.response as AuthenticatorAttestationResponse;

			await apiRequest('/api/v1/accounts/register/finish', {
				method: 'POST',
				body: {
					state_id: start.state_id,
					credential: {
						id: cred.id,
						rawId: bufToB64url(cred.rawId),
						type: cred.type,
						response: {
							attestationObject: bufToB64url(resp.attestationObject),
							clientDataJSON: bufToB64url(resp.clientDataJSON)
						}
					}
				}
			});
			me = await apiRequest<AccountMe>('/api/v1/accounts/me');
			noticeMsg = 'Passkey account created.';
		} catch (err) {
			errorMsg =
				err instanceof ApiClientError
					? err.message
					: err instanceof Error
						? err.message
						: 'Passkey registration failed.';
		} finally {
			busy = false;
		}
	}

	async function signInPasskey() {
		errorMsg = '';
		noticeMsg = '';
		if (!window.PublicKeyCredential) {
			errorMsg = 'Passkeys / WebAuthn are not supported in this browser.';
			return;
		}
		busy = true;
		try {
			const start = await apiRequest<{ state_id: string; public_key: { publicKey: Record<string, unknown> } }>(
				'/api/v1/accounts/login/start',
				{ method: 'POST', body: { handle: handle.trim() } }
			);
			const pk = start.public_key.publicKey as Record<string, unknown>;
			const allow = ((pk.allowCredentials as Array<{ id: string; type: PublicKeyCredentialType }>) ?? []).map(
				(c) => ({ ...c, id: b64urlToBuf(c.id) })
			);
			const cred = (await navigator.credentials.get({
				publicKey: {
					...(pk as unknown as PublicKeyCredentialRequestOptions),
					challenge: b64urlToBuf(String(pk.challenge)),
					allowCredentials: allow
				}
			})) as PublicKeyCredential | null;
			if (!cred) throw new Error('Passkey sign-in cancelled.');
			const resp = cred.response as AuthenticatorAssertionResponse;

			await apiRequest('/api/v1/accounts/login/finish', {
				method: 'POST',
				body: {
					state_id: start.state_id,
					credential: {
						id: cred.id,
						rawId: bufToB64url(cred.rawId),
						type: cred.type,
						response: {
							authenticatorData: bufToB64url(resp.authenticatorData),
							clientDataJSON: bufToB64url(resp.clientDataJSON),
							signature: bufToB64url(resp.signature),
							userHandle: resp.userHandle ? bufToB64url(resp.userHandle) : null
						}
					}
				}
			});
			me = await apiRequest<AccountMe>('/api/v1/accounts/me');
			noticeMsg = 'Signed in with Passkey.';
		} catch (err) {
			errorMsg =
				err instanceof ApiClientError
					? err.message
					: err instanceof Error
						? err.message
						: 'Sign-in failed.';
		} finally {
			busy = false;
		}
	}

	async function logout() {
		if (!me) return;
		errorMsg = '';
		try {
			await apiRequest('/api/v1/accounts/logout', { method: 'POST', csrfToken: me.csrf_token });
		} catch (err) {
			if (!(err instanceof ApiClientError && err.status === 401)) {
				errorMsg = 'The server did not confirm the sign-out, so you may still be signed in. Please try again.';
				return;
			}
		}
		me = null;
		noticeMsg = 'Signed out.';
	}

	async function deleteAccount() {
		if (!me) return;
		if (!confirm('Permanently delete your account, passkeys, and owned links?')) return;
		errorMsg = '';
		try {
			await apiRequest('/api/v1/accounts/me', { method: 'DELETE', csrfToken: me.csrf_token });
		} catch (err) {
			errorMsg = err instanceof ApiClientError ? err.message : 'The account could not be deleted. Please try again.';
			return;
		}
		me = null;
		noticeMsg = 'Account permanently deleted.';
	}
</script>

<section class="page-shell page-shell-narrow">
	<header class="page-head">
		<div class="page-identity">
			<div class="page-title-row">
				<span class="status-pill" class:active={Boolean(me)}>
					<span class="status-dot"></span>
					{me ? 'SIGNED IN' : 'PASSKEY'}
				</span>
				<h1 class="page-title">Account</h1>
			</div>
			<p class="page-sub">
				<span>Optional WebAuthn Passkeys</span>
				<span class="sub-sep">·</span>
				<span>Longer link lifetime &amp; history</span>
			</p>
		</div>
		{#if me}
			<div class="page-actions">
				<a href={appPath('/account/links')} class="btn btn-primary btn-sm">My Links →</a>
				<button type="button" class="btn btn-sm" on:click={logout}>Sign Out</button>
			</div>
		{/if}
	</header>

	{#if errorMsg}<div class="alert alert-error" role="alert">{errorMsg}</div>{/if}
	{#if noticeMsg}<div class="alert alert-success" role="status">{noticeMsg}</div>{/if}

	<article class="exec-card acct-card">
		{#if loading}
			<p class="muted">Checking session...</p>
		{:else if me}
			<div class="card-head">
				<h2 class="card-title">@{me.handle}</h2>
				<span class="muted-tag">{me.passkey_count} passkey{me.passkey_count === 1 ? '' : 's'}</span>
			</div>
			<div class="kv-list">
				<div class="kv-row">
					<span class="muted">Display name</span>
					<strong>{me.display_name}</strong>
				</div>
				<div class="kv-row">
					<span class="muted">Max link lifetime</span>
					<strong>{me.max_link_lifetime_days} days</strong>
				</div>
				<div class="kv-row">
					<span class="muted">Core file encryption</span>
					<strong>Identical to anonymous</strong>
				</div>
			</div>
			<div class="row-end">
				<button type="button" class="btn btn-danger btn-sm" on:click={deleteAccount}>
					Delete Account
				</button>
			</div>
		{:else}
			<div class="card-head">
				<h2 class="card-title">{REGISTRATION_ENABLED ? 'Sign in or Create Account' : 'Sign in with Passkey'}</h2>
				<span class="muted-tag">{REGISTRATION_ENABLED ? 'No password' : 'Registration paused'}</span>
			</div>
			{#if !REGISTRATION_ENABLED}
				<div class="alert alert-warning">
					New account registration is temporarily disabled. You can continue using File Sharing and
					URL Shortener anonymously with full security, or sign in to an existing Passkey account below.
				</div>
			{:else}
				<p class="muted">
					Registration is optional — core file sharing encryption and URL shortening security are
					identical for guests.
				</p>
			{/if}
			<div class="stack">
				<label>
					<span class="label">Account handle (3–32 chars, lowercase letters/numbers/dashes)</span>
					<input type="text" class="field-input" bind:value={handle} placeholder="arctic-fox" />
				</label>
				{#if REGISTRATION_ENABLED}
					<label>
						<span class="label">Display name (optional, for registration)</span>
						<input type="text" class="field-input" bind:value={displayName} placeholder="Arctic Fox" />
					</label>
				{/if}
				<div class="row">
					<button
						type="button"
						class="btn btn-primary"
						disabled={busy || handle.trim().length < 3}
						on:click={signInPasskey}
					>
						Sign in with Passkey
					</button>
					{#if REGISTRATION_ENABLED}
						<button
							type="button"
							class="btn"
							disabled={busy || handle.trim().length < 3}
							on:click={registerPasskey}
						>
							Create Passkey Account
						</button>
					{/if}
				</div>
			</div>
		{/if}
	</article>
</section>

<style>
	.acct-card {
		padding: 1.45rem 1.65rem;
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}
	.kv-list {
		display: flex;
		flex-direction: column;
		border-top: 1px solid var(--md-outline-variant);
	}
	.kv-row {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 1rem;
		padding: 0.65rem 0;
		border-bottom: 1px solid var(--md-outline-variant);
		font-size: 0.86rem;
	}
	.kv-row strong {
		min-width: 0;
		overflow-wrap: anywhere;
		text-align: right;
	}
	.kv-row:last-child {
		border-bottom: none;
	}
	.stack {
		display: flex;
		flex-direction: column;
		gap: 0.85rem;
	}
	.row {
		display: flex;
		gap: 0.55rem;
		flex-wrap: wrap;
	}
	.row-end {
		display: flex;
		justify-content: flex-end;
	}
	.label {
		display: block;
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
		margin-bottom: 0.28rem;
	}
	.muted {
		color: var(--md-on-surface-variant);
		font-size: 0.84rem;
		line-height: 1.5;
	}
</style>
