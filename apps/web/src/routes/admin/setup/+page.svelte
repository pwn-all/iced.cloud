<script lang="ts">
	import { onMount } from 'svelte';
	import { apiRequest, ApiClientError } from '@lib/api';
	import { appPath } from '@lib/paths';
	import MaterialIcons from '@lib/components/MaterialIcons.svelte';
	import SnowflakeIcon from '@lib/components/SnowflakeIcon.svelte';

	type SetupView = 'loading' | 'form' | 'completed' | 'locked';

	interface SetupStatusResponse {
		initialized: boolean;
		setup_token_required?: boolean;
	}

	interface SetupCompleteResponse {
		url_hash: string;
		admin_path: string;
	}

	let view: SetupView = 'loading';
	let setupToken = '';
	let setupTokenRequired = false;
	let password = '';
	let passwordConfirm = '';
	let showPassword = false;
	let submitting = false;
	let errorMsg = '';
	let unanswered = false;
	let createdPath = '';
	let createdFullUrl = '';
	let copied = false;

	$: pwdChars = Array.from(password).length;
	$: hasMinLen = pwdChars >= 12 && pwdChars <= 128;
	$: hasLower = /\p{Ll}/u.test(password);
	$: hasUpper = /\p{Lu}/u.test(password);
	$: hasDigit = /[0-9]/.test(password);
	$: hasSymbol = /[^\p{L}0-9]/u.test(password);
	$: charClasses = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
	$: hasControlChars = /[\u0000-\u001f\u007f]/.test(password);
	$: passwordValid = hasMinLen && charClasses >= 3 && !hasControlChars;
	$: passwordsMatch = pwdChars > 0 && password === passwordConfirm;
	$: setupTokenReady = !setupTokenRequired || setupToken.trim().length > 0;

	onMount(async () => {
		try {
			const status = await apiRequest<SetupStatusResponse>('/api/v1/admin/setup/status');
			setupTokenRequired = Boolean(status.setup_token_required);
			view = status.initialized ? 'locked' : 'form';
		} catch {
			view = 'locked';
		}
	});

	async function handleSubmit() {
		errorMsg = '';
		if (setupTokenRequired && setupToken.trim().length === 0) {
			errorMsg = 'Enter the deployment setup token (ICED_ADMIN_SETUP_TOKEN) from the server .env file.';
			return;
		}
		if (!passwordValid) {
			errorMsg =
				'Password must be 12–128 characters with at least 3 character types (uppercase, lowercase, digits, symbols) and no control characters.';
			return;
		}
		if (!passwordsMatch) {
			errorMsg = 'Password confirmation does not match.';
			return;
		}
		submitting = true;
		try {
			const body: Record<string, string> = {
				password,
				password_confirm: passwordConfirm
			};
			if (setupToken.trim().length > 0) {
				body.setup_token = setupToken.trim();
			}
			const res = await apiRequest<SetupCompleteResponse>('/api/v1/admin/setup', {
				method: 'POST',
				body
			});
			createdPath = appPath(res.admin_path);
			createdFullUrl = `${window.location.origin}${appPath(res.admin_path)}`;
			setupToken = '';
			password = '';
			passwordConfirm = '';
			view = 'completed';
		} catch (err) {
			if (!(err instanceof ApiClientError) || err.status >= 500) {
				unanswered = true;
				errorMsg = 'The server did not answer, so the setup may be finished or not. Please try again.';
			} else if (err.status !== 404) {
				errorMsg = err.message;
			} else if (unanswered) {
				errorMsg =
					'The setup was already finished, but its answer with the secret admin URL was lost and cannot be repeated. To start again, delete the row in the database table admin_panel_config and reload this page.';
			} else {
				view = 'locked';
			}
		} finally {
			submitting = false;
		}
	}

	async function copyAdminUrl() {
		if (!createdFullUrl) return;
		try {
			await navigator.clipboard.writeText(createdFullUrl);
			copied = true;
			setTimeout(() => {
				copied = false;
			}, 2500);
		} catch {
			errorMsg = 'Clipboard access denied. Copy the admin URL manually before leaving this page.';
		}
	}
</script>

<svelte:head>
	<title>{view === 'locked' ? 'Page not found · iced.cloud' : 'Admin Setup · iced.cloud'}</title>
	<meta name="robots" content="noindex, nofollow" />
</svelte:head>

{#if view === 'loading'}
	<section class="err-panel exec-card" aria-busy="true">
		<div class="icon">
			<SnowflakeIcon size={28} />
		</div>
		<p class="muted">Checking configuration...</p>
	</section>
{:else if view === 'locked'}
	<section class="err-panel exec-card">
		<span class="status-pill"><span class="status-dot"></span>HTTP 404</span>
		<div class="icon">
			<SnowflakeIcon size={32} />
		</div>
		<h1>Page not found</h1>
		<p class="muted">This page does not exist or has already melted away.</p>
		<a href={appPath('/')} class="btn btn-primary btn-sm">Return to iced.cloud</a>
	</section>
{:else if view === 'completed'}
	<section class="page-shell page-shell-narrow">
		<header class="page-head">
			<div class="page-identity">
				<div class="page-title-row">
					<span class="status-pill active"><span class="status-dot"></span>SETUP LOCKED</span>
					<h1 class="page-title">Admin Panel Initialized</h1>
				</div>
				<p class="page-sub">
					<span><code>/admin/setup</code> is now permanently disabled</span>
				</p>
			</div>
		</header>

		{#if errorMsg}<div class="alert alert-error" role="alert">{errorMsg}</div>{/if}

		<article class="exec-card setup-card">
			<div class="alert alert-warning" role="status">
				<MaterialIcons name="warning" size={18} />
				<div>
					<strong>Save your secret admin URL right now.</strong> For security, the server only
					stores a cryptographic hash of this path and will never display it again.
				</div>
			</div>

			<div class="secret-box md-card-tonal">
				<span class="label">Your private moderation URL</span>
				<code class="mono-id secret-url">{createdFullUrl}</code>
			</div>

			<div class="action-row">
				<button type="button" class="btn" on:click={copyAdminUrl}>
					<MaterialIcons name={copied ? 'check' : 'copy'} size={16} />
					<span>{copied ? 'Copied URL' : 'Copy Secret URL'}</span>
				</button>
				<a href={createdPath} class="btn btn-primary">
					<MaterialIcons name="shield" size={16} />
					<span>Open Admin Console</span>
				</a>
			</div>
		</article>
	</section>
{:else}
	<section class="page-shell page-shell-narrow">
		<header class="page-head">
			<div class="page-identity">
				<div class="page-title-row">
					<span class="status-pill accent"><span class="status-dot"></span>ONE-TIME SETUP</span>
					<h1 class="page-title">Initialize Abuse Moderation Panel</h1>
				</div>
				<p class="page-sub">
					<span>Creates your secret <code>/{'{hash}'}/admin</code> URL and locks setup</span>
				</p>
			</div>
		</header>

		{#if errorMsg}<div class="alert alert-error" role="alert">{errorMsg}</div>{/if}

		<article class="exec-card setup-card">
			<div class="card-head">
				<h2 class="card-title">Set Administrator Password</h2>
				<span class="muted-tag">
					<MaterialIcons name="lock" size={14} />
					<span>PBKDF2-SHA256</span>
				</span>
			</div>

			<form class="stack" on:submit|preventDefault={handleSubmit}>
				<label>
					<span class="label">
						Deployment Setup Token {setupTokenRequired ? '(required — ICED_ADMIN_SETUP_TOKEN)' : '(optional in dev)'}
					</span>
					<input
						type={showPassword ? 'text' : 'password'}
						class="field-input"
						bind:value={setupToken}
						autocomplete="off"
						placeholder="Paste ICED_ADMIN_SETUP_TOKEN from server .env"
						required={setupTokenRequired}
					/>
				</label>

				<label>
					<span class="label">Admin Password (12–128 characters)</span>
					<input
						type={showPassword ? 'text' : 'password'}
						class="field-input"
						bind:value={password}
						minlength="12"
						maxlength="128"
						autocomplete="new-password"
						required
					/>
				</label>

				<label>
					<span class="label">Confirm Password</span>
					<input
						type={showPassword ? 'text' : 'password'}
						class="field-input"
						bind:value={passwordConfirm}
						minlength="12"
						maxlength="128"
						autocomplete="new-password"
						required
					/>
				</label>

				<label class="show-row">
					<input type="checkbox" bind:checked={showPassword} />
					<span>Show password</span>
				</label>

				<ul class="policy-list" aria-label="Password requirements">
					<li class:ok={hasMinLen}>12 to 128 characters</li>
					<li class:ok={charClasses >= 3}>
						At least 3 of: lowercase, uppercase, digit, symbol ({charClasses}/4)
					</li>
					<li class:ok={!hasControlChars}>No control characters</li>
					<li class:ok={passwordsMatch}>Confirmation matches</li>
				</ul>

				<div class="actions-end">
					<button
						type="submit"
						class="btn btn-primary"
						disabled={submitting || !setupTokenReady || !passwordValid || !passwordsMatch}
					>
						<MaterialIcons name="key" size={16} />
						<span>{submitting ? 'Generating Secret URL...' : 'Create Admin Panel'}</span>
					</button>
				</div>
			</form>
		</article>
	</section>
{/if}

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
	.err-panel h1 {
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
	.setup-card {
		padding: 1.45rem 1.65rem;
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}
	.stack {
		display: flex;
		flex-direction: column;
		gap: 0.85rem;
	}
	.label {
		display: block;
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
		margin-bottom: 0.28rem;
	}
	.show-row {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		font-size: 0.82rem;
		color: var(--md-on-surface-variant);
		cursor: pointer;
	}
	.policy-list {
		list-style: none;
		display: grid;
		gap: 0.3rem;
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
		padding: 0.75rem 0.9rem;
		border-radius: 12px;
		background: var(--md-surface-container-low);
		border: 1px solid var(--md-outline-variant);
	}
	.policy-list li::before {
		content: '○ ';
		opacity: 0.6;
	}
	.policy-list li.ok {
		color: var(--success);
	}
	.policy-list li.ok::before {
		content: '✓ ';
		opacity: 1;
	}
	.secret-box {
		padding: 0.95rem 1.05rem;
		display: flex;
		flex-direction: column;
		gap: 0.35rem;
	}
	.secret-url {
		font-size: 0.92rem;
		color: var(--md-primary-bright);
		overflow-wrap: anywhere;
		user-select: all;
	}
	.action-row {
		display: flex;
		justify-content: space-between;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.75rem;
	}
	.actions-end {
		display: flex;
		justify-content: flex-end;
	}
</style>
