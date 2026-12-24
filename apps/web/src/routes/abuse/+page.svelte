<script lang="ts">
	import { appPath } from '@lib/paths';
	import { apiRequest, ApiClientError, type PowSolution } from '@lib/api';
	import { isValidPublicId } from '@lib/crypto/p2pCrypto';
	import { stripBasePath } from '@lib/paths';
	import {
		generateClientSession,
		solvePowInWorker,
		type PowChallengeEnvelope
	} from '@lib/powClient';
	import MaterialIcons from '@lib/components/MaterialIcons.svelte';

	const MAX_LINK_INPUT_LEN = 2048;
	const MAX_DETAILS_LEN = 500;
	const ALLOWED_CATEGORIES = ['phishing', 'malware', 'scam', 'spam', 'illegal', 'other'] as const;
	type AbuseCategory = (typeof ALLOWED_CATEGORIES)[number];

	let rawInput = '';
	let category: AbuseCategory = 'phishing';
	let details = '';
	let submitting = false;
	let statusStage = '';
	let receiptRef = '';
	let errorMsg = '';

	interface ParsedTarget {
		id: string;
		resourceType: 'link' | 'room' | null;
		explicitType: boolean;
	}

	function isAllowedOrigin(origin: string): boolean {
		const allowed = new Set<string>(['https://iced.cloud']);
		if (typeof window !== 'undefined' && window.location?.origin) {
			allowed.add(window.location.origin);
		}
		return allowed.has(origin);
	}

	function parseAbuseTarget(input: string): ParsedTarget | null {
		const trimmed = input.trim();
		if (!trimmed || trimmed.length > MAX_LINK_INPUT_LEN) return null;

		// 1. Absolute URL: enforce same origin + exact /l or /f pathname (rejects foreign domains!)
		if (/^https?:\/\//i.test(trimmed)) {
			try {
				const parsedUrl = new URL(trimmed);
				if (!isAllowedOrigin(parsedUrl.origin)) return null;
				const path = stripBasePath(parsedUrl.pathname);
				if (path !== '/l' && path !== '/f') return null;
				// Strip leading `#` and any capability `!ADMIN_SECRET`
				const fragId = parsedUrl.hash.replace(/^#/, '').split('!')[0];
				if (!isValidPublicId(fragId)) return null;
				return {
					id: fragId,
					resourceType: path === '/f' ? 'room' : 'link',
					explicitType: true
				};
			} catch {
				return null;
			}
		}

		// 2. Relative path `/l#ID` or `/f#ID`
		const relMatch = stripBasePath(trimmed).match(/^\/([lf])(?:\?[^#]*)?#([1-9A-HJ-NP-Za-km-z]{7})(?:!.*)?$/i);
		if (relMatch) {
			const prefix = relMatch[1].toLowerCase();
			const id = relMatch[2];
			if (isValidPublicId(id)) {
				return {
					id,
					resourceType: prefix === 'f' ? 'room' : 'link',
					explicitType: true
				};
			}
		}

		// 3. Bare `#ID` or 7-char Base58 ID (keep resourceType null so server resolves canonical type)
		const bare = trimmed.replace(/^#/, '').split('!')[0];
		if (isValidPublicId(bare)) {
			return {
				id: bare,
				resourceType: null,
				explicitType: false
			};
		}

		return null;
	}

	$: parsed = parseAbuseTarget(rawInput);

	async function submitReport() {
		errorMsg = '';
		if (rawInput.trim().length > MAX_LINK_INPUT_LEN) {
			errorMsg = `Link input must be ${MAX_LINK_INPUT_LEN} characters or fewer.`;
			return;
		}
		if (!parsed) {
			errorMsg =
				'Paste a valid iced.cloud link (e.g. https://iced.cloud/l#ahJ2bG3 or https://iced.cloud/f#p4Xn8Ws) or 7-character Base58 ID.';
			return;
		}
		if (!ALLOWED_CATEGORIES.includes(category)) {
			errorMsg = 'Invalid abuse category.';
			return;
		}
		if (details.length > MAX_DETAILS_LEN) {
			errorMsg = `Details must be ${MAX_DETAILS_LEN} characters or fewer.`;
			return;
		}

		const target = parsed;
		const snapshotCategory = category;
		const snapshotDetails = details.slice(0, MAX_DETAILS_LEN);

		submitting = true;
		statusStage = 'Verifying anti-spam proof...';
		try {
			const clientSession = generateClientSession();
			const chEnv = await apiRequest<PowChallengeEnvelope>('/api/v1/abuse/challenge', {
				method: 'POST',
				body: {
					resource_id: target.id,
					client_session: clientSession
				}
			});

			let pow: PowSolution | undefined = undefined;
			if (chEnv.required && chEnv.challenge) {
				pow = await solvePowInWorker(chEnv.challenge);
			}

			statusStage = 'Submitting report...';
			const res = await apiRequest<{ status: string; reference: string }>('/api/v1/abuse/report', {
				method: 'POST',
				body: {
					resource_id: target.id,
					resource_type: target.explicitType ? target.resourceType : null,
					category: snapshotCategory,
					details: snapshotDetails,
					client_session: clientSession,
					pow
				}
			});
			receiptRef = res.reference;
		} catch (err) {
			errorMsg =
				err instanceof ApiClientError
					? err.message
					: err instanceof Error
						? err.message
						: 'Unable to submit report.';
		} finally {
			submitting = false;
			statusStage = '';
		}
	}
</script>

<section class="page-shell page-shell-narrow">
	<header class="page-head">
		<div class="page-identity">
			<div class="page-title-row">
				<span class="status-pill warning"><span class="status-dot"></span>SAFETY</span>
				<h1 class="page-title">Report Abuse</h1>
			</div>
			<p class="page-sub">
				<span>Paste an iced.cloud link or room URL</span>
				<span class="sub-sep">·</span>
				<span>Protected by anti-spam Proof-of-Work</span>
			</p>
		</div>
	</header>

	{#if errorMsg}<div class="alert alert-error" role="alert">{errorMsg}</div>{/if}

	<article class="exec-card abuse-card">
		{#if receiptRef}
			<div class="alert alert-success" role="status">
				<MaterialIcons name="check" size={18} />
				<span>Thank you. Your submission has been received.</span>
			</div>
			<div class="receipt-box md-card-tonal">
				<span class="label">Reference</span>
				<code class="mono-id receipt-code">{receiptRef}</code>
			</div>
			<div>
				<a href={appPath('/')} class="btn btn-sm">Return to iced.cloud</a>
			</div>
		{:else}
			<div class="card-head">
				<h2 class="card-title">Submit Report</h2>
				{#if parsed}
					<span class="detected-pill">
						<MaterialIcons
							name={parsed.resourceType === 'room' ? 'folder' : parsed.resourceType === 'link' ? 'link' : 'shield'}
							size={14}
						/>
						<span>
							{parsed.resourceType === 'room'
								? 'File Room'
								: parsed.resourceType === 'link'
									? 'Short Link'
									: 'Resource'}
							<code class="mono-id">#{parsed.id}</code>
						</span>
					</span>
				{/if}
			</div>

			<form class="stack" on:submit|preventDefault={submitReport}>
				<label>
					<span class="label">iced.cloud Link</span>
					<input
						type="text"
						class="field-input mono-id"
						bind:value={rawInput}
						maxlength={MAX_LINK_INPUT_LEN}
						placeholder="https://iced.cloud/l#ahJ2bG3 or https://iced.cloud/f#p4Xn8Ws"
						aria-invalid={Boolean(rawInput.trim() && !parsed)}
						aria-describedby={rawInput.trim() && !parsed ? 'abuse-target-hint' : undefined}
						autocomplete="off"
						spellcheck="false"
						disabled={submitting}
						required
					/>
				</label>

				{#if rawInput.trim() && !parsed}
					<p id="abuse-target-hint" class="hint-invalid" role="alert">
						Expected an iced.cloud URL (<code class="mono-id">https://iced.cloud/l#...</code> or
						<code class="mono-id">https://iced.cloud/f#...</code>) or 7-character Base58 ID.
					</p>
				{/if}

				<label>
					<span class="label">Category</span>
					<select class="field-input" bind:value={category} disabled={submitting}>
						<option value="phishing">Phishing</option>
						<option value="malware">Malware</option>
						<option value="scam">Scam / Fraud</option>
						<option value="spam">Spam</option>
						<option value="illegal">Illegal Content</option>
						<option value="other">Other</option>
					</select>
				</label>

				<label>
					<span class="label-row">
						<span class="label">Details (optional, plain text only, max {MAX_DETAILS_LEN} chars)</span>
						<span class="char-count" class:near-limit={details.length > 440}>
							{details.length} / {MAX_DETAILS_LEN}
						</span>
					</span>
					<textarea
						class="field-input"
						rows="4"
						maxlength={MAX_DETAILS_LEN}
						bind:value={details}
						disabled={submitting}
						placeholder="Briefly describe the phishing, malware, or policy violation (no HTML or scripts)."
					></textarea>
				</label>

				<div class="actions-end">
					<button type="submit" class="btn btn-primary" disabled={submitting || !parsed}>
						{submitting ? statusStage || 'Submitting...' : 'Submit Abuse Report'}
					</button>
				</div>
			</form>
		{/if}
	</article>
</section>

<style>
	.abuse-card {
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
	.actions-end {
		display: flex;
		justify-content: flex-end;
	}
	.label {
		display: block;
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
		margin-bottom: 0.28rem;
	}
	.label-row {
		display: flex;
		justify-content: space-between;
		align-items: baseline;
		gap: 0.75rem;
		margin-bottom: 0.28rem;
	}
	.label-row .label {
		margin-bottom: 0;
	}
	.char-count {
		font-size: 0.74rem;
		color: var(--md-on-surface-variant);
		font-variant-numeric: tabular-nums;
	}
	.char-count.near-limit {
		color: var(--warning);
	}
	.detected-pill {
		display: inline-flex;
		align-items: center;
		gap: 0.4rem;
		padding: 0.2rem 0.65rem;
		border-radius: 999px;
		font-size: 0.75rem;
		font-weight: 500;
		background: var(--md-primary-container);
		color: var(--md-on-primary-container);
		border: 1px solid rgba(121, 184, 215, 0.3);
	}
	.hint-invalid {
		font-size: 0.78rem;
		color: var(--warning);
	}
	.receipt-box {
		padding: 0.75rem 0.95rem;
		display: flex;
		flex-direction: column;
		gap: 0.25rem;
	}
	.receipt-box .label {
		margin-bottom: 0;
	}
	.receipt-code {
		font-size: 0.86rem;
		color: var(--md-primary-bright);
		overflow-wrap: anywhere;
		user-select: all;
	}
</style>
