<script lang="ts">
	import { page } from '$app/state';
	import { appPath } from '@lib/paths';
	import { siteOrigin } from '@lib/seo';
	import MaterialIcons from '@lib/components/MaterialIcons.svelte';

	let copiedTarget: '' | 'llms' | 'full' | 'curl' = '';

	const origin = siteOrigin(page.url);
	const CURL_EXAMPLE = `curl -X POST ${origin}/api/v1/links/preview \\
  -H "Origin: ${origin}" \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://example.org/docs?utm_source=ai"}'`;

	async function copyText(text: string, key: 'llms' | 'full' | 'curl') {
		try {
			await navigator.clipboard.writeText(text);
			copiedTarget = key;
			setTimeout(() => {
				if (copiedTarget === key) copiedTarget = '';
			}, 2200);
		} catch {
			// Ignore clipboard errors in restricted contexts
		}
	}
</script>

<section class="page-shell">
	<header class="page-head">
		<div class="page-identity">
			<div class="page-title-row">
				<span class="status-pill accent"><span class="status-dot"></span>AI &amp; AGENTS</span>
				<h1 class="page-title">AI Agent &amp; API Guide</h1>
			</div>
			<p class="page-sub">
				<span>Machine-readable instructions for LLMs &amp; autonomous agents</span>
				<span class="sub-sep">·</span>
				<span><code>/llms.txt</code> &amp; <code>/llms-full.txt</code></span>
			</p>
		</div>
	</header>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">Direct Instructions for AI Models</h2>
			<span class="muted-tag">llmstxt.org</span>
		</div>
		<p>
			Point any AI assistant or autonomous agent to these plain-text specifications so it can
			understand <strong>iced.cloud</strong>, solve the lightweight SHA-256 Proof-of-Work challenge,
			create and manage ephemeral short links, and respect all security &amp; privacy boundaries.
		</p>
		<div class="spec-grid">
			<div class="spec-box md-card-tonal">
				<div class="spec-top">
					<strong>Concise Index</strong>
					<code class="mono-id">/llms.txt</code>
				</div>
				<p class="muted">
					High-level capabilities, canonical routes, and critical agent rules.
				</p>
				<div class="spec-actions">
					<a href={appPath('/llms.txt')} class="btn btn-sm btn-primary" target="_blank" rel="noopener">
						Open /llms.txt
					</a>
					<button
						type="button"
						class="btn btn-sm"
						on:click={() => copyText(`${origin}/llms.txt`, 'llms')}
					>
						<MaterialIcons name={copiedTarget === 'llms' ? 'check' : 'copy'} size={14} />
						<span>{copiedTarget === 'llms' ? 'Copied' : 'Copy URL'}</span>
					</button>
				</div>
			</div>

			<div class="spec-box md-card-tonal">
				<div class="spec-top">
					<strong>Full Agent Manual</strong>
					<code class="mono-id">/llms-full.txt</code>
				</div>
				<p class="muted">
					Complete REST API workflows, JSON schemas, Python SHA-256 PoW solver, and error codes.
				</p>
				<div class="spec-actions">
					<a href={appPath('/llms-full.txt')} class="btn btn-sm btn-primary" target="_blank" rel="noopener">
						Open /llms-full.txt
					</a>
					<button
						type="button"
						class="btn btn-sm"
						on:click={() => copyText(`${origin}/llms-full.txt`, 'full')}
					>
						<MaterialIcons name={copiedTarget === 'full' ? 'check' : 'copy'} size={14} />
						<span>{copiedTarget === 'full' ? 'Copied' : 'Copy URL'}</span>
					</button>
				</div>
			</div>
		</div>
	</article>

	<div class="doc-grid">
		<article class="exec-card doc-card">
			<div class="card-head">
				<h2 class="card-title">Programmatic Endpoints</h2>
				<span class="muted-tag">REST JSON</span>
			</div>
			<ul class="clean-list">
				<li><code class="mono-id">POST /api/v1/links/preview</code> — Validate URL &amp; preview stripped trackers</li>
				<li><code class="mono-id">POST /api/v1/links/create-challenge</code> — Fetch dynamic PoW challenge for creation</li>
				<li><code class="mono-id">POST /api/v1/links</code> — Create encrypted ephemeral short link</li>
				<li><code class="mono-id">POST /api/v1/links/challenge</code> + <code class="mono-id">/resolve</code> — Open a short link</li>
				<li><code class="mono-id">POST /api/v1/manage/session</code> — Authenticate with <code class="mono-id">admin_secret</code> for analytics &amp; policy updates</li>
				<li><code class="mono-id">POST /api/v1/abuse/challenge</code> + <code class="mono-id">/report</code> — Report phishing or malware</li>
			</ul>
		</article>

		<article class="exec-card doc-card">
			<div class="card-head">
				<h2 class="card-title">Mandatory Agent Requirements</h2>
				<span class="muted-tag">Security</span>
			</div>
			<ul class="clean-list">
				<li>Include <code class="mono-id">Origin: {origin}</code> on all state-changing requests.</li>
				<li>Check <code class="mono-id">required</code> on challenge endpoints and solve SHA-256 Mini PoW (<code class="mono-id">iced-pow-v1:...</code>).</li>
				<li>Share ONLY <code class="mono-id">public_url</code> (<code class="mono-id">/l#ID</code>); keep <code class="mono-id">admin_url</code> and <code class="mono-id">admin_secret</code> private.</li>
				<li>Direct users to <a href={appPath('/file')}>/file</a> for WebRTC + Post-Quantum WASM P2P file sharing (no server upload endpoints exist).</li>
				<li>Respect hard limits: URLs ≤ 2048 chars, abuse notes ≤ 500 chars, and all anti-malware blocks.</li>
			</ul>
		</article>
	</div>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">Quick Preview Example</h2>
			<button
				type="button"
				class="btn btn-sm"
				on:click={() => copyText(CURL_EXAMPLE, 'curl')}
			>
				<MaterialIcons name={copiedTarget === 'curl' ? 'check' : 'copy'} size={14} />
				<span>{copiedTarget === 'curl' ? 'Copied' : 'Copy'}</span>
			</button>
		</div>
		<pre class="code-block mono-id">{CURL_EXAMPLE}</pre>
	</article>
</section>

<style>
	.doc-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
		gap: 1.1rem;
	}
	.doc-card {
		padding: 1.35rem 1.5rem;
		display: flex;
		flex-direction: column;
		gap: 0.85rem;
		font-size: 0.9rem;
		color: var(--md-on-surface-variant);
	}
	.doc-card strong {
		color: var(--md-on-surface);
	}
	.spec-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
		gap: 0.85rem;
	}
	.spec-box {
		padding: 1rem 1.1rem;
		display: flex;
		flex-direction: column;
		gap: 0.55rem;
	}
	.spec-top {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.5rem;
	}
	.spec-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		margin-top: 0.25rem;
	}
	.muted {
		font-size: 0.82rem;
		color: var(--md-on-surface-variant);
	}
	.clean-list {
		padding-left: 1.15rem;
		display: flex;
		flex-direction: column;
		gap: 0.45rem;
	}
	.code-block {
		padding: 0.95rem 1.1rem;
		border-radius: 12px;
		background: var(--md-surface-container-low);
		border: 1px solid var(--md-outline-variant);
		color: var(--md-on-surface);
		font-size: 0.8rem;
		overflow-x: auto;
		line-height: 1.55;
	}
</style>
