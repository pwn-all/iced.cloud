<script lang="ts">
	import { appPath } from '@lib/paths';
</script>

<section class="page-shell page-shell-doc">
	<header class="page-head">
		<div class="page-identity">
			<div class="page-title-row">
				<span class="status-pill accent"><span class="status-dot"></span>POLICY</span>
				<h1 class="page-title">Privacy Policy</h1>
			</div>
			<p class="page-sub">
				<span>Effective 2026-12-12</span>
				<span class="sub-sep">·</span>
				<span>https://iced.cloud</span>
				<span class="sub-sep">·</span>
				<span>Zero third-party trackers</span>
			</p>
		</div>
	</header>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">Minimal Data Collection</h2>
			<span class="muted-tag">Privacy first</span>
		</div>
		<p>
			iced.cloud operates without third-party advertising trackers, external analytics scripts, or
			persistent device fingerprinting. Core URL shortening and P2P file sharing require no account.
		</p>
	</article>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">Retention Limits</h2>
			<span class="muted-tag">Ephemeral</span>
		</div>
		<ul class="clean-list">
			<li>Shortened destination URLs: deleted at the expiration shown when you create the link, or sooner by open limit. The longest lifetime is 24 hours for anonymous links and 1 calendar month for registered ones, unless the operator has set a different limit. The link form shows the limit in force.</li>
			<li>Aggregated link analytics: contain zero visitor IP addresses or individual profiles and are deleted after the original maximum link lifetime (or immediately on manual deletion).</li>
			<li>Issued 7-character IDs: retained strictly as bare identifiers without content to prevent old links from ever pointing to new destinations.</li>
			<li>New file rooms allow hosted STUN and TURN by default. These services can see your IP address during connection setup. When the route shows Secure Relay, TURN, or on networks without UDP the iced.cloud WebSocket relay, forwards encrypted data and can observe transfer timing and volume. The WebSocket relay can also tell the number and size of the files. Neither stores any of it.</li>
			<li>File sharing contents, filenames, and folder structures: never stored on iced.cloud servers.</li>
			<li>Rate-limit IP hashes: processed via rotating keyed HMACs in volatile memory (Valkey without disk persistence) and expired automatically.</li>
		</ul>
	</article>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">Accounts</h2>
			<span class="muted-tag">WebAuthn</span>
		</div>
		<p>
			Optional accounts store only a handle, display name, and WebAuthn Passkey public key material.
			You may permanently delete your account and all owned links at any time from <a href={appPath('/account')}>/account</a>.
		</p>
	</article>
</section>

<style>
	.doc-card {
		padding: 1.4rem 1.6rem;
		display: flex;
		flex-direction: column;
		gap: 0.8rem;
	}
	p,
	li {
		color: var(--md-on-surface-variant);
		font-size: 0.87rem;
		line-height: 1.65;
	}
	.clean-list {
		list-style: none;
		display: flex;
		flex-direction: column;
		border-top: 1px solid var(--md-outline-variant);
	}
	.clean-list li {
		padding: 0.62rem 0;
		border-bottom: 1px solid var(--md-outline-variant);
	}
	.clean-list li:last-child {
		border-bottom: none;
		padding-bottom: 0;
	}
</style>
