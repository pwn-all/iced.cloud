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
				<span>Effective 2026-12-24</span>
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
			<li>Shortened destination URLs: deleted at the expiration shown when you create the link, or sooner by open limit. The longest lifetime is 24 hours for anonymous links and 31 days for registered ones, unless the operator has set a different limit. The link form shows the limit in force.</li>
			<li>Aggregated link analytics: contain zero visitor IP addresses or individual profiles and are deleted after the original maximum link lifetime (or immediately on manual deletion).</li>
			<li>Issued 7-character IDs: retained strictly as bare identifiers without content to prevent old links from ever pointing to new destinations.</li>
			<li>New file rooms allow hosted STUN, TURN and the WebSocket relay by default. These services can see your IP address during connection setup. When the route shows Secure Relay, TURN or the iced.cloud WebSocket relay forwards encrypted data and can observe transfer timing and volume. The WebSocket relay is used on networks without UDP, on routes with a round trip above about 50 ms, and for small transfers when no direct connection is ready at once (shown as Secure Relay · WebSocket), and can also tell the number and size of the files. Neither stores any of it.</li>
			<li>File sharing contents, filenames, and folder structures: never stored on iced.cloud servers.</li>
			<li>IP addresses: for rate limits, temporary bans and file rooms, the server keeps a keyed hash (HMAC) of your address in volatile memory (Valkey without disk persistence). It expires automatically. The key changes only when the operator replaces it.</li>
			<li>Abuse reports: the ID of the reported link or room, the category, your notes and a keyed hash of your IP address are stored in the database. The hash is removed after 24 hours. The report is deleted after 90 days, or 30 days after a moderator closed it.</li>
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
