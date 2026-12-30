<script lang="ts">
	import { appPath } from '@lib/paths';
</script>

<section class="page-shell page-shell-doc">
	<header class="page-head">
		<div class="page-identity">
			<div class="page-title-row">
				<span class="status-pill"><span class="status-dot"></span>LEGAL</span>
				<h1 class="page-title">Terms of Service &amp; Disclaimer</h1>
			</div>
			<p class="page-sub">
				<span>Effective 2026-12-13</span>
				<span class="sub-sep">·</span>
				<span>iced.cloud</span>
			</p>
		</div>
	</header>

	<article id="disclaimer" class="exec-card doc-card disclaimer-card">
		<div class="card-head">
			<h2 class="card-title">Disclaimer &amp; Limitation of Liability</h2>
			<span class="muted-tag">Important Notice</span>
		</div>
		<p>
			<strong>Neutral Technical Intermediary:</strong> iced.cloud is an independent, automated,
			ephemeral link-shortening and peer-to-peer signaling utility. All shortened URLs, destination
			targets, room sessions, and transferred files are created, shared, and controlled solely by
			end users. The site operator does not author, endorse, monitor, control, or guarantee any
			user-submitted links, third-party websites, or user-transferred files.
		</p>
		<p>
			<strong>No Guarantee on Third-Party Links or Encrypted Files:</strong> Automated domain and
			reputation screening is provided strictly on a best-effort basis and cannot detect every
			malicious, fraudulent, or illegal resource. For end-to-end encrypted P2P file sharing, files
			are encrypted in the sender's browser and sent to the other peer directly or, when no direct
			path exists, the route is long, or a small transfer would have to wait for one, through a
			relay that forwards only encrypted data; the operator has no
			technical ability to view, decrypt, inspect, or moderate transferred file contents.
		</p>
		<p>
			<strong>Provided &ldquo;AS IS&rdquo; Without Warranty:</strong> The service is provided on an
			&ldquo;AS IS&rdquo; and &ldquo;AS AVAILABLE&rdquo; basis without warranties of any kind,
			whether express, implied, or statutory, including without limitation implied warranties of
			merchantability, fitness for a particular purpose, uninterrupted availability, security, or
			non-infringement.
		</p>
		<p>
			<strong>No Operator Liability:</strong> To the maximum extent permitted by applicable law, the
			site operator, administrators, maintainers, and contributors shall not be liable for any
			direct, indirect, incidental, special, consequential, exemplary, or punitive damages &mdash;
			including loss of data, loss of profits, malware infection, phishing, fraud, unauthorized
			access, privacy exposure, or legal claims &mdash; arising out of or relating to your use of,
			or inability to use, iced.cloud, opening any shortened link, or sending/receiving any file.
			You interact with external links and peer transfers strictly at your own risk.
		</p>
		<p>
			<strong>User Responsibility &amp; Indemnification:</strong> You are solely responsible for
			ensuring that your links, files, and actions comply with all applicable local, national, and
			international laws. By using iced.cloud, you agree to indemnify and hold harmless the site
			operator from any claims, damages, liabilities, or expenses arising from your content or
			misuse of the service.
		</p>
	</article>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">Acceptable Use</h2>
			<span class="muted-tag">Safety</span>
		</div>
		<p>
			You may not use iced.cloud to distribute malware, phishing pages, credential-harvesting sites,
			scams, copyright-infringing material, illegal content, or to abuse platform infrastructure via
			automated scraping, spam, or denial-of-service attacks.
		</p>
	</article>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">Ephemeral Availability</h2>
			<span class="muted-tag">Temporary</span>
		</div>
		<p>
			All shortened links and file rooms are temporary by design. iced.cloud provides no guarantee of
			permanent storage, uptime, or delivery. Users are responsible for verifying recipients, SAS
			verification codes, and files before accepting any transfer.
		</p>
	</article>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">Abuse Enforcement &amp; Takedowns</h2>
			<span class="muted-tag">Abuse</span>
		</div>
		<p>
			Links flagged by automated threat screening or confirmed moderation review may be blocked or
			deleted at any time without prior notice. Report suspected abuse, phishing, malware, or
			unlawful links at <a href={appPath('/abuse')}>/abuse</a>.
		</p>
	</article>
</section>

<style>
	.doc-card {
		padding: 1.4rem 1.6rem;
		display: flex;
		flex-direction: column;
		gap: 0.75rem;
	}
	.disclaimer-card {
		border-color: color-mix(in srgb, var(--md-primary-bright) 34%, var(--md-outline-variant));
		scroll-margin-top: 1.5rem;
	}
	p {
		color: var(--md-on-surface-variant);
		font-size: 0.87rem;
		line-height: 1.65;
	}
	p strong {
		color: var(--md-on-surface);
		font-weight: 600;
	}
</style>
