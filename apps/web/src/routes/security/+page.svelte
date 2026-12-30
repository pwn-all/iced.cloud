<script lang="ts">
	import { MAX_HOST_PAKE_ATTEMPTS } from '@lib/webrtc/admissionGuards';
</script>

<section class="page-shell">
	<header class="page-head">
		<div class="page-identity">
			<div class="page-title-row">
				<span class="status-pill active"><span class="status-dot"></span>ARCHITECTURE</span>
				<h1 class="page-title">Security &amp; Cryptography</h1>
			</div>
			<p class="page-sub">
				<span>Privacy by design</span>
				<span class="sub-sep">·</span>
				<span>Hybrid Post-Quantum P2P</span>
				<span class="sub-sep">·</span>
				<span>Honest security boundaries</span>
			</p>
		</div>
	</header>

	<div class="doc-grid">
		<article class="exec-card doc-card">
			<div class="card-head">
				<h2 class="card-title">WebRTC File Sharing</h2>
				<span class="muted-tag">WebRTC</span>
			</div>
			<p>
				Both browsers must stay online. WebRTC prefers a direct LAN or Internet connection.
				A TURN relay can forward encrypted packets when needed. On networks without UDP, on routes with a round trip above about 50 ms, and for small transfers when no direct connection is ready at once, the API's WebSocket relay
				forwards the same encrypted frames without storing them when hosted relays are enabled
				(shown as <strong>Secure Relay · WebSocket</strong>). There is no file
				upload endpoint. File contents, filenames, folder structure and keys stay private to the peers.
			</p>
		</article>

		<article class="exec-card doc-card">
			<div class="card-head">
				<h2 class="card-title">Hybrid Post-Quantum Handshake</h2>
				<span class="muted-tag">FIPS 203</span>
			</div>
			<p>
				WebRTC transport encryption (DTLS) alone is classical. Above the DataChannel, iced.cloud runs
				a Rust cryptographic protocol compiled to WebAssembly combining peer-to-peer
				<strong>SPAKE2</strong> password authentication, ephemeral <strong>X25519</strong>, and
				NIST FIPS 203 <strong>ML-KEM-768</strong> key encapsulation via <strong>HKDF-SHA-384</strong>.
				Every file chunk and manifest is authenticated with <strong>XChaCha20-Poly1305</strong> using
				direction-separated keys, monotonic sequence numbers, and structured AAD. Silent downgrade to
				classical-only encryption is forbidden.
			</p>
		</article>
	</div>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">What the Server Sees vs. Does Not Store</h2>
			<span class="muted-tag">Zero file storage</span>
		</div>
		<ul class="clean-list">
			<li>
				<strong>Server sees during File Sharing:</strong> temporary room ID, anonymous peer labels,
				connection public IPs, opaque handshake frames, and (only after explicit Host approval)
				WebRTC SDP/ICE signaling messages. When the WebSocket relay carries a transfer (with hosted
				relays enabled, on networks without UDP, on routes with a round trip above about 50 ms, and for
				small transfers when no direct connection is ready at once), the API also forwards sealed frames and sees traffic timing, volume, and
				the number and size of the files.
			</li>
			<li>
				<strong>Server never stores:</strong> file contents, filenames, folder structure, PINs or
				passwords, file session keys, or plaintext link management secrets.
			</li>
			<li>
				<strong>Shortened URLs:</strong> Destination URLs are envelope-encrypted at rest in
				PostgreSQL using an external key encryption key so the backend can enforce access policies
				and deliver redirects. Shortened URLs are <em>not</em> end-to-end encrypted.
			</li>
		</ul>
	</article>

	<article class="exec-card doc-card">
		<div class="card-head">
			<h2 class="card-title">PINs, Passwords &amp; Honest Limitations</h2>
			<span class="muted-tag">Threat model</span>
		</div>
		<p>
			A 6-digit PIN is protected online by single-use admission tokens, IP rate limits, and room
			freezing after 3 failed or broken-off attempts. The host's browser does not rely on the
			server for this: after {MAX_HOST_PAKE_ATTEMPTS} failed or unfinished handshakes it admits
			nobody until the host unlocks the room or rotates the invitation. A PIN still has limited
			entropy (~20 bits). For highly sensitive transfers, use a passphrase of 12+ characters and
			compare the Short Authentication String (SAS) out of band.
		</p>
		<ul class="clean-list">
			<li>
				<strong>Web Delivery Trust:</strong> When loaded directly from a hosted origin, a
				compromised server deployment could serve malicious JavaScript or WebAssembly. To remove
				runtime trust in the signaling/API host for frontend code, you can download and verify the
				standalone static frontend + Rust/WASM bundle (<code>iced-web-static-&lt;tag&gt;.zip</code>
				with <code>SHA256SUMS</code> and SLSA provenance from GitHub Releases, or build from source),
				run it locally, and connect it to any self-hosted or public P2P signaling server via the
				<strong>Backend</strong> selector in the footer of that bundle. This protects your side only:
				an invitation link opens the page of the server that manages the room. The other person
				needs a trusted copy too and opens the room there by its ID (<code>/f#ROOM_ID</code>).
			</li>
			<li>
				<strong>IP Visibility in Direct P2P:</strong> Direct LAN or Internet P2P connections expose
				your IP address to the peer you approve.
			</li>
			<li>
				<strong>STUN and TURN</strong> are enabled by default on iced.cloud. Both services can see
				your IP address during connection setup. A selected TURN relay, or the WebSocket relay used
				on networks without UDP, on long routes and for small transfers, also sees traffic timing and volume. The WebSocket relay can also
				tell how many files you send and how large they are. To prevent relay use, turn off
				<strong>Allow relays (TURN / WebSocket)</strong> in File Sharing Settings before creating a
				room, or choose your own TURN server. STUN can still help establish a direct connection.
			</li>
			<li>
				<strong>No Malware Scanning of Encrypted Files:</strong> Because transfers are end-to-end
				encrypted, iced.cloud cannot inspect received files for malware.
			</li>
			<li>
				<strong>URL Reputation Screening:</strong> Public URLs are checked against local denylists
				and configured reputation providers; URLs containing sensitive tokens/signatures are not
				sent to external scanners without explicit consent.
			</li>
			<li>
				<strong>Automatic Deletion:</strong> A destination URL is wiped by the open that reaches the
				limit, or within about a minute after it expired; aggregated analytics are purged after the
				link's original maximum lifetime.
			</li>
		</ul>
	</article>
</section>

<style>
	.doc-grid {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: 1.15rem;
	}
	@media (max-width: 780px) {
		.doc-grid {
			grid-template-columns: 1fr;
		}
	}
	.doc-card {
		padding: 1.4rem 1.6rem;
		display: flex;
		flex-direction: column;
		gap: 0.85rem;
	}
	p,
	li {
		color: var(--md-on-surface-variant);
		font-size: 0.87rem;
		line-height: 1.65;
	}
	p strong,
	li strong {
		color: var(--md-on-surface);
		font-weight: 600;
	}
	.clean-list {
		list-style: none;
		display: flex;
		flex-direction: column;
		border-top: 1px solid var(--md-outline-variant);
	}
	.clean-list li {
		padding: 0.65rem 0;
		border-bottom: 1px solid var(--md-outline-variant);
	}
	.clean-list li:last-child {
		border-bottom: none;
		padding-bottom: 0;
	}
</style>
