<script lang="ts">
	import MaterialIcons from './MaterialIcons.svelte';

	export let open = false;
	export let url = '';
	export let title = 'Scan QR Code';
	export let subtitle = '';
	export let warning = '';
	export let filename = 'iced-cloud-qr.svg';
	export let onClose: () => void;

	let svgMarkup = '';
	let qrDataUrl = '';
	let errorText = '';
	let copied = false;

	let generation = 0;
	$: generateQr(open ? url : '');

	async function generateQr(target: string) {
		// A private QR must never be shown or downloaded under the public URL.
		const request = ++generation;
		svgMarkup = '';
		qrDataUrl = '';
		errorText = '';
		copied = false;
		if (!target) return;
		try {
			const { default: QRCode } = await import('qrcode');
			const svg = await QRCode.toString(target, {
				type: 'svg',
				errorCorrectionLevel: 'M',
				margin: 2,
				width: 240,
				color: {
					dark: '#080E16',
					light: '#FFFFFF'
				}
			});
			if (request !== generation) return;
			svgMarkup = svg;
			qrDataUrl = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
		} catch {
			if (request !== generation) return;
			errorText = 'Unable to generate QR code.';
		}
	}

	function modalAction(node: HTMLDialogElement) {
		const previous = document.activeElement;
		if (!node.open) {
			node.showModal();
		}
		return {
			destroy() {
				if (node.open) node.close();
				if (previous instanceof HTMLElement && previous.isConnected) {
					previous.focus({ preventScroll: true });
				}
			}
		};
	}

	function handleDialogClick(e: MouseEvent) {
		if (e.target === e.currentTarget) {
			onClose();
		}
	}

	async function handleCopy() {
		if (!url) return;
		errorText = '';
		try {
			await navigator.clipboard.writeText(url);
			copied = true;
			setTimeout(() => (copied = false), 1800);
		} catch {
			errorText = 'Clipboard access denied. Copy the URL below manually.';
		}
	}

	function handleDownloadSvg() {
		if (!svgMarkup) return;
		const blob = new Blob([svgMarkup], { type: 'image/svg+xml;charset=utf-8' });
		const objUrl = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = objUrl;
		a.download = filename;
		document.body.appendChild(a);
		a.click();
		a.remove();
		setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
	}
</script>

{#if open}
	<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
	<!-- svelte-ignore a11y_click_events_have_key_events -->
	<dialog
		use:modalAction
		class="native-qr-modal"
		aria-label={title}
		on:cancel|preventDefault={onClose}
		on:click={handleDialogClick}
	>
		<div class="qr-dialog exec-card">
			<div class="dialog-head">
				<div class="head-copy">
					<span class="head-icon"><MaterialIcons name="qr" size={18} /></span>
					<div>
						<h3>{title}</h3>
						{#if subtitle}
							<p class="muted">{subtitle}</p>
						{/if}
					</div>
				</div>
				<button type="button" class="md-icon-btn" aria-label="Close QR dialog" on:click={onClose}>
					<MaterialIcons name="close" size={19} />
				</button>
			</div>

			{#if warning}
				<div class="alert alert-warning" role="alert">
					<MaterialIcons name="warning" size={18} />
					<span>{warning}</span>
				</div>
			{/if}

			{#if errorText}
				<div class="alert alert-error" role="alert">{errorText}</div>
			{:else if qrDataUrl}
				<div class="qr-frame">
					<img src={qrDataUrl} alt={`QR code for ${title}`} width="224" height="224" />
				</div>
			{/if}

			<div class="url-pill md-card-tonal">
				<code class="mono-id">{url}</code>
			</div>

			<div class="dialog-actions">
				<button type="button" class="btn md-btn-tonal" on:click={handleDownloadSvg} disabled={!svgMarkup}>
					<MaterialIcons name="download" size={17} />
					<span>SVG</span>
				</button>
				<button type="button" class="btn btn-primary" on:click={handleCopy}>
					<MaterialIcons name={copied ? 'check' : 'copy'} size={17} />
					<span>{copied ? 'Copied' : 'Copy link'}</span>
				</button>
			</div>
		</div>
	</dialog>
{/if}

<style>
	.native-qr-modal {
		margin: auto;
		padding: 0;
		border: none;
		background: transparent;
		color: inherit;
		width: min(calc(100vw - 32px), 380px);
		max-width: none;
		max-height: calc(100dvh - 32px);
		overflow: visible;
	}

	.native-qr-modal::backdrop {
		background: rgba(6, 12, 20, 0.68);
		backdrop-filter: blur(8px);
	}

	:global([data-theme='light']) .native-qr-modal::backdrop {
		background: rgba(12, 25, 38, 0.34);
	}

	.qr-dialog {
		width: 100%;
		max-height: calc(100dvh - 32px);
		overflow-y: auto;
		overscroll-behavior: contain;
		border-radius: 28px;
		box-shadow: var(--md-elevation-3);
		padding: 1.4rem 1.5rem;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 1rem;
		text-align: center;
	}

	.dialog-head {
		width: 100%;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.7rem;
		text-align: left;
	}

	.head-copy {
		display: flex;
		align-items: center;
		gap: 0.65rem;
		min-width: 0;
	}

	.head-icon {
		width: 34px;
		height: 34px;
		border-radius: 10px;
		background: var(--md-primary-container);
		color: var(--md-primary-bright);
		display: grid;
		place-items: center;
		flex-shrink: 0;
	}

	.dialog-head h3 {
		font-size: 0.98rem;
		font-weight: 600;
		color: var(--md-primary-bright);
		line-height: 1.2;
	}

	.muted {
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
		margin-top: 0.12rem;
	}

	.qr-frame {
		padding: 12px;
		border-radius: 16px;
		background: #ffffff;
		border: 1px solid var(--md-outline-variant);
		display: grid;
		place-items: center;
		max-width: 100%;
	}

	.qr-frame img {
		display: block;
		border-radius: 8px;
		width: min(224px, 100%);
		height: auto;
	}

	.url-pill {
		width: 100%;
		padding: 0.65rem 0.9rem;
		font-size: 0.8rem;
		color: var(--md-primary-bright);
		overflow-wrap: anywhere;
		user-select: all;
	}

	.dialog-actions {
		width: 100%;
		display: grid;
		grid-template-columns: 1fr 1.5fr;
		gap: 0.65rem;
	}
</style>
