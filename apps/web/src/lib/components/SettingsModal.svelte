<script lang="ts">
	import MaterialIcons from './MaterialIcons.svelte';

	export let open = false;
	export let title = 'Settings';
	export let subtitle = 'Changes apply immediately';
	export let maxWidth = 560;
	export let onClose: () => void;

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
</script>

{#if open}
	<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
	<!-- svelte-ignore a11y_click_events_have_key_events -->
	<dialog
		use:modalAction
		class="native-modal"
		style={`--modal-max-w:${maxWidth}px`}
		aria-label={title}
		on:cancel|preventDefault={onClose}
		on:click={handleDialogClick}
	>
		<div class="settings-dialog exec-card">
			<div class="dialog-head">
				<div class="head-copy">
					<span class="head-icon"><MaterialIcons name="settings" size={17} /></span>
					<div>
						<h3>{title}</h3>
						{#if subtitle}
							<p class="dialog-sub">{subtitle}</p>
						{/if}
					</div>
				</div>
				<button type="button" class="md-icon-btn" aria-label="Close settings" on:click={onClose}>
					<MaterialIcons name="close" size={18} />
				</button>
			</div>

			<div class="dialog-body">
				<slot />
			</div>
		</div>
	</dialog>
{/if}

<style>
	.native-modal {
		margin: auto;
		padding: 0;
		border: none;
		background: transparent;
		color: inherit;
		width: min(calc(100vw - 32px), var(--modal-max-w, 560px));
		max-width: none;
		max-height: calc(100dvh - 32px);
		overflow: visible;
	}

	.native-modal::backdrop {
		background: rgba(6, 12, 20, 0.66);
		backdrop-filter: blur(8px);
	}

	:global([data-theme='light']) .native-modal::backdrop {
		background: rgba(12, 25, 38, 0.34);
	}

	.settings-dialog {
		width: 100%;
		max-height: calc(100dvh - 32px);
		overflow-y: auto;
		overscroll-behavior: contain;
		border-radius: 28px;
		box-shadow: var(--md-elevation-3);
		padding: 1.4rem 1.6rem 1.55rem;
		display: flex;
		flex-direction: column;
		gap: 1.05rem;
	}

	.dialog-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.75rem;
		padding-bottom: 0.85rem;
		border-bottom: 1px solid var(--md-outline-variant);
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
		font-size: 1rem;
		font-weight: 600;
		letter-spacing: -0.015em;
		color: var(--md-primary-bright);
		line-height: 1.2;
	}

	.dialog-sub {
		font-size: 0.77rem;
		color: var(--md-on-surface-variant);
		margin-top: 0.12rem;
	}

	.dialog-body {
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}

	/* Keep country picker dropdown unclipped inside scrolling modal */
	.dialog-body :global(.cs-dropdown) {
		position: static;
		max-height: min(248px, 32dvh);
		overflow-y: auto;
		overscroll-behavior: contain;
		flex: none;
		margin-top: 0.25rem;
		box-shadow: none;
	}

	@media (max-width: 480px) {
		.settings-dialog {
			padding: 1.15rem 1.2rem 1.3rem;
			border-radius: 24px;
		}
	}
</style>
