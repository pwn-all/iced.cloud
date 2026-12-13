<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import { countryFlagEmoji, ISO_COUNTRIES, type CountryOption } from '$lib/api';
	import MaterialIcons from './MaterialIcons.svelte';

	export let label: string;
	export let selected: string[] = [];
	export let disabled = false;
	export let placeholder = 'Search by country or ISO code...';
	export let disabledPlaceholder = 'Disabled while opposite country list is active';
	export let onChange: (next: string[]) => void = () => {};

	const byCode = new Map<string, CountryOption>(ISO_COUNTRIES.map((c) => [c.code, c]));

	let rootEl: HTMLDivElement | null = null;
	let inputEl: HTMLInputElement | null = null;
	let open = false;
	let query = '';
	let highlightIndex = 0;

	$: listId = `country-list-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
	$: activeOptionId =
		open && filtered[highlightIndex] ? `${listId}-${filtered[highlightIndex].code}` : undefined;

	async function scrollHighlightedIntoView() {
		await tick();
		if (!activeOptionId || typeof document === 'undefined') return;
		const el = document.getElementById(activeOptionId);
		el?.scrollIntoView({ block: 'nearest' });
	}

	$: if (disabled && open) {
		open = false;
		query = '';
	}

	$: normalizedQuery = query.trim().toLowerCase();

	$: filtered = (() => {
		if (!normalizedQuery) {
			return ISO_COUNTRIES;
		}
		const exactCode: CountryOption[] = [];
		const prefixMatch: CountryOption[] = [];
		const containsMatch: CountryOption[] = [];
		for (const c of ISO_COUNTRIES) {
			const codeLow = c.code.toLowerCase();
			const nameLow = c.name.toLowerCase();
			if (codeLow === normalizedQuery) {
				exactCode.push(c);
			} else if (codeLow.startsWith(normalizedQuery) || nameLow.startsWith(normalizedQuery)) {
				prefixMatch.push(c);
			} else if (nameLow.includes(normalizedQuery)) {
				containsMatch.push(c);
			}
		}
		return [...exactCode, ...prefixMatch, ...containsMatch];
	})();

	$: if (highlightIndex >= filtered.length) {
		highlightIndex = Math.max(0, filtered.length - 1);
	}

	function handleWindowPointerDown(e: PointerEvent) {
		if (!open || !rootEl) return;
		if (!rootEl.contains(e.target as Node)) {
			open = false;
		}
	}

	$: if (typeof window !== 'undefined') {
		if (open) {
			window.addEventListener('pointerdown', handleWindowPointerDown);
		} else {
			window.removeEventListener('pointerdown', handleWindowPointerDown);
		}
	}

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('pointerdown', handleWindowPointerDown);
		}
	});

	function toggleCode(code: string) {
		if (disabled) return;
		const next = selected.includes(code)
			? selected.filter((c) => c !== code)
			: [...selected, code];
		onChange(next);
		query = '';
		highlightIndex = 0;
		inputEl?.focus();
	}

	function removeCode(code: string) {
		if (disabled) return;
		onChange(selected.filter((c) => c !== code));
	}

	function clearAll() {
		if (disabled) return;
		onChange([]);
		query = '';
	}

	function handleKeyDown(e: KeyboardEvent) {
		if (disabled) return;
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			open = true;
			if (filtered.length > 0) {
				highlightIndex = (highlightIndex + 1) % filtered.length;
				void scrollHighlightedIntoView();
			}
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			open = true;
			if (filtered.length > 0) {
				highlightIndex = (highlightIndex - 1 + filtered.length) % filtered.length;
				void scrollHighlightedIntoView();
			}
		} else if (e.key === 'Enter') {
			if (open && filtered[highlightIndex]) {
				e.preventDefault();
				toggleCode(filtered[highlightIndex].code);
			}
		} else if (e.key === 'Escape') {
			if (open) {
				e.preventDefault();
				e.stopPropagation();
				open = false;
			}
		} else if (e.key === 'Tab') {
			open = false;
		} else if (e.key === 'Backspace' && query === '' && selected.length > 0) {
			removeCode(selected[selected.length - 1]);
		}
	}

	function handleFocusOut(e: FocusEvent) {
		if (!rootEl) return;
		const next = e.relatedTarget as Node | null;
		if (!next || !rootEl.contains(next)) {
			open = false;
		}
	}

	function formatOption(c: CountryOption): string {
		return `${countryFlagEmoji(c.code)} - ${c.code} - ${c.name}`;
	}
</script>

<div class="country-select" class:disabled bind:this={rootEl} on:focusout={handleFocusOut}>
	<div class="cs-head">
		<span class="cs-label">{label}</span>
		{#if selected.length > 0 && !disabled}
			<button type="button" class="cs-clear" on:click={clearAll}>
				Clear ({selected.length})
			</button>
		{/if}
	</div>

	<div
		class="cs-control"
		class:focused={open}
		role="presentation"
		on:mousedown={(e) => {
			if (disabled || e.target === inputEl) return;
			if ((e.target as HTMLElement | null)?.closest('button')) return;
			open = true;
			inputEl?.focus();
		}}
	>
		<div class="cs-tags-and-input">
			{#each selected as code (code)}
				{@const meta = byCode.get(code)}
				<span
					class="cs-chip"
					title={meta ? formatOption(meta) : code}
				>
					<span class="cs-flag" aria-hidden="true">{countryFlagEmoji(code)}</span>
					<span class="mono-id cs-code">{code}</span>
					{#if meta}
						<span class="cs-chip-name">{meta.name}</span>
					{/if}
					{#if !disabled}
						<button
							type="button"
							class="cs-chip-rm"
							aria-label={`Remove ${meta?.name ?? code}`}
							on:mousedown|stopPropagation
							on:click|stopPropagation={() => removeCode(code)}
						>
							×
						</button>
					{/if}
				</span>
			{/each}

			<input
				bind:this={inputEl}
				type="text"
				class="cs-input"
				role="combobox"
				aria-expanded={open}
				aria-haspopup="listbox"
				aria-autocomplete="list"
				aria-controls={listId}
				aria-activedescendant={activeOptionId}
				bind:value={query}
				{disabled}
				placeholder={disabled
					? disabledPlaceholder
					: selected.length > 0
						? 'Add country...'
						: placeholder}
				aria-label={label}
				autocomplete="off"
				spellcheck="false"
				on:focus={() => {
					if (!disabled) open = true;
				}}
				on:input={() => {
					if (!disabled) {
						open = true;
						highlightIndex = 0;
					}
				}}
				on:keydown={handleKeyDown}
			/>
		</div>

		<button
			type="button"
			class="cs-chevron"
			class:open
			tabindex="-1"
			aria-label={open ? 'Close country selector' : 'Open country selector'}
			{disabled}
			on:click|stopPropagation={() => {
				if (disabled) return;
				open = !open;
				if (open) inputEl?.focus();
			}}
		>
			▾
		</button>
	</div>

	{#if open && !disabled}
		<div
			class="cs-dropdown"
			role="listbox"
			aria-multiselectable="true"
			id={listId}
		>
			{#if filtered.length === 0}
				<div class="cs-empty">No matching countries for “{query}”</div>
			{:else}
				{#each filtered as c, idx (c.code)}
					{@const isSelected = selected.includes(c.code)}
					<button
						type="button"
						id={`${listId}-${c.code}`}
						tabindex="-1"
						role="option"
						aria-selected={isSelected}
						class="cs-option"
						class:selected={isSelected}
						class:highlighted={idx === highlightIndex}
						on:mouseenter={() => (highlightIndex = idx)}
						on:mousedown|preventDefault
						on:click={() => toggleCode(c.code)}
					>
						<span class="cs-opt-main">
							<span class="cs-flag" aria-hidden="true">{countryFlagEmoji(c.code)}</span>
							<span class="cs-sep" aria-hidden="true">-</span>
							<span class="mono-id cs-opt-code">{c.code}</span>
							<span class="cs-sep" aria-hidden="true">-</span>
							<span class="cs-opt-name">{c.name}</span>
						</span>
						{#if isSelected}
							<span class="cs-opt-check" aria-hidden="true">
								<MaterialIcons name="check" size={15} />
							</span>
						{/if}
					</button>
				{/each}
			{/if}
		</div>
	{/if}
</div>

<style>
	.country-select {
		position: relative;
		display: flex;
		flex-direction: column;
		gap: 0.35rem;
	}
	.country-select.disabled {
		opacity: 0.48;
	}
	.cs-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.5rem;
	}
	.cs-label {
		font-size: 0.82rem;
		font-weight: 500;
		color: var(--md-on-surface-variant);
	}
	.cs-clear {
		background: none;
		border: none;
		color: var(--md-primary-bright);
		font-size: 0.78rem;
		font-weight: 500;
		padding: 0;
	}
	.cs-clear:hover {
		text-decoration: underline;
	}

	.cs-control {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.45rem;
		min-height: 46px;
		padding: 0.4rem 0.45rem 0.4rem 0.75rem;
		border-radius: 12px;
		border: 1px solid var(--md-control-outline);
		background: var(--md-surface-container-low);
		cursor: text;
		transition:
			border-color 160ms var(--md-ease-emphasized),
			box-shadow 160ms var(--md-ease-emphasized),
			background-color 160ms var(--md-ease-emphasized);
	}
	.country-select:not(.disabled) .cs-control:hover {
		border-color: var(--md-primary);
	}
	.cs-control.focused {
		border-color: var(--md-primary-bright);
		background: var(--md-surface);
		box-shadow: 0 0 0 3px var(--frost-glow);
	}
	.country-select.disabled .cs-control {
		cursor: not-allowed;
		border-color: var(--md-outline-variant);
	}

	.cs-tags-and-input {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.35rem;
	}

	.cs-chip {
		display: inline-flex;
		align-items: center;
		gap: 0.3rem;
		padding: 0.18rem 0.45rem 0.18rem 0.5rem;
		border-radius: 999px;
		background: var(--md-primary-container);
		border: 1px solid rgba(121, 184, 215, 0.32);
		color: var(--md-on-primary-container);
		font-size: 0.76rem;
		line-height: 1.25;
		max-width: 100%;
	}
	.cs-flag {
		font-size: 0.95rem;
		line-height: 1;
		flex-shrink: 0;
	}
	.cs-code {
		font-weight: 600;
		font-size: 0.74rem;
		flex-shrink: 0;
	}
	.cs-chip-name {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		max-width: 96px;
		opacity: 0.9;
	}
	.cs-chip-rm {
		border: none;
		background: transparent;
		color: inherit;
		opacity: 0.85;
		font-size: 0.95rem;
		line-height: 1;
		width: 24px;
		height: 24px;
		border-radius: 50%;
		display: inline-grid;
		place-items: center;
	}
	.cs-chip-rm:hover {
		opacity: 1;
		background: var(--md-state-hover);
	}

	.cs-input {
		flex: 1;
		min-width: 110px;
		border: none;
		background: transparent;
		color: var(--md-on-surface);
		font-size: 0.88rem;
		padding: 0.2rem 0.15rem;
		outline: none;
	}
	.cs-input::placeholder {
		color: var(--md-on-surface-variant);
		opacity: 1;
	}
	.cs-input:disabled {
		cursor: not-allowed;
	}

	.cs-chevron {
		flex-shrink: 0;
		width: var(--target-size);
		height: var(--target-size);
		border: none;
		border-radius: 50%;
		background: transparent;
		color: var(--md-on-surface-variant);
		font-size: 0.95rem;
		display: grid;
		place-items: center;
		transition:
			transform 180ms var(--md-ease-emphasized),
			background-color 140ms var(--md-ease-emphasized);
	}
	.cs-chevron.open {
		transform: rotate(180deg);
		color: var(--md-primary-bright);
	}
	.cs-chevron:hover:not(:disabled) {
		background: var(--md-state-hover);
	}

	.cs-dropdown {
		position: absolute;
		top: calc(100% + 6px);
		left: 0;
		right: 0;
		z-index: 40;
		max-height: 248px;
		overflow-y: auto;
		padding: 0.35rem;
		border-radius: 16px;
		background: var(--md-surface-container-high);
		border: 1px solid var(--md-outline);
		box-shadow: var(--md-elevation-3);
		display: flex;
		flex-direction: column;
		gap: 2px;
	}
	:global([data-theme='light']) .cs-dropdown {
		background: var(--md-surface);
	}

	.cs-option {
		width: 100%;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 0.6rem;
		padding: 0.5rem 0.7rem;
		border: none;
		border-radius: 10px;
		background: transparent;
		color: var(--md-on-surface);
		font-size: 0.85rem;
		text-align: left;
		transition: background-color 110ms var(--md-ease-emphasized);
	}
	.cs-option.highlighted {
		background: var(--md-state-hover);
	}
	.cs-option.selected {
		background: var(--md-primary-container);
		color: var(--md-on-primary-container);
	}
	.cs-opt-main {
		display: inline-flex;
		align-items: center;
		gap: 0.4rem;
		min-width: 0;
	}
	.cs-sep {
		opacity: 0.42;
		font-size: 0.78rem;
		flex-shrink: 0;
	}
	.cs-opt-code {
		font-weight: 600;
		font-size: 0.8rem;
		color: var(--md-primary-bright);
		flex-shrink: 0;
	}
	.cs-option.selected .cs-opt-code {
		color: inherit;
	}
	.cs-opt-name {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.cs-opt-check {
		display: inline-flex;
		color: var(--md-primary-bright);
		flex-shrink: 0;
	}
	.cs-option.selected .cs-opt-check {
		color: inherit;
	}
	.cs-empty {
		padding: 0.85rem;
		text-align: center;
		font-size: 0.83rem;
		color: var(--md-on-surface-variant);
	}
</style>
