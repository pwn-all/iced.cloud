<script lang="ts" module>
	export type ConnectionStage = 'lan' | 'p2p' | 'turn';
</script>

<script lang="ts">
	import { onDestroy } from 'svelte';
	import MaterialIcons from './MaterialIcons.svelte';

	export let currentStage: ConnectionStage | null = null;
	export let failedStages: ConnectionStage[] = [];
	export let connectedStage: ConnectionStage | null = null;
	export let turnEnabled = false;
	export let stageDeadlineMs: number | null = null;

	const STEPS: Array<{ id: ConnectionStage; label: string }> = [
		{ id: 'lan', label: 'Direct (LAN)' },
		{ id: 'p2p', label: 'Direct P2P' },
		{ id: 'turn', label: 'STUN / TURN' }
	];

	let remainingSec = '';
	let tickTimer: ReturnType<typeof setInterval> | null = null;

	function stopTick() {
		if (tickTimer) {
			clearInterval(tickTimer);
			tickTimer = null;
		}
	}

	function updateRemaining() {
		if (!stageDeadlineMs || connectedStage || !currentStage) {
			remainingSec = '';
			stopTick();
			return;
		}
		const leftMs = Math.max(0, stageDeadlineMs - Date.now());
		remainingSec = `${(leftMs / 1000).toFixed(1)}s`;
		if (leftMs <= 0) {
			stopTick();
		}
	}

	$: if (typeof window !== 'undefined') {
		stopTick();
		if (currentStage && !connectedStage && stageDeadlineMs) {
			updateRemaining();
			tickTimer = setInterval(updateRemaining, 100);
		} else {
			remainingSec = '';
		}
	}

	onDestroy(stopTick);

	function statusOf(
		id: ConnectionStage,
		cur: ConnectionStage | null,
		failed: ConnectionStage[],
		connected: ConnectionStage | null,
		hasTurn: boolean
	): 'connected' | 'active' | 'failed' | 'disabled' | 'pending' {
		if (connected === id) return 'connected';
		if (failed.includes(id)) return 'failed';
		if (cur === id) return 'active';
		if (id === 'turn' && !hasTurn) return 'disabled';
		return 'pending';
	}
</script>

<div class="stage-tracker" role="status" aria-live="polite" aria-label="Connection route stages">
	{#each STEPS as step, i (step.id)}
		{@const st = statusOf(step.id, currentStage, failedStages, connectedStage, turnEnabled)}
		<div
			class="stage-pill"
			class:is-active={st === 'active'}
			class:is-failed={st === 'failed'}
			class:is-connected={st === 'connected'}
			class:is-disabled={st === 'disabled'}
		>
			<span class="stage-mark" aria-hidden="true">
				{#if st === 'connected'}
					<MaterialIcons name="check" size={13} />
				{:else if st === 'failed'}
					✕
				{:else if st === 'active'}
					<span class="pulse-dot"></span>
				{:else}
					<span class="idle-dot"></span>
				{/if}
			</span>
			<span class="stage-label" class:crossed={st === 'failed'}>
				{step.label}
				{#if st === 'active' && remainingSec}
					<span class="stage-timer mono-id" aria-hidden="true">{remainingSec}</span>
				{:else if st === 'disabled'}
					<span class="off-tag">(off)</span>
				{/if}
			</span>
		</div>
		{#if i < STEPS.length - 1}
			<span class="stage-arrow" aria-hidden="true">→</span>
		{/if}
	{/each}
</div>

<style>
	.stage-tracker {
		display: flex;
		align-items: center;
		justify-content: center;
		gap: 0.4rem;
		flex-wrap: wrap;
		padding: 0.55rem 0.75rem;
		border-radius: 14px;
		background: var(--md-surface-container-low);
		border: 1px solid var(--md-outline-variant);
	}
	.stage-pill {
		display: inline-flex;
		align-items: center;
		gap: 0.38rem;
		padding: 0.28rem 0.65rem;
		border-radius: 999px;
		font-size: 0.78rem;
		font-weight: 500;
		color: var(--md-on-surface-variant);
		border: 1px solid transparent;
		transition:
			background-color 180ms var(--md-ease-emphasized),
			border-color 180ms var(--md-ease-emphasized),
			color 180ms var(--md-ease-emphasized),
			opacity 180ms var(--md-ease-emphasized);
	}
	.stage-pill.is-active {
		background: var(--md-primary-container);
		border-color: rgba(121, 184, 215, 0.45);
		color: var(--md-on-primary-container);
		font-weight: 600;
	}
	.stage-pill.is-connected {
		background: var(--md-success-container);
		border-color: rgba(101, 191, 163, 0.45);
		color: var(--success);
		font-weight: 600;
	}
	.stage-pill.is-failed {
		color: var(--md-on-error-container);
	}
	.stage-pill.is-disabled {
		opacity: 0.5;
	}
	.stage-mark {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 14px;
		height: 14px;
		font-size: 0.72rem;
		font-weight: 700;
	}
	.pulse-dot {
		width: 7px;
		height: 7px;
		border-radius: 50%;
		background: var(--md-primary-bright);
		box-shadow: 0 0 0 0 rgba(166, 222, 255, 0.6);
		animation: stage-pulse 1.3s ease-out infinite;
	}
	.idle-dot {
		width: 6px;
		height: 6px;
		border-radius: 50%;
		border: 1.5px solid currentColor;
		opacity: 0.5;
	}
	.stage-label.crossed {
		text-decoration: line-through;
		text-decoration-thickness: 1.6px;
	}
	.off-tag {
		font-size: 0.7rem;
		opacity: 0.8;
		margin-left: 0.15rem;
	}
	.stage-timer {
		font-size: 0.72rem;
		font-weight: 600;
		margin-left: 0.32rem;
		padding: 0.06rem 0.38rem;
		border-radius: 999px;
		background: var(--md-surface-container-low);
		border: 1px solid var(--md-outline-variant);
		color: var(--md-primary-bright);
		font-variant-numeric: tabular-nums;
	}
	.stage-arrow {
		font-size: 0.75rem;
		color: var(--md-on-surface-variant);
		opacity: 0.4;
	}
	@keyframes stage-pulse {
		0% {
			box-shadow: 0 0 0 0 rgba(166, 222, 255, 0.65);
		}
		70% {
			box-shadow: 0 0 0 7px rgba(166, 222, 255, 0);
		}
		100% {
			box-shadow: 0 0 0 0 rgba(166, 222, 255, 0);
		}
	}
</style>
