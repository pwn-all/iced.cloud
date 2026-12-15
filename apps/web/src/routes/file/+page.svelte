<script lang="ts">
	import { appPath } from '@lib/paths';
	import HomeWorkspace from '@lib/components/HomeWorkspace.svelte';
	import { onMount } from 'svelte';
	import { loadAsyncCryptoEngine } from '@lib/crypto/cryptoWorkerClient';

	onMount(() => {
		// Share the cold worker startup with file selection on the dedicated file page.
		void loadAsyncCryptoEngine().catch(() => {});
	});
</script>

<svelte:head>
	<link rel="preconnect" href={appPath('/')} />
</svelte:head>

<HomeWorkspace initialMode="files" />
