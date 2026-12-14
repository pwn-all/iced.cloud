<script lang="ts">
	export let size = 28;
	export let className = '';
</script>

<svg
	width={size}
	height={size}
	viewBox="0 0 64 64"
	fill="none"
	xmlns="http://www.w3.org/2000/svg"
	class={className}
	aria-hidden="true"
>
	<g stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
		<!-- Primary 6-fold crystal axes -->
		<line x1="32" y1="6" x2="32" y2="58" />
		<line x1="9.5" y1="19" x2="54.5" y2="45" />
		<line x1="54.5" y1="19" x2="9.5" y2="45" />
		<!-- Dendrite branches -->
		<polyline points="26,13 32,19 38,13" />
		<polyline points="26,51 32,45 38,51" />
		<polyline points="13,27.5 21,25.5 18.5,17.5" />
		<polyline points="51,36.5 43,38.5 45.5,46.5" />
		<polyline points="45.5,17.5 43,25.5 51,27.5" />
		<polyline points="18.5,46.5 21,38.5 13,36.5" />
		<!-- Core ice prism -->
		<polygon points="32,25 38,28.5 38,35.5 32,39 26,35.5 26,28.5" fill="currentColor" fill-opacity="0.16" />
	</g>
</svg>
