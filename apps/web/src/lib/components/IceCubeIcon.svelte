<script lang="ts">
	export let size = 24;
</script>

<svg
	width={size}
	height={size}
	viewBox="0 0 48 48"
	fill="none"
	xmlns="http://www.w3.org/2000/svg"
	aria-hidden="true"
	class="ice-cube-icon"
>
	<!-- Top translucent facet -->
	<path
		d="M24 6L39.5 14.5L24 23L8.5 14.5L24 6Z"
		fill="currentColor"
		fill-opacity="0.24"
	/>
	<!-- Left shadowed facet -->
	<path
		d="M8.5 14.5L24 23V41.5L8.5 33V14.5Z"
		fill="currentColor"
		fill-opacity="0.11"
	/>
	<!-- Right mid-lit facet -->
	<path
		d="M39.5 14.5L24 23V41.5L39.5 33V14.5Z"
		fill="currentColor"
		fill-opacity="0.17"
	/>
	<!-- Crisp outer crystalline bevel -->
	<path
		d="M24 6L39.5 14.5V33L24 41.5L8.5 33V14.5L24 6Z"
		stroke="currentColor"
		stroke-width="2.2"
		stroke-linejoin="round"
	/>
	<!-- Inner isometric edges -->
	<path
		d="M8.5 14.5L24 23L39.5 14.5M24 23V41.5"
		stroke="currentColor"
		stroke-width="1.8"
		stroke-linecap="round"
		stroke-linejoin="round"
		stroke-opacity="0.82"
	/>
	<!-- Specular ice refraction glints -->
	<path
		d="M17.5 13.8L24 10.2L29.2 13.1"
		stroke="currentColor"
		stroke-width="1.6"
		stroke-linecap="round"
		stroke-linejoin="round"
		stroke-opacity="0.72"
	/>
	<path
		d="M33.8 22.8L29.5 25.2V31.4"
		stroke="currentColor"
		stroke-width="1.4"
		stroke-linecap="round"
		stroke-linejoin="round"
		stroke-opacity="0.5"
	/>
</svg>

<style>
	.ice-cube-icon {
		display: inline-block;
		vertical-align: middle;
		flex-shrink: 0;
	}
</style>
