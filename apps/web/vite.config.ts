import path from 'node:path';
import adapterNode from '@sveltejs/adapter-node';
import adapterStatic from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vitest/config';
import { preloadRootError } from './rootErrorPreload.ts';

const isStaticPages = process.env.STATIC_PAGES === '1';
const rawBase = (process.env.PUBLIC_BASE_PATH || '').replace(/\/+$/, '');
const basePath: '' | `/${string}` = rawBase.startsWith('/') ? (rawBase as `/${string}`) : '';
const apiProxyTarget = process.env.VITE_API_PROXY_TARGET || 'http://127.0.0.1:8080';
const startup = preloadRootError(
	isStaticPages
		? adapterStatic({
				pages: 'build-static',
				assets: 'build-static',
				fallback: '404.html',
				strict: false
			})
		: adapterNode()
);

const oldSyntax = [
	'legacy_mode_deprecated', 'event_directive_deprecated', 'class_directive_deprecated',
	'slot_element_deprecated', 'action_deprecated'
];

export default defineConfig({
	plugins: [
		startup.plugin,
		sveltekit({
			preprocess: vitePreprocess(),
			// shortcut: the components use Svelte's older syntax, which only warns so far. Remove this
			// filter when they move to runes, before a Svelte version without that syntax.
			compilerOptions: { warningFilter: (warning) => !oldSyntax.includes(warning.code) },
			adapter: startup.adapter,
			paths: basePath ? { base: basePath } : undefined,
			csp: {
				mode: isStaticPages ? 'hash' : 'auto',
				directives: {
					'default-src': ['self'],
					'script-src': ['self', 'wasm-unsafe-eval'],
					'style-src': ['self', 'unsafe-inline'],
					'img-src': ['self', 'data:'],
					'font-src': ['self'],
					'connect-src': isStaticPages
						? ['self', 'https:', 'wss:', 'http://localhost:*', 'http://127.0.0.1:*', 'ws://localhost:*', 'ws://127.0.0.1:*']
						: ['self', 'wss:', 'ws://localhost:*', 'ws://127.0.0.1:*'],
					'worker-src': ['self', 'blob:'],
					'frame-ancestors': ['none'],
					'base-uri': ['self'],
					'form-action': ['self'],
					'object-src': ['none']
				}
			}
		})
	],
	define: {
		__ICED_BASE_PATH__: JSON.stringify(basePath),
		__ICED_STATIC_PAGES__: JSON.stringify(isStaticPages)
	},
	resolve: {
		alias: {
			'@lib': path.resolve('src/lib')
		},
		// Component tests mount pages, which needs Svelte's browser build.
		...(process.env.VITEST ? { conditions: ['browser'] } : {})
	},
	server: {
		proxy: {
			'/api': {
				target: apiProxyTarget,
				changeOrigin: true,
				ws: true
			}
		}
	},
	preview: {
		proxy: {
			'/api': {
				target: apiProxyTarget,
				changeOrigin: true,
				ws: true
			}
		}
	},
	test: {
		environment: 'jsdom',
		include: ['src/**/*.test.ts'],
		coverage: {
			provider: 'v8',
			include: ['src/**/*.{ts,svelte}'],
			exclude: ['src/**/*.test.ts', 'src/**/*.d.ts', 'src/routes/f/roomHelpers.ts'],
			reporter: ['text-summary', 'json-summary'],
			thresholds: { lines: 90, statements: 90 }
		}
	}
});
