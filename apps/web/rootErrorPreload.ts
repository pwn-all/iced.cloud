import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { Adapter } from '@sveltejs/kit';
import type { Plugin } from 'vite';

type BundleFile = { type: 'asset' } | {
	type: 'chunk';
	moduleIds: readonly string[];
	imports: readonly string[];
	viteMetadata?: { importedCss: Set<string> };
};

export function startupFiles(bundle: Record<string, BundleFile>) {
	const files = new Set<string>();
	function visit(file: string) {
		const chunk = bundle[file];
		if (files.has(file) || chunk?.type !== 'chunk') return;
		files.add(file);
		for (const css of chunk.viteMetadata?.importedCss ?? []) files.add(css);
		for (const dependency of chunk.imports) visit(dependency);
	}
	const component = path.resolve('src/routes/+error.svelte').split(path.sep).join('/');
	for (const [file, chunk] of Object.entries(bundle)) {
		if (chunk.type === 'chunk' && chunk.moduleIds.includes(component)) visit(file);
	}
	return files;
}

// SvelteKit waits for the root error component before hydrating, even on a
// successful navigation. Its static imports are absent from the room's HTML.
export function preloadRootError(adapter: Adapter) {
	let files = new Set<string>();
	const plugin: Plugin = {
		name: 'iced:root-error-preload',
		apply: 'build',
		enforce: 'post',
		generateBundle(_, bundle) {
			if (this.environment.name === 'client') files = startupFiles(bundle);
		}
	};

	function addHints(file: string, prefix: string) {
		const html = readFileSync(file, 'utf8');
		const updated = withPreloads(html, files, prefix);
		if (updated !== html) writeFileSync(file, updated);
	}

	// Add hints before adapter-node hashes and compresses its output. Keep the
	// prerendered room portable and the static fallback relative to the site base.
	const wrapped: Adapter = {
		...adapter,
		adapt(builder) {
			return adapter.adapt({
				...builder,
				writePrerendered(dest) {
					const pages = builder.writePrerendered(dest);
					if (pages.includes('f.html')) addHints(path.join(dest, 'f.html'), './');
					return pages;
				},
				async generateFallback(dest) {
					await builder.generateFallback(dest);
					addHints(dest, `${builder.config.paths.base}/`);
				}
			});
		}
	};
	return { plugin, adapter: wrapped };
}

export function withPreloads(html: string, files: Set<string>, prefix: string) {
	const hints: string[] = [];
	for (const file of files) {
		const href = `href="${prefix}${file}"`;
		if (html.includes(href)) continue;
		// Match Vite's eventual cross-origin mode without applying CSS early.
		const rel = file.endsWith('.css') ? 'rel="preload" as="style" crossorigin' : 'rel="modulepreload"';
		hints.push(`<link ${href} ${rel}>`);
	}
	return hints.length ? html.replace('</head>', () => `\t${hints.join('\n\t\t')}\n\t</head>`) : html;
}
