// @vitest-environment node
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { startupFiles, withPreloads } from '../rootErrorPreload';

describe('room startup preloads', () => {
	it('follows the error component’s static imports, including shared CSS and cycles', () => {
		const error = path.resolve('src/routes/+error.svelte').split(path.sep).join('/');
		const files = startupFiles({
			'error-hash.js': { type: 'chunk', moduleIds: [error], imports: ['icon.js'] },
			'icon.js': {
				type: 'chunk', moduleIds: [], imports: ['runtime.js'],
				viteMetadata: { importedCss: new Set(['icon.css']) }
			},
			'runtime.js': { type: 'chunk', moduleIds: [], imports: ['icon.js'] },
			'unrelated.js': { type: 'chunk', moduleIds: [], imports: ['runtime.js'] }
		});
		expect(files).toEqual(new Set(['error-hash.js', 'icon.js', 'icon.css', 'runtime.js']));
	});

	it.each(['./', '/', '/repo/'])('adds only missing hints with prefix %s', (prefix) => {
		const existing = `<link href="${prefix}shared.js" rel="modulepreload">`;
		const html = `<head>${existing}</head><body><script>start()</script></body>`;
		const files = new Set(['error.js', 'error.css', 'shared.js']);
		const result = withPreloads(html, files, prefix);
		expect(result).toContain(`<link href="${prefix}error.js" rel="modulepreload">`);
		expect(result).toContain(`<link href="${prefix}error.css" rel="preload" as="style" crossorigin>`);
		expect(result).not.toContain('rel="stylesheet"');
		expect(result.split('shared.js')).toHaveLength(2);
		expect(result.split('</head>')[1]).toBe(html.split('</head>')[1]);
		expect(withPreloads(result, files, prefix)).toBe(result);
	});
});
