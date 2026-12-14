/** Compile-time base prefix (`""` for root deploys, `"/iced.cloud"` for GitHub Pages subpath). */
export const BASE_PATH: string =
	typeof __ICED_BASE_PATH__ === 'string' && __ICED_BASE_PATH__.startsWith('/')
		? __ICED_BASE_PATH__.replace(/\/+$/, '')
		: '';

/** Prefix an app-absolute route path (e.g. `"/"`, `"/file"`, `"/f#abc"`) with `BASE_PATH`. */
export function appPath(path: string): string {
	if (path === '/') return BASE_PATH ? `${BASE_PATH}/` : '/';
	const clean = path.startsWith('/') ? path : `/${path}`;
	return `${BASE_PATH}${clean}`;
}

/** Strip `BASE_PATH` and trailing slash from a browser `pathname`. */
export function stripBasePath(pathname: string): string {
	let p = pathname;
	if (BASE_PATH && (p === BASE_PATH || p.startsWith(`${BASE_PATH}/`))) {
		p = p.slice(BASE_PATH.length) || '/';
	}
	if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
	return p || '/';
}
