import { unthrottledClearTimeout, unthrottledSetTimeout } from './unthrottledTimer';

// Chromium can take another minute to report close on a dead path.
export function closeStalledSocket(ws: WebSocket) {
	const disconnected = ws.onclose;
	ws.onclose = null;
	ws.close();
	disconnected?.call(ws, new CloseEvent('close'));
}

export function openSignalingSocket(url: string): WebSocket {
	const ws = new WebSocket(url);
	const timer = unthrottledSetTimeout(() => {
		if (ws.readyState === WebSocket.CONNECTING) closeStalledSocket(ws);
	}, 10_000);
	const clear = () => unthrottledClearTimeout(timer);
	ws.addEventListener('open', clear, { once: true });
	ws.addEventListener('close', clear, { once: true });
	return ws;
}

// The API requires authentication within 15 seconds of opening a socket.
const MAX_AGE_MS = 10_000;
// An upgrade that takes longer than this hangs.
const MAX_CONNECT_MS = 3_000;
let typing: { url: string; ws: WebSocket; at: number } | null = null;

/** Called with every key of the PIN: a distant receiver then saves three round trips. */
export function preopenSignaling(url: string): WebSocket {
	const age = performance.now() - (typing?.at ?? 0);
	if (typing?.url === url && (typing.ws.readyState === WebSocket.OPEN ? age < MAX_AGE_MS
		: typing.ws.readyState === WebSocket.CONNECTING && age < MAX_CONNECT_MS)) return typing.ws;
	typing?.ws.close();
	typing = { url, ws: openSignalingSocket(url), at: performance.now() };
	return typing.ws;
}

// Called only after the receiver submits the PIN and accepts the save location.
// Overlap the WebSocket upgrade with local crypto preparation and admission.
// The caller owns authentication. This function sends no application messages.
export async function prepareReceiverSignaling<T>(
	url: string,
	signal: AbortSignal,
	prepare: () => Promise<T>
): Promise<{ ws: WebSocket; prepared: T }> {
	signal.throwIfAborted();
	preopenSignaling(url);
	const { ws, at } = typing!;
	typing = null;
	const close = () => ws.close();
	signal.addEventListener('abort', close, { once: true });
	// A slow WASM load or admission can consume the time for the authentication.
	// Discard the speculative connection in that case, without repeating admission.
	let openedAt = ws.readyState === WebSocket.OPEN ? at : undefined;
	const markOpen = () => { openedAt = performance.now(); };
	ws.addEventListener('open', markOpen, { once: true });
	try {
		const prepared = await prepare();
		signal.throwIfAborted();
		// A socket that was just young enough has a few seconds left for the admission.
		const expiring = openedAt !== undefined && performance.now() - openedAt >= MAX_AGE_MS + 3_000;
		if (expiring || ws.readyState >= WebSocket.CLOSING) {
			ws.close();
			return { ws: openSignalingSocket(url), prepared };
		}
		return { ws, prepared };
	} catch (error) {
		ws.close();
		throw error;
	} finally {
		ws.removeEventListener('open', markOpen);
		signal.removeEventListener('abort', close);
	}
}
