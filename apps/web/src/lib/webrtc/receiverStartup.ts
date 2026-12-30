// Chromium can take another minute to report close on a dead path.
export function closeStalledSocket(ws: WebSocket) {
	const disconnected = ws.onclose;
	ws.onclose = null;
	ws.close();
	disconnected?.call(ws, new CloseEvent('close'));
}

export function openSignalingSocket(url: string): WebSocket {
	const ws = new WebSocket(url);
	const timer = setTimeout(() => {
		if (ws.readyState === WebSocket.CONNECTING) closeStalledSocket(ws);
	}, 10_000);
	const clear = () => clearTimeout(timer);
	ws.addEventListener('open', clear, { once: true });
	ws.addEventListener('close', clear, { once: true });
	return ws;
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
	const ws = openSignalingSocket(url);
	const close = () => ws.close();
	signal.addEventListener('abort', close, { once: true });
	// The API requires authentication within 15 seconds of opening a socket.
	// A slow WASM load or admission can consume that window. Discard the
	// speculative connection in that case, without repeating admission.
	let openedAt: number | undefined;
	const markOpen = () => { openedAt = performance.now(); };
	ws.addEventListener('open', markOpen, { once: true });
	try {
		const prepared = await prepare();
		signal.throwIfAborted();
		const expiring = openedAt !== undefined && performance.now() - openedAt >= 10_000;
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
