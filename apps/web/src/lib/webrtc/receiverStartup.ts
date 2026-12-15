// Called only after the receiver submits the PIN and accepts the save location.
// Overlap the WebSocket upgrade with local crypto preparation and admission.
// The caller owns authentication. This function sends no application messages.
export async function prepareReceiverSignaling<T>(
	url: string,
	signal: AbortSignal,
	prepare: () => Promise<T>
): Promise<{ ws: WebSocket; prepared: T }> {
	signal.throwIfAborted();
	const ws = new WebSocket(url);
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
			return { ws: new WebSocket(url), prepared };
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
