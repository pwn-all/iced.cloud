// Temporary files for received data in the origin-private file system.
// A page holds a Web Lock for every temporary file it uses, and the browser
// drops the lock when the page goes away. A file nobody holds is a leftover
// with decrypted data in it.

/** Mark a temporary file as in use. Call the result once the file is gone. */
export function holdTempFile(name: string): Promise<() => void> {
	return new Promise((resolve, reject) => {
		if (!navigator.locks) return resolve(() => {});
		navigator.locks
			.request(name, () => new Promise<void>((release) => resolve(release)))
			.catch(reject);
	});
}

/** Delete temporary files that a closed or crashed page left behind. */
export async function sweepStaleTempFiles(): Promise<void> {
	if (!navigator.locks || !navigator.storage?.getDirectory) return;
	try {
		const root = await navigator.storage.getDirectory();
		const names: string[] = [];
		for await (const name of root.keys()) {
			if (/^iced_(rx|probe)_/.test(name)) names.push(name);
		}
		for (const name of names) {
			await navigator.locks.request(name, { ifAvailable: true }, async (lock) => {
				if (lock) await root.removeEntry(name).catch(() => {});
			});
		}
	} catch {
		// No private file system here, for example in a private window.
	}
}
