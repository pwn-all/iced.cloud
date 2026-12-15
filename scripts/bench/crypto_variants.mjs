// Run after scripts/build-web-crypto.sh. No file data or keys leave the process.
import assert from 'node:assert/strict';
import { createHash, randomFillSync } from 'node:crypto';
import { readFile } from 'node:fs/promises';

async function load(path) {
	const base = new URL('../../apps/web/static/wasm/' + path, import.meta.url);
	const mod = await import(new URL('iced_crypto_wasm.js', base));
	mod.initSync({ module: await readFile(new URL('iced_crypto_wasm_bg.wasm', base)) });
	return mod;
}

const portable = await load('');
const simd = await load('simd/');
const block = randomFillSync(new Uint8Array(1024 * 1024));
const payload = block.subarray(0, 16320);
const blocks = 64;
const frames = 4096;
const expected = createHash('sha256');
for (let i = 0; i < blocks; i++) expected.update(block);
const digest = expected.digest('hex');

function connect(host, peer) {
	const params = ['room123', 'host', 'receiver', '123456'];
	const join = new peer.WasmReceiverHandshake(...params);
	const offer = host.WasmHostHandshake.respond(...params, join.client_hello_json());
	const finish = join.finish(offer.server_hello_json());
	const sender = offer.finish(finish.client_confirm_json());
	const receiver = finish.take_session();
	assert.equal(sender.session_id_hex(), receiver.session_id_hex());
	finish.free();
	return [sender, receiver];
}

function verify(host, peer) {
	const [sender, receiver] = connect(host, peer);
	const tx = sender.derive_lane(1, 1);
	const rx = receiver.derive_lane(1, 1);
	for (const [index, bytes] of [payload, block.subarray(0, 17)].entries()) {
		if (index) rx.open_frame_binary(tx.seal_rekey_and_ratchet());
		const wire = tx.seal_frame(3, 1, BigInt(index), index, bytes);
		assert.deepEqual(rx.open_frame_binary(wire).subarray(23), bytes);
	}
	for (const handle of [sender, receiver, tx, rx]) handle.free();
}

function bench(mod) {
	const hash = new mod.WasmSha256();
	const [tx, rx] = connect(mod, mod);
	const start = performance.now();
	for (let i = 0; i < blocks; i++) hash.update(block);
	const hashed = performance.now();
	assert.equal(hash.snapshot_hex(), digest);
	const begin = performance.now();
	for (let i = 0; i < frames; i++) {
		rx.open_frame_binary(tx.seal_frame(3, 1, BigInt(i), 0, payload));
	}
	const end = performance.now();
	for (const handle of [tx, rx, hash]) handle.free();
	return {
		build: mod === portable ? 'portable' : 'simd',
		sha256MiBs: Math.round(blocks * 1000 / (hashed - start)),
		sealAndOpenMiBs: Math.round(frames * payload.length * 1000 / 1048576 / (end - begin))
	};
}

verify(portable, simd);
verify(simd, portable);
console.log(JSON.stringify([portable, simd, simd, portable].map(bench), null, 2));
