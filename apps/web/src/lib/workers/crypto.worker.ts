/// <reference lib="webworker" />
// Dedicated Post-Quantum Cryptography Web Worker for iced.cloud.
// Owns all live WasmTransferSession, WasmHostHandshake, WasmReceiverHandshake, and WasmSha256
// instances exclusively off the main UI thread so AEAD/SHA-256 never stalls UI or WebRTC callbacks.

import type {
	SealFrameOutcome,
	SealFrameRequest,
	SealFrameResult
} from '@lib/crypto/cryptoWorkerProtocol';
import type {
	WasmHostHandshakeInstance,
	WasmReceiverHandshakeInstance,
	WasmSha256Instance,
	WasmTransferSessionInstance
} from '@lib/crypto/p2pCrypto';
import { loadP2pCryptoWasm, openSessionFrame, toExactArrayBuffer } from '@lib/crypto/p2pCrypto';

let nextHandle = 1;

const hostHandshakes = new Map<number, WasmHostHandshakeInstance>();
const receiverHandshakes = new Map<number, WasmReceiverHandshakeInstance>();
const sessions = new Map<number, WasmTransferSessionInstance>();
const hashers = new Map<number, WasmSha256Instance>();

function allocHandle(): number {
	return nextHandle++;
}

function sealFrame(item: SealFrameRequest): SealFrameResult {
	const sess = sessions.get(item.sessionHandle);
	if (!sess) throw new Error('Session handle not found.');
	const wire = sess.seal_frame(
		item.frameType,
		item.fileId,
		BigInt(item.chunkIndex),
		item.flags,
		new Uint8Array(item.plaintext)
	);
	return {
		wireBuf: toExactArrayBuffer(wire),
		txDataSeq: sess.tx_data_seq().toString(),
		txControlSeq: sess.tx_control_seq ? sess.tx_control_seq().toString() : '0'
	};
}

self.onmessage = async (ev: MessageEvent) => {
	const req = ev.data as { id: number; op: string; [k: string]: unknown };
	const id = req.id;
	try {
		const mod = await loadP2pCryptoWasm();

		switch (req.op) {
			case 'init': {
				self.postMessage({ id, ok: true, result: true });
				break;
			}
			case 'validate_manifest': {
				mod.wasm_validate_manifest_json(String(req.json));
				self.postMessage({ id, ok: true, result: true });
				break;
			}
			case 'compute_resume_proof': {
				const proof = mod.wasm_compute_resume_proof(String(req.ticket), String(req.sessionIdHex));
				self.postMessage({ id, ok: true, result: proof });
				break;
			}
			case 'verify_resume_proof': {
				const ok = mod.wasm_verify_resume_proof(
					String(req.ticket),
					String(req.sessionIdHex),
					String(req.candidateHex)
				);
				self.postMessage({ id, ok: true, result: ok });
				break;
			}
			case 'host_hs_respond': {
				const hs = mod.WasmHostHandshake.respond(
					String(req.roomId),
					String(req.hostPeerId),
					String(req.receiverPeerId),
					String(req.pin),
					String(req.clientHelloJson)
				);
				const handle = allocHandle();
				hostHandshakes.set(handle, hs);
				self.postMessage({
					id,
					ok: true,
					result: { handle, serverHelloJson: hs.server_hello_json() }
				});
				break;
			}
			case 'host_hs_finish': {
				const handle = Number(req.handle);
				const hs = hostHandshakes.get(handle);
				hostHandshakes.delete(handle);
				if (!hs) throw new Error('Host handshake handle not found.');
				try {
					const sess = hs.finish(String(req.clientConfirmJson));
					hs.free();
					const sessionHandle = allocHandle();
					sessions.set(sessionHandle, sess);
					self.postMessage({
						id,
						ok: true,
						result: {
							sessionHandle,
							sasCode: sess.sas_code(),
							sessionIdHex: sess.session_id_hex()
						}
					});
				} catch (err) {
					hs.free();
					throw err;
				}
				break;
			}
			case 'host_hs_free': {
				const handle = Number(req.handle);
				const hs = hostHandshakes.get(handle);
				hostHandshakes.delete(handle);
				hs?.free();
				self.postMessage({ id, ok: true, result: true });
				break;
			}
			case 'recv_hs_start': {
				const hs = new mod.WasmReceiverHandshake(
					String(req.roomId),
					String(req.hostPeerId),
					String(req.receiverPeerId),
					String(req.pin)
				);
				const handle = allocHandle();
				receiverHandshakes.set(handle, hs);
				self.postMessage({
					id,
					ok: true,
					result: { handle, clientHelloJson: hs.client_hello_json() }
				});
				break;
			}
			case 'recv_hs_finish': {
				const handle = Number(req.handle);
				const hs = receiverHandshakes.get(handle);
				receiverHandshakes.delete(handle);
				if (!hs) throw new Error('Receiver handshake handle not found.');
				try {
					const finishRes = hs.finish(String(req.serverHelloJson));
					const clientConfirmJson = finishRes.client_confirm_json();
					const sess = finishRes.take_session();
					finishRes.free();
					hs.free();
					if (!sess) throw new Error('Missing transfer session after receiver handshake.');
					const sessionHandle = allocHandle();
					sessions.set(sessionHandle, sess);
					self.postMessage({
						id,
						ok: true,
						result: {
							sessionHandle,
							clientConfirmJson,
							sasCode: sess.sas_code(),
							sessionIdHex: sess.session_id_hex()
						}
					});
				} catch (err) {
					hs.free();
					throw err;
				}
				break;
			}
			case 'recv_hs_free': {
				const handle = Number(req.handle);
				const hs = receiverHandshakes.get(handle);
				receiverHandshakes.delete(handle);
				hs?.free();
				self.postMessage({ id, ok: true, result: true });
				break;
			}
			case 'session_derive_lane': {
				const parent = sessions.get(Number(req.sessionHandle));
				if (!parent) throw new Error('Parent session handle not found.');
				const lane = parent.derive_lane(Number(req.laneId), Number(req.incarnation));
				const laneHandle = allocHandle();
				sessions.set(laneHandle, lane);
				self.postMessage({
					id,
					ok: true,
					result: {
						sessionHandle: laneHandle,
						sasCode: lane.sas_code(),
						sessionIdHex: lane.session_id_hex()
					}
				});
				break;
			}
			case 'session_seal_frame': {
				const result = sealFrame(ev.data);
				self.postMessage({ id, ok: true, result }, [result.wireBuf]);
				break;
			}
			case 'sessions_seal_frames': {
				const result: SealFrameOutcome[] = [];
				const transfers: ArrayBuffer[] = [];
				for (const item of req.items as SealFrameRequest[]) {
					// One failed session must not discard another session's advanced sequence.
					try {
						const sealed = sealFrame(item);
						result.push(sealed);
						transfers.push(sealed.wireBuf);
					} catch (err) {
						result.push({ error: err instanceof Error ? err.message : String(err) });
					}
				}
				self.postMessage({ id, ok: true, result }, transfers);
				break;
			}
			case 'session_seal_batch': {
				const sess = sessions.get(Number(req.sessionHandle));
				if (!sess) throw new Error('Session handle not found.');
				const items = req.items as Array<{
					frameType: number;
					fileId: number;
					chunkIndex: string;
					flags: number;
					plaintext: ArrayBuffer;
				}>;
				const wireBufs: ArrayBuffer[] = [];
				for (const item of items) {
					const wire = sess.seal_frame(
						item.frameType,
						item.fileId,
						BigInt(item.chunkIndex),
						item.flags,
						new Uint8Array(item.plaintext)
					);
					wireBufs.push(toExactArrayBuffer(wire));
				}
				self.postMessage(
					{
						id,
						ok: true,
						result: {
							wireBufs,
							txDataSeq: sess.tx_data_seq().toString(),
							txControlSeq: sess.tx_control_seq ? sess.tx_control_seq().toString() : '0'
						}
					},
					wireBufs
				);
				break;
			}
			case 'session_open_frame': {
				const sess = sessions.get(Number(req.sessionHandle));
				if (!sess) throw new Error('Session handle not found.');
				const wire = new Uint8Array(req.wire as ArrayBuffer);
				const opened = openSessionFrame(sess, wire);
				// Structured clone preserves the plaintext offset within the transferred frame.
				self.postMessage({ id, ok: true, result: opened }, [opened.plaintext.buffer]);
				break;
			}
			case 'session_rekey': {
				const sess = sessions.get(Number(req.sessionHandle));
				if (!sess) throw new Error('Session handle not found.');
				const wire = sess.seal_rekey_and_ratchet();
				const wireBuf = toExactArrayBuffer(wire);
				self.postMessage({ id, ok: true, result: wireBuf }, [wireBuf]);
				break;
			}
			case 'session_free': {
				const handle = Number(req.sessionHandle);
				const sess = sessions.get(handle);
				sessions.delete(handle);
				sess?.free();
				self.postMessage({ id, ok: true, result: true });
				break;
			}
			case 'sha256_new': {
				const h = new mod.WasmSha256();
				const handle = allocHandle();
				hashers.set(handle, h);
				self.postMessage({ id, ok: true, result: handle });
				break;
			}
			case 'sha256_update': {
				const h = hashers.get(Number(req.handle));
				if (!h) throw new Error('SHA-256 handle not found.');
				h.update(new Uint8Array(req.data as ArrayBuffer));
				self.postMessage({ id, ok: true, result: true });
				break;
			}
			case 'sha256_snapshot': {
				const h = hashers.get(Number(req.handle));
				if (!h) throw new Error('SHA-256 handle not found.');
				self.postMessage({ id, ok: true, result: h.snapshot_hex() });
				break;
			}
			case 'sha256_free': {
				const handle = Number(req.handle);
				const h = hashers.get(handle);
				hashers.delete(handle);
				h?.free();
				self.postMessage({ id, ok: true, result: true });
				break;
			}
			default:
				throw new Error(`Unknown crypto worker op: ${req.op}`);
		}
	} catch (err) {
		self.postMessage({
			id,
			ok: false,
			error: err instanceof Error ? err.message : String(err)
		});
	}
};
