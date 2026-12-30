import { describe, expect, it, vi } from 'vitest';
import {
	CHUNK_PAYLOAD_BYTES,
	checkFileSelection,
	clearPendingHostRoom,
	computeFilePrefixSha256,
	decodeReceivedBitmap,
	detectConnectionDetails,
	encodeReceivedBitmap,
	FRAME_CONTROL,
	FRAME_FILE_CHUNK,
	FRAME_FILE_COMPLETE,
	FRAME_MANIFEST,
	getBackpressureWatermarks,
	getPendingHostRoom,
	getSessionHostRoomMeta,
	HostFileSender,
	isBitmapBitSet,
	ReceiverFileSaver,
	setPendingHostRoom,
	type PendingHostRoomHandoff
} from './transferEngine';
import { ScreenWakeLockController, type WakeLockState } from './wakeLock';
import { generateResumeTicket, unpackOpenedFrameBinary } from '@lib/crypto/p2pCrypto';
import type { AsyncTransferSession } from '@lib/crypto/cryptoWorkerClient';

describe('SCTP chunking & adaptive backpressure tuning', () => {
	it('uses <=16 KiB wire-safe chunks and dynamic BDP-adaptive watermarks across any link speed & RTT', () => {
		expect(CHUNK_PAYLOAD_BYTES).toBe(16 * 1024 - 64);

		// Cold start uses gentle initial watermarks (prevents cold-start router microbursts)
		const relayCold = getBackpressureWatermarks('Secure Relay');
		const directCold = getBackpressureWatermarks('Direct P2P');
		const lanCold = getBackpressureWatermarks('Local network');
		expect(relayCold.high).toBe(128 * 1024);
		expect(relayCold.low).toBe(64 * 1024);
		expect(directCold.high).toBe(512 * 1024);
		expect(lanCold.high).toBe(512 * 1024);

		// Slow/lossy 5G relay (300 KB/s @ 480ms, 2 lanes) stays compact to prevent bufferbloat
		const slow5g = getBackpressureWatermarks('Secure Relay', 300 * 1024, 480, 2);
		expect(slow5g.high).toBeGreaterThanOrEqual(192 * 1024);
		expect(slow5g.high).toBeLessThanOrEqual(320 * 1024);

		// Fast WAN TURN UDP (12 MB/s @ 100ms, 2 lanes) automatically expands up to 1 MiB/lane
		const fastWan = getBackpressureWatermarks('Secure Relay', 12 * 1024 * 1024, 100, 2, false);
		expect(fastWan.high).toBe(1024 * 1024);

		// Fast TURN TCP/TLS starts at 64 KiB and caps strictly at 112 KiB/lane (prevents Chromium IpcPacketSocket discards)
		const coldTcpTurn = getBackpressureWatermarks('Secure Relay', 0, null, 1, true);
		expect(coldTcpTurn.high).toBe(64 * 1024);
		const fastTcpTurn = getBackpressureWatermarks('Secure Relay', 12 * 1024 * 1024, 210, 2, true);
		expect(fastTcpTurn.high).toBe(112 * 1024);

		// Gigabit Direct LAN (80 MiB/s @ 20ms, 2 lanes -> 1.375 MiB; 150 MiB/s @ 25ms -> 2 MiB ceiling)
		const fastLan = getBackpressureWatermarks('Local network', 80 * 1024 * 1024, 20, 2);
		expect(fastLan.high).toBe(1408 * 1024);
		expect(fastLan.low).toBeLessThan(fastLan.high);
		const gigabitLan = getBackpressureWatermarks('Local network', 150 * 1024 * 1024, 25, 2);
		expect(gigabitLan.high).toBe(2 * 1024 * 1024);
	});

	it('resumes when the send buffer drains without a bufferedamountlow event', async () => {
		vi.useFakeTimers();
		try {
			const dc = Object.assign(new EventTarget(), {
				readyState: 'open',
				bufferedAmount: 1024 * 1024,
				bufferedAmountLowThreshold: 0
			});
			const lane = { dc, closed: false };
			const sender = new HostFileSender() as unknown as {
				lanes: Map<number, typeof lane>;
				waitForLaneBackpressure(target: typeof lane, high: number, low: number): Promise<void>;
				wakeResolvers: unknown[];
			};
			sender.lanes.set(0, lane);
			const resumed = vi.fn();
			const pending = sender.waitForLaneBackpressure(lane, 512 * 1024, 256 * 1024).then(resumed);
			await vi.advanceTimersByTimeAsync(100);
			expect(resumed).not.toHaveBeenCalled();
			dc.bufferedAmount = dc.bufferedAmountLowThreshold;
			await vi.advanceTimersByTimeAsync(100);
			expect(resumed).toHaveBeenCalledOnce();
			await pending;
			expect(sender.wakeResolvers).toHaveLength(0);
			expect(vi.getTimerCount()).toBe(0);
		} finally {
			vi.useRealTimers();
		}
	});

	it('uses authoritative transport.selectedCandidatePairId and local.relayProtocol without misclassifying TURN TCP/TLS as UDP', async () => {
		const mkPc = (relayProtocol: string, rttSec: number) =>
			({
				connectionState: 'connected',
				async getStats() {
					return new Map<string, Record<string, unknown>>([
						[
							'host-1',
							{ id: 'host-1', type: 'local-candidate', candidateType: 'host', protocol: 'udp' }
						],
						[
							'host-2',
							{ id: 'host-2', type: 'remote-candidate', candidateType: 'host', protocol: 'udp' }
						],
						[
							'pair-decoy-host',
							{
								id: 'pair-decoy-host',
								type: 'candidate-pair',
								state: 'succeeded',
								localCandidateId: 'host-1',
								remoteCandidateId: 'host-2',
								currentRoundTripTime: 0.002
							}
						],
						[
							'local-1',
							{ id: 'local-1', type: 'local-candidate', candidateType: 'relay', protocol: 'udp', relayProtocol }
						],
						[
							'remote-1',
							{ id: 'remote-1', type: 'remote-candidate', candidateType: 'srflx', protocol: 'udp' }
						],
						[
							'pair-selected',
							{
								id: 'pair-selected',
								type: 'candidate-pair',
								selected: true,
								nominated: true,
								state: 'succeeded',
								localCandidateId: 'local-1',
								remoteCandidateId: 'remote-1',
								currentRoundTripTime: rttSec
							}
						],
						[
							'transport-0',
							{ id: 'transport-0', type: 'transport', selectedCandidatePairId: 'pair-selected' }
						]
					]);
				}
			}) as unknown as RTCPeerConnection;

		const udpStats = await detectConnectionDetails(mkPc('udp', 0.104));
		expect(udpStats).toEqual({
			connectionType: 'Secure Relay',
			transportDetail: 'TURN UDP',
			localRelayProtocol: 'udp',
			rttMs: 104
		});

		const tlsStats = await detectConnectionDetails(mkPc('tls', 0.206));
		expect(tlsStats).toEqual({
			connectionType: 'Secure Relay',
			transportDetail: 'TURN TCP/TLS',
			localRelayProtocol: 'tls',
			rttMs: 206
		});
	});
});

describe('Resume prefix hashing & Wake Lock controller', () => {
	it('generates 256-bit hex resume tickets and streams exact prefix slices into async hasher', async () => {
		const t1 = generateResumeTicket();
		const t2 = generateResumeTicket();
		expect(t1).toMatch(/^[0-9a-f]{64}$/);
		expect(t1).not.toBe(t2);

		const received: number[] = [];
		let freed = false;
		const blob = new Blob([new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])]);
		const digest = await computeFilePrefixSha256(blob, 5, async () => ({
			async update(data: Uint8Array) {
				received.push(...data);
			},
			async snapshotHex() {
				return 'a'.repeat(64);
			},
			async free() {
				freed = true;
			}
		}), () => false);
		expect(received).toEqual([1, 2, 3, 4, 5]);
		expect(digest).toBe('a'.repeat(64));
		expect(freed).toBe(true);
	});

	it('acquires, releases, and gracefully degrades Screen Wake Lock', async () => {
		const states: WakeLockState[] = [];
		const releaseMock = vi.fn().mockResolvedValue(undefined);
		const requestMock = vi.fn().mockResolvedValue({
			released: false,
			release: releaseMock,
			addEventListener: vi.fn(),
			removeEventListener: vi.fn()
		});
		const origWakeLock = (navigator as unknown as { wakeLock?: unknown }).wakeLock;
		Object.defineProperty(navigator, 'wakeLock', {
			configurable: true,
			value: { request: requestMock }
		});
		try {
			const ctrl = new ScreenWakeLockController((s) => states.push(s));
			await ctrl.setActive(true);
			expect(requestMock).toHaveBeenCalledWith('screen');
			expect(ctrl.getState()).toBe('active');
			await ctrl.setActive(false);
			expect(releaseMock).toHaveBeenCalledTimes(1);
			expect(ctrl.getState()).toBe('idle');
			ctrl.destroy();
		} finally {
			Object.defineProperty(navigator, 'wakeLock', {
				configurable: true,
				value: origWakeLock
			});
		}
	});
});

describe('file selection check', () => {
	it('refuses a list that is too long to send before the validator sees it', async () => {
		const validate = vi.fn(async () => {});
		const files = Array.from({ length: 5000 }, (_, i) => ({
			fileId: i + 1, relativePath: `${'d'.repeat(900)}/${i}`, file: new File([], 'x'), size: 0, mimeType: ''
		}));
		await expect(checkFileSelection(files, validate)).rejects.toThrow(/file list is too long/);
		expect(validate).not.toHaveBeenCalled();
		await checkFileSelection(files.slice(0, 3), validate);
		expect(validate).toHaveBeenCalledOnce();
	});
});

describe('Host handoff & TURN credential hygiene', () => {
	it('pops in-memory handoff once and strips TURN credentials from sessionStorage', () => {
		const handoff: PendingHostRoomHandoff = {
			roomId: 'p4Xn8Ws',
			shareUrl: 'https://iced.cloud/f#p4Xn8Ws',
			apiBase: 'https://iced.cloud',
			hostToken: 'host_secret_token_12345',
			hostPeerId: 'host_peer_1',
			connectionMode: 'automatic_direct',
			fallbackEnabled: true,
			hostedRelay: true,
			iceServers: [
				{ urls: 'stun:stun.iced.cloud:3478' },
				{
					urls: ['turn:turn.iced.cloud:3478?transport=udp', 'turns:turn.iced.cloud:5349?transport=tcp'],
					username: '1799999999:iced',
					credential: 'super-secret-turn-hmac'
				}
			],
			pinOrPassword: '948271',
			files: []
		};

		setPendingHostRoom(handoff);

		// sessionStorage must NOT contain PIN or TURN username/credential
		const meta = getSessionHostRoomMeta('p4Xn8Ws');
		expect(meta).not.toBeNull();
		expect(meta?.roomId).toBe('p4Xn8Ws');
		const rawStored = window.sessionStorage.getItem('iced_host_meta_p4Xn8Ws') ?? '';
		expect(rawStored.length).toBeGreaterThan(0);
		expect(rawStored).not.toContain('948271');
		expect(rawStored).not.toContain('super-secret-turn-hmac');
		expect(rawStored).not.toContain('1799999999:iced');
		expect(meta?.iceServers.every((s) => !('credential' in s) && !('username' in s))).toBe(true);

		// First read returns full handoff (with in-memory PIN & TURN creds) and deletes global window reference
		const popped = getPendingHostRoom('p4Xn8Ws');
		expect(popped?.pinOrPassword).toBe('948271');
		expect(popped?.iceServers[1].credential).toBe('super-secret-turn-hmac');
		expect((window as unknown as Record<string, unknown>).__icedPendingHostRoom).toBeUndefined();

		clearPendingHostRoom('p4Xn8Ws');
		expect(getPendingHostRoom('p4Xn8Ws')).toBeNull();
		expect(getSessionHostRoomMeta('p4Xn8Ws')).toBeNull();
	});
});

describe('Round-2 P0 crypto framing, security caps, and transport-loss lifecycle', () => {
	it('decodes zero-JSON 23-byte binary opened frames accurately', () => {
		const payload = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
		const buf = new Uint8Array(23 + payload.byteLength);
		const view = new DataView(buf.buffer);
		view.setUint8(0, 0x03); // FRAME_FILE_CHUNK
		view.setUint32(1, 42, false);
		view.setBigUint64(5, 99n, false);
		view.setBigUint64(13, 1234n, false);
		view.setUint16(21, 0x0001, false);
		buf.set(payload, 23);

		const decoded = unpackOpenedFrameBinary(buf);
		expect(decoded.header).toEqual({
			frame_type: 3,
			file_id: 42,
			seq: 99,
			chunk_index: 1234,
			flags: 1
		});
		expect(Array.from(decoded.plaintext)).toEqual([0xde, 0xad, 0xbe, 0xef]);
	});

	it('rejects oversized wire frames and control frames arriving on secondary lanes', async () => {
		const saver = new ReceiverFileSaver(null);
		const fakePc = {} as RTCPeerConnection;
		const fakeDc = { readyState: 'open', send: vi.fn() } as unknown as RTCDataChannel;
		const fakeSess: AsyncTransferSession = {
			sasCode: '123456',
			sessionIdHex: '00'.repeat(16),
			getTxDataSeq: () => 0n,
			getTxControlSeq: () => 0n,
			deriveLane: async () => fakeSess,
			sealFrame: async () => new Uint8Array(0),
			sealFrameBatch: async () => [],
			openFrame: async () => ({
				header: { frame_type: FRAME_CONTROL, file_id: 0, seq: 1, chunk_index: 0, flags: 0 },
				plaintext: new TextEncoder().encode('{}')
			}),
			sealRekeyAndRatchet: async () => new Uint8Array(0),
			free: async () => {}
		};

		// Oversized wire frame rejected before decryption
		await expect(
			saver.enqueueEncryptedFrame(
				fakePc,
				fakeDc,
				fakeSess,
				fakeSess,
				new Uint8Array(300 * 1024),
				async () => {},
				() => {},
				() => {},
				0
			)
		).rejects.toThrow(/exceeds hard maximum/i);

		// Secondary lane carrying FRAME_CONTROL rejected
		const saver2 = new ReceiverFileSaver(null);
		await expect(
			saver2.enqueueEncryptedFrame(
				fakePc,
				fakeDc,
				fakeSess,
				fakeSess,
				new Uint8Array(64),
				async () => {},
				() => {},
				() => {},
				1
			)
		).rejects.toThrow(/secondary lane 1/i);
	});

	it('distinguishes recoverable transport loss from explicit user cancellation on HostFileSender', () => {
		const s1 = new HostFileSender();
		expect(s1.wasTransportLost()).toBe(false);
		s1.cancel();
		expect(s1.wasTransportLost()).toBe(false);

		const s2 = new HostFileSender();
		s2.markTransportLost();
		expect(s2.wasTransportLost()).toBe(true);
	});
});

describe('Dedicated Control Plane (L0), Selective ACK Bitmap, Quarantine & Recovery', () => {
	it('acknowledges the last legacy frame in a 16 MiB relay window', () => {
		const last = Math.floor(16 * 1024 * 1024 / CHUNK_PAYLOAD_BYTES) - 1;
		const sack = encodeReceivedBitmap(0, new Map([[last, true]]));
		expect(sack).not.toBeNull();
		expect(isBitmapBitSet(decodeReceivedBitmap(sack!.bitmapB64), last)).toBe(true);
	});

	it('encodes and decodes sparse out-of-order Selective ACK bitmaps accurately across 256+ chunk spans', () => {
		const reorder = new Map<number, Uint8Array>([
			[101, new Uint8Array(1)],
			[107, new Uint8Array(1)],
			[108, new Uint8Array(1)],
			[356, new Uint8Array(1)]
		]);
		const enc = encodeReceivedBitmap(100, reorder, 512);
		expect(enc).not.toBeNull();
		expect(enc!.base).toBe(100);
		expect(enc!.bitCount).toBe(257);

		const dec = decodeReceivedBitmap(enc!.bitmapB64);
		expect(isBitmapBitSet(dec, 0)).toBe(false); // 100 missing
		expect(isBitmapBitSet(dec, 1)).toBe(true); // 101 present
		expect(isBitmapBitSet(dec, 6)).toBe(false); // 106 missing
		expect(isBitmapBitSet(dec, 7)).toBe(true); // 107 present
		expect(isBitmapBitSet(dec, 8)).toBe(true); // 108 present
		expect(isBitmapBitSet(dec, 256)).toBe(true); // 356 present
		expect(isBitmapBitSet(dec, 257)).toBe(false);

		expect(encodeReceivedBitmap(100, new Map(), 512)).toBeNull();
	});

	it('keeps L0 strictly control-only, prunes SACKed chunks with zero redundant retries, and recovers a stalled bulk lane through EOF', async () => {
		// Minimal pass-through binary framing mock matching unpackOpenedFrameBinary format (23B header + payload)
		const makeMockSession = (): AsyncTransferSession => {
			let seq = 0n;
			const pack = (
				frameType: number,
				fileId: number,
				chunkIndex: bigint,
				flags: number,
				plaintext: Uint8Array
			): Uint8Array => {
				seq += 1n;
				const buf = new Uint8Array(23 + plaintext.byteLength);
				const v = new DataView(buf.buffer);
				v.setUint8(0, frameType);
				v.setUint32(1, fileId, false);
				v.setBigUint64(5, seq, false);
				v.setBigUint64(13, chunkIndex, false);
				v.setUint16(21, flags, false);
				buf.set(plaintext, 23);
				return buf;
			};
			const sess: AsyncTransferSession = {
				sasCode: '999999',
				sessionIdHex: '11'.repeat(16),
				getTxDataSeq: () => seq,
				getTxControlSeq: () => 0n,
				deriveLane: async () => makeMockSession(),
				sealFrame: async (ft, fid, cidx, fl, pt) => pack(ft, fid, cidx, fl, pt),
				sealFrameBatch: async (items) =>
					items.map((it) => pack(it.frameType, it.fileId, it.chunkIndex, it.flags, it.plaintext)),
				openFrame: async (wire) => unpackOpenedFrameBinary(wire),
				sealRekeyAndRatchet: async () => new Uint8Array(0),
				free: async () => {}
			};
			return sess;
		};

		const makeMockPc = () =>
			({
				connectionState: 'connected',
				iceConnectionState: 'connected',
				sctp: { maxMessageSize: 262144 },
				async getStats() {
					return new Map<string, Record<string, unknown>>([
						['l', { id: 'l', type: 'local-candidate', candidateType: 'relay', protocol: 'udp', relayProtocol: 'tls' }],
						['r', { id: 'r', type: 'remote-candidate', candidateType: 'relay', protocol: 'udp' }],
						[
							'p',
							{
								id: 'p',
								type: 'candidate-pair',
								selected: true,
								nominated: true,
								state: 'succeeded',
								localCandidateId: 'l',
								remoteCandidateId: 'r',
								currentRoundTripTime: 0.05
							}
						],
						['t', { id: 't', type: 'transport', selectedCandidatePairId: 'p' }]
					]);
				}
			}) as unknown as RTCPeerConnection;

		const makeMockDc = (onSend: (wire: Uint8Array) => void) => {
			const listeners = new Map<string, Set<() => void>>();
			return {
				readyState: 'open',
				bufferedAmount: 0,
				bufferedAmountLowThreshold: 0,
				addEventListener: (ev: string, fn: () => void) => {
					if (!listeners.has(ev)) listeners.set(ev, new Set());
					listeners.get(ev)!.add(fn);
				},
				removeEventListener: (ev: string, fn: () => void) => {
					listeners.get(ev)?.delete(fn);
				},
				send: (data: Uint8Array) => {
					onSend(new Uint8Array(data));
				}
			} as unknown as RTCDataChannel;
		};

		// Mock URL.createObjectURL / revokeObjectURL & document.createElement('a') for in-memory Receiver closeSink
		const origCreateObj = URL.createObjectURL;
		const origRevokeObj = URL.revokeObjectURL;
		URL.createObjectURL = vi.fn(() => 'blob:mock');
		URL.revokeObjectURL = vi.fn();

		try {
			const sender = new HostFileSender();
			const rxSession0 = makeMockSession();
			const rxSession1 = makeMockSession();
			const rxSession2 = makeMockSession();
			const txSession0 = makeMockSession();
			const txSession1 = makeMockSession();
			const txSession2 = makeMockSession();

			const pc0 = makeMockPc();
			const pc1 = makeMockPc();
			const pc2 = makeMockPc();

			let hostL0DataChunksSent = 0;
			let lane1SentCount = 0;
			let lane2BlackholedCount = 0;
			const lane2Stalled = true; // Simulate Lane 2 blackholing every packet (classic stall!)

			const saver = new ReceiverFileSaver(null);
			const rxPrimaryDc = makeMockDc((ctrlWire) => {
				queueMicrotask(() => {
					void sender.handleReceiverControlFrame(txSession0, ctrlWire);
				});
			});

			const deliverToReceiver = (wire: Uint8Array, laneId: number, laneSess: AsyncTransferSession) => {
				queueMicrotask(() => {
					void saver.enqueueEncryptedFrame(
						pc0,
						rxPrimaryDc,
						laneSess,
						rxSession0,
						wire,
						async () => {},
						() => {},
						() => {},
						laneId
					);
				});
			};

			const txDc0 = makeMockDc((wire) => {
				const frameType = wire[0];
				if (frameType === FRAME_FILE_CHUNK) hostL0DataChunksSent += 1;
				deliverToReceiver(wire, 0, rxSession0);
			});
			const txDc1 = makeMockDc((wire) => {
				lane1SentCount += 1;
				// Briefly raise L1 bufferedAmount so the work-pull scheduler stripes blocks onto L2 too!
				(txDc1 as unknown as { bufferedAmount: number }).bufferedAmount += wire.byteLength;
				setTimeout(() => {
					(txDc1 as unknown as { bufferedAmount: number }).bufferedAmount = Math.max(
						0,
						txDc1.bufferedAmount - wire.byteLength
					);
				}, 5);
				deliverToReceiver(wire, 1, rxSession1);
			});
			const txDc2 = makeMockDc((wire) => {
				lane2BlackholedCount += 1;
				// Lane 2 silently drops every packet (simulates stalled TURN TCP/TLS flow)
				if (!lane2Stalled) {
					deliverToReceiver(wire, 2, rxSession2);
				}
			});

			// Attach both bulk lanes L1 and L2 before sendFiles begins (prewarmed!)
			sender.attachLane(1, pc1, txDc1, txSession1);
			sender.attachLane(2, pc2, txDc2, txSession2);

			// 512 KiB test file (~32 chunks): enough to stripe across L1 & L2 and verify recovery when L2 blackholes!
			const payload = new Uint8Array(512 * 1024);
			for (let i = 0; i < payload.byteLength; i++) payload[i] = i & 0xff;
			const fakeFile = {
				name: 'stall_test.bin',
				size: payload.byteLength,
				type: 'application/octet-stream',
				slice: () => fakeFile,
				stream: () =>
					new ReadableStream<Uint8Array>({
						start(controller) {
							controller.enqueue(payload);
							controller.close();
						}
					})
			} as unknown as File;

			let completedTelemetry = false;
			await sender.sendFiles(
				pc0,
				txDc0,
				txSession0,
				[
					{
						fileId: 1,
						file: fakeFile,
						relativePath: 'stall_test.bin',
						size: payload.byteLength,
						mimeType: 'application/octet-stream'
					}
				],
				(t) => {
					if (t.state === 'completed') completedTelemetry = true;
				},
				{ dedicatedControlLane: true }
			);

			expect(completedTelemetry).toBe(true);
			// Control plane invariant: ZERO bulk file data chunks ever sent over L0 while L1 was healthy!
			expect(hostL0DataChunksSent).toBe(0);
			// Proves L2 genuinely received chunks and blackholed them, and L1 rescued every missing chunk through EOF!
			expect(lane2BlackholedCount).toBeGreaterThan(0);
			expect(lane1SentCount).toBeGreaterThan(lane2BlackholedCount);
		} finally {
			URL.createObjectURL = origCreateObj;
			URL.revokeObjectURL = origRevokeObj;
		}
	}, 15_000);

	it('handles empty (0-byte) files even if FileComplete arrives before the 0-byte chunk', async () => {
		const origCreateObj = URL.createObjectURL;
		const origRevokeObj = URL.revokeObjectURL;
		URL.createObjectURL = vi.fn(() => 'blob:mock');
		URL.revokeObjectURL = vi.fn();

		try {
			const makeSess = (): AsyncTransferSession => {
				let seq = 0n;
				const pack = (ft: number, fid: number, cidx: bigint, fl: number, pt: Uint8Array) => {
					seq += 1n;
					const buf = new Uint8Array(23 + pt.byteLength);
					const v = new DataView(buf.buffer);
					v.setUint8(0, ft);
					v.setUint32(1, fid, false);
					v.setBigUint64(5, seq, false);
					v.setBigUint64(13, cidx, false);
					v.setUint16(21, fl, false);
					buf.set(pt, 23);
					return buf;
				};
				return {
					sasCode: '123456',
					sessionIdHex: '22'.repeat(16),
					getTxDataSeq: () => seq,
					getTxControlSeq: () => 0n,
					deriveLane: async () => makeSess(),
					sealFrame: async (ft, fid, cidx, fl, pt) => pack(ft, fid, cidx, fl, pt),
					sealFrameBatch: async (items) =>
						items.map((it) => pack(it.frameType, it.fileId, it.chunkIndex, it.flags, it.plaintext)),
					openFrame: async (w) => unpackOpenedFrameBinary(w),
					sealRekeyAndRatchet: async () => new Uint8Array(0),
					free: async () => {}
				};
			};

			const pc = {
				connectionState: 'connected',
				iceConnectionState: 'connected',
				async getStats() {
					return new Map();
				}
			} as unknown as RTCPeerConnection;
			const sentCtrl: Uint8Array[] = [];
			const dc = {
				readyState: 'open',
				bufferedAmount: 0,
				send: (d: Uint8Array) => sentCtrl.push(new Uint8Array(d))
			} as unknown as RTCDataChannel;

			const sess = makeSess();
			const saver = new ReceiverFileSaver(null);
			let completed = false;
			let errMsg = '';
			const manifest = {
				protocol_version: 1,
				total_files: 1,
				total_bytes: 0,
				entries: [{ file_id: 1, relative_path: 'empty.txt', size: 0, mime_type: 'text/plain', sha256_hex: null }]
			};
			const deliver = async (wire: Uint8Array, laneId: number) => {
				try {
					await saver.enqueueEncryptedFrame(
						pc,
						dc,
						sess,
						sess,
						wire,
						async () => {},
						() => {},
						(t) => {
							if (t.state === 'completed') completed = true;
						},
						laneId
					);
				} catch (e) {
					errMsg = e instanceof Error ? e.message : String(e);
				}
			};
			await deliver(await sess.sealFrame(0x01, 0, 0n, 1, new TextEncoder().encode(JSON.stringify(manifest))), 0);
			// Deliver FileComplete on L0 BEFORE the 0-byte chunk on L1!
			await deliver(await sess.sealFrame(0x04, 1, 0n, 0, new Uint8Array(0)), 0);
			await deliver(await sess.sealFrame(FRAME_FILE_CHUNK, 1, 0n, 1, new Uint8Array(0)), 1);
			expect(errMsg).toBe('');
			expect(completed).toBe(true);
		} finally {
			URL.createObjectURL = origCreateObj;
			URL.revokeObjectURL = origRevokeObj;
		}
	});

	it('recovers from total bulk-lane loss via immediate replacement request and controlled L0 fallback', async () => {
		const sender = new HostFileSender();
		const replaceCalls: Array<{ laneId: number; reason: string }> = [];
		(
			sender as unknown as {
				onRequestLaneReplacement?: (laneId: number, reason: string) => boolean;
			}
		).onRequestLaneReplacement = (laneId, reason) => {
			replaceCalls.push({ laneId, reason });
			return true;
		};
		const mockPc = {
			connectionState: 'connected',
			iceConnectionState: 'connected',
			sctp: { maxMessageSize: 262144 },
			async getStats() {
				return new Map();
			}
		} as unknown as RTCPeerConnection;
		const makeDc = () =>
			({
				readyState: 'open',
				bufferedAmount: 0,
				bufferedAmountLowThreshold: 0,
				addEventListener: () => {},
				removeEventListener: () => {},
				send: () => {}
			}) as unknown as RTCDataChannel;
		const mockSess = {
			sasCode: '111111',
			sessionIdHex: '33'.repeat(16),
			getTxDataSeq: () => 0n,
			getTxControlSeq: () => 0n,
			deriveLane: async () => mockSess,
			sealFrame: async () => new Uint8Array(23),
			sealFrameBatch: async () => [],
			openFrame: async () => ({
				header: { frame_type: 2, file_id: 0, seq: 1n, chunk_index: 0n, flags: 0 },
				payload: new Uint8Array(0)
			}),
			sealRekeyAndRatchet: async () => new Uint8Array(0),
			free: async () => {}
		} as unknown as AsyncTransferSession;

		// Enable dedicated control plane, attach L1, then detach L1 (total bulk-lane loss!)
		(sender as unknown as { dedicatedControlLane: boolean }).dedicatedControlLane = true;
		sender.attachLane(1, mockPc, makeDc(), mockSess);
		expect(sender.isControlPlaneDedicated()).toBe(true);
		sender.detachLane(1);
		expect(replaceCalls).toEqual([{ laneId: 1, reason: 'all_bulk_lanes_lost' }]);
		// Immediately after loss, still waits briefly for replacement
		expect(sender.isControlPlaneDedicated()).toBe(true);
		// Simulate >4s elapsed without replacement opening -> falls back cleanly to L0 so transfer never deadlocks!
		(sender as unknown as { zeroBulkLanesSince: number }).zeroBulkLanesSince = performance.now() - 4_500;
		expect(sender.isControlPlaneDedicated()).toBe(false);
	});

	it('resets per-lane auth counters on suspendForReconnect and negotiates mobile credit on resume_request', async () => {
		const origUa = navigator.userAgent;
		Object.defineProperty(navigator, 'userAgent', { value: 'iPhone', configurable: true });
		try {
			const makeSess = (): AsyncTransferSession => {
				let seq = 0n;
				const pack = (ft: number, fid: number, cidx: bigint, fl: number, pt: Uint8Array) => {
					seq += 1n;
					const buf = new Uint8Array(23 + pt.byteLength);
					const v = new DataView(buf.buffer);
					v.setUint8(0, ft);
					v.setUint32(1, fid, false);
					v.setBigUint64(5, seq, false);
					v.setBigUint64(13, cidx, false);
					v.setUint16(21, fl, false);
					buf.set(pt, 23);
					return buf;
				};
				return {
					sasCode: '123456',
					sessionIdHex: '44'.repeat(16),
					getTxDataSeq: () => seq,
					getTxControlSeq: () => 0n,
					deriveLane: async () => makeSess(),
					sealFrame: async (ft, fid, cidx, fl, pt) => pack(ft, fid, cidx, fl, pt),
					sealFrameBatch: async (items) =>
						items.map((it) => pack(it.frameType, it.fileId, it.chunkIndex, it.flags, it.plaintext)),
					openFrame: async (w) => unpackOpenedFrameBinary(w),
					sealRekeyAndRatchet: async () => new Uint8Array(0),
					free: async () => {}
				};
			};

			const sess = makeSess();
			const saver = new ReceiverFileSaver(null);
			const pc = {
				connectionState: 'connected',
				iceConnectionState: 'connected',
				async getStats() {
					return new Map();
				}
			} as unknown as RTCPeerConnection;
			const dummyDc = { readyState: 'open', bufferedAmount: 0, send: () => {} } as unknown as RTCDataChannel;
			const manifest = {
				protocol_version: 1,
				total_files: 1,
				total_bytes: 64 * 1024,
				entries: [{ file_id: 1, relative_path: 'a.bin', size: 64 * 1024, mime_type: null, sha256_hex: null }]
			};
			await saver.enqueueEncryptedFrame(
				pc,
				dummyDc,
				sess,
				sess,
				await sess.sealFrame(0x01, 0, 0n, 1, new TextEncoder().encode(JSON.stringify(manifest))),
				async () => {},
				() => {},
				() => {},
				0
			);
			await saver.enqueueEncryptedFrame(
				pc,
				dummyDc,
				sess,
				sess,
				await sess.sealFrame(FRAME_FILE_CHUNK, 1, 0n, 0, new Uint8Array(16320)),
				async () => {},
				() => {},
				() => {},
				1
			);
			const cp = await saver.suspendForReconnect();
			expect(cp).not.toBeNull();
			expect((saver as unknown as { perLaneAuthenticatedBytes: Map<number, number> }).perLaneAuthenticatedBytes.size).toBe(0);

			const host = new HostFileSender();
			const resumeWires: Uint8Array[] = [];
			const resumeDc = {
				readyState: 'open',
				bufferedAmount: 0,
				send: (d: Uint8Array) => resumeWires.push(new Uint8Array(d))
			} as unknown as RTCDataChannel;
			await saver.sendResumeRequest(resumeDc, sess);
			expect(resumeWires.length).toBe(1);
			await host.handleReceiverControlFrame(sess, resumeWires[0]);
			// Host MUST honor mobile 6 MiB credit ceiling on resume (not 8 MiB desktop default!)
			expect((host as unknown as { negotiatedMaxCreditBytes: number }).negotiatedMaxCreditBytes).toBe(
				6 * 1024 * 1024
			);
		} finally {
			Object.defineProperty(navigator, 'userAgent', { value: origUa, configurable: true });
		}
	});

	it('rejects receiver encrypted frame flood synchronously before unbounded decrypt/disk queueing (C-02)', async () => {
		const saver = new ReceiverFileSaver(null);
		const pc = {
			connectionState: 'connected',
			iceConnectionState: 'connected',
			async getStats() {
				return new Map();
			}
		} as unknown as RTCPeerConnection;
		const dc = { readyState: 'open', bufferedAmount: 0, send: () => {} } as unknown as RTCDataChannel;
		let releaseDecrypt!: () => void;
		const stalledSession = {
			openFrame: () =>
				new Promise((resolve) => {
					releaseDecrypt = () =>
						resolve({
							header: { frame_type: FRAME_FILE_CHUNK, file_id: 1, chunk_index: 0n, flags: 0, seq: 0n },
							plaintext: new Uint8Array(0)
						});
				}),
			getTxControlSeq: () => 0n,
			getTxDataSeq: () => 0n
		} as unknown as AsyncTransferSession;

		const bigFrame = new Uint8Array(200 * 1024); // 200 KiB (< 256 KiB per-frame cap)
		let rejectedErr: Error | null = null;
		const jobs: Promise<void>[] = [];
		// 130 * 200 KiB = 25.4 MiB > 24.5 MiB desktop budget -> must reject before queueing all 130!
		for (let i = 0; i < 130; i += 1) {
			const p = saver.enqueueEncryptedFrame(
				pc,
				dc,
				stalledSession,
				stalledSession,
				bigFrame,
				async () => {},
				() => {},
				() => {},
				0
			);
			p.catch((e) => {
				if (!rejectedErr) rejectedErr = e as Error;
			});
			jobs.push(p);
		}
		await Promise.resolve();
		expect(rejectedErr).not.toBeNull();
		expect(rejectedErr!.message).toMatch(/memory budget/i);
		releaseDecrypt?.();
		await Promise.allSettled(jobs);
	});

	it('flushes trailing disk batch and verifies optional manifest sha256_hex before completing (C-03)', async () => {
		const { createHash } = await import('node:crypto');
		const payload = new TextEncoder().encode('trailing-disk-batch-sha256-check');
		const expectedHex = createHash('sha256').update(payload).digest('hex');
		const wrongHex = '0'.repeat(64);

		const runWithDigest = async (declaredHex: string) => {
			let writtenBytes = 0;
			let closed = false;
			let aborted = false;
			const fakeDir = {
				getFileHandle: async (_name: string, { create }: { create: boolean }) => create ? ({
					createWritable: async () => ({
						write: async (data: Uint8Array) => {
							writtenBytes += data.byteLength;
						},
						close: async () => {
							closed = true;
						},
						abort: async () => {
							aborted = true;
						}
					})
				}) : Promise.reject(new DOMException('No such file', 'NotFoundError'))
			} as unknown as FileSystemDirectoryHandle;

			const sha = () => {
				const h = createHash('sha256');
				return Promise.resolve({
					update: async (chunk: Uint8Array) => {
						h.update(chunk);
					},
					snapshotHex: async () => h.copy().digest('hex'),
					free: async () => {}
				});
			};

			const saver = new ReceiverFileSaver(fakeDir, { createSha256: sha });
			const pc = {
				connectionState: 'connected',
				iceConnectionState: 'connected',
				async getStats() {
					return new Map();
				}
			} as unknown as RTCPeerConnection;
			const dc = { readyState: 'open', bufferedAmount: 0, send: () => {} } as unknown as RTCDataChannel;
			const frames = new Map<number, { header: Record<string, unknown>; plaintext: Uint8Array }>();
			const mockSession = {
				openFrame: async (wire: Uint8Array) => frames.get(wire[0])!,
				sealFrame: async () => new Uint8Array([99]),
				sealRekeyAndRatchet: async () => new Uint8Array([98]),
				getTxControlSeq: () => 0n,
				getTxDataSeq: () => 0n
			} as unknown as AsyncTransferSession;

			const manifest = {
				protocol_version: 1,
				total_files: 1,
				total_bytes: payload.byteLength,
				entries: [
					{
						file_id: 1,
						relative_path: 'verify.txt',
						size: payload.byteLength,
						mime_type: 'text/plain',
						sha256_hex: declaredHex
					}
				]
			};
			frames.set(1, {
				header: { frame_type: FRAME_MANIFEST, file_id: 0, chunk_index: 0, flags: 1, seq: 0 },
				plaintext: new TextEncoder().encode(JSON.stringify(manifest))
			});
			frames.set(2, {
				header: { frame_type: FRAME_FILE_CHUNK, file_id: 1, chunk_index: 0, flags: 1, seq: 1 },
				plaintext: payload
			});
			frames.set(3, {
				header: { frame_type: FRAME_FILE_COMPLETE, file_id: 1, chunk_index: 0, flags: 0, seq: 2 },
				plaintext: new Uint8Array(0)
			});

			await saver.enqueueEncryptedFrame(
				pc,
				dc,
				mockSession,
				mockSession,
				new Uint8Array([1]),
				async () => {},
				() => {},
				() => {},
				0
			);
			await saver.enqueueEncryptedFrame(
				pc,
				dc,
				mockSession,
				mockSession,
				new Uint8Array([2]),
				async () => {},
				() => {},
				() => {},
				0
			);
			await saver.enqueueEncryptedFrame(
				pc,
				dc,
				mockSession,
				mockSession,
				new Uint8Array([3]),
				async () => {},
				() => {},
				() => {},
				0
			);
			return { writtenBytes, closed, aborted };
		};

		const ok = await runWithDigest(expectedHex);
		expect(ok.writtenBytes).toBe(payload.byteLength);
		expect(ok.closed).toBe(true);
		expect(ok.aborted).toBe(false);

		await expect(runWithDigest(wrongHex)).rejects.toThrow(/SHA-256 digest mismatch/i);
	});

	it('triggers directional receiver control TX rekey before 2^24 sequence cap (C-04)', async () => {
		const saver = new ReceiverFileSaver(null);
		const sent: Uint8Array[] = [];
		const dc = {
			readyState: 'open',
			bufferedAmount: 0,
			send: (d: Uint8Array) => sent.push(new Uint8Array(d))
		} as unknown as RTCDataChannel;
		const callOrder: string[] = [];
		let ctrlSeq = 16_000_000n;
		const session = {
			getTxControlSeq: () => ctrlSeq,
			sealRekeyAndRatchet: async () => {
				callOrder.push('rekey');
				ctrlSeq = 0n;
				return new Uint8Array([0x05, 0xaa]);
			},
			sealFrame: async () => {
				callOrder.push('control');
				ctrlSeq += 1n;
				return new Uint8Array([FRAME_CONTROL, 0xbb]);
			}
		} as unknown as AsyncTransferSession;

		await (
			saver as unknown as {
				sendPrimaryControlJson: (
					d: RTCDataChannel,
					s: AsyncTransferSession,
					b: Record<string, unknown>
				) => Promise<void>;
			}
		).sendPrimaryControlJson(dc, session, { type: 'progress', transferred_bytes: 123 });

		expect(callOrder).toEqual(['rekey', 'control']);
		expect(sent.map((b) => b[0])).toEqual([0x05, FRAME_CONTROL]);
	});
});

describe('high latency TURN feedback', () => {
	it('requires two distinct pacing intervals before reducing the rate', () => {
		const sender = new HostFileSender();
		const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 112 * 1024 });
		sender.attachLane(1, {} as RTCPeerConnection, dc as RTCDataChannel, {} as AsyncTransferSession);
		const lane = sender['lanes'].get(1)!;
		Object.assign(lane, {
			lastPacingAdjustAt: 0, highWater: 112 * 1024,
			pacingRateBps: 1024 * 1024, recentAuthRateBps: 350 * 1024
		});
		const tick = (now: number) => sender['adjustTcpPacing'](lane, now, 631, 0, false, true);
		tick(1000);
		tick(1250);
		expect(lane.pacingRateBps).toBe(1024 * 1024);
		expect(lane.fullBufStrikes).toBe(1);
		dc.bufferedAmount = 0;
		tick(2000);
		expect(lane.fullBufStrikes).toBe(0);
		dc.bufferedAmount = 112 * 1024;
		tick(3000);
		tick(4000);
		expect(lane.pacingRateBps).toBe(Math.round(1024 * 1024 * 0.78));
		sender.cancel();
	});

	it('keeps live evidence and clears stale ETA exactly once on transport loss', () => {
		const sender = new HostFileSender();
		const onProgress = vi.fn();
		sender['progressCb'] = onProgress;
		sender['lastTelemetry'] = {
			state: 'transferring', transferredBytes: 439, totalBytes: 1024, progressPercent: 42.9,
			currentSpeedBps: 1936 * 1024, averageSpeedBps: 3200 * 1024, etaSeconds: 315,
			currentFileName: '', filesCompleted: 0, totalFiles: 1, connectionType: 'Secure Relay',
			postQuantumActive: true, diagDetail: 'out=67'
		};
		sender.markTransportLost();
		sender.cancel();
		expect(onProgress).toHaveBeenCalledTimes(1);
		expect(onProgress).toHaveBeenCalledWith(expect.objectContaining({
			state: 'cancelled', currentSpeedBps: 0, etaSeconds: 0, transferredBytes: 439,
			diagDetail: 'out=67\nstop=transport_lost · lastRate=1936K/s'
		}));
	});
});

describe('host setup and route classification', () => {
	it('reports cancellation during getStats and never reattaches the closed lane', async () => {
		const sender = new HostFileSender();
		const progress = vi.fn();
		const dc = { addEventListener: vi.fn(), send: vi.fn() } as unknown as RTCDataChannel;
		const pc = {
			connectionState: 'connected',
			getStats: async () => new Map()
		} as unknown as RTCPeerConnection;
		const pending = sender.sendFiles(pc, dc, {} as AsyncTransferSession, [], progress);
		sender.cancel('control_error');
		sender.markTransportLost();
		await pending;
		expect(progress).toHaveBeenCalledTimes(1);
		expect(progress).toHaveBeenCalledWith(expect.objectContaining({
			state: 'cancelled', diagDetail: 'stop=control_error · lastRate=0K/s'
		}));
		expect(sender.wasTransportLost()).toBe(false);
		expect(dc.addEventListener).not.toHaveBeenCalled();
		expect(dc.send).not.toHaveBeenCalled();
	});

	it('uses the same TCP classification for a mixed relay in the scheduler and report', () => {
		const sender = new HostFileSender();
		const route = {
			connectionType: 'Secure Relay' as const, transportDetail: 'TURN UDP',
			rttMs: 314, localRelayProtocol: 'udp'
		};
		expect(sender['resolveTransportLabel'](route)).toBe('TURN UDP');
		sender['remoteRelayProtocol'] = 'tls';
		expect(sender['isTcpTurnRoute'](route)).toBe(true);
		expect(sender['resolveTransportLabel'](route)).toBe('TURN TCP/TLS');
		expect(sender['resolveTransportLabel']({
			...route, connectionType: 'Direct P2P', transportDetail: 'UDP'
		})).toBe('UDP');
	});
});

describe('TURN propagation delay changes on a dedicated control connection', () => {
	it('resizes a proven lane only after sustained L0 RTT increases and clears on recovery', () => {
		const sender = new HostFileSender();
		const route = {
			connectionType: 'Secure Relay' as const, transportDetail: 'TURN TCP/TLS',
			rttMs: 315, localRelayProtocol: 'tls'
		};
		sender['currentCachedConn'] = route;
		sender['dedicatedControlLane'] = true;
		const dc = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0 });
		sender.attachLane(1, {} as RTCPeerConnection, dc as RTCDataChannel, {} as AsyncTransferSession);
		const lane = sender['lanes'].get(1)!;
		const cap = () => sender['getLaneOutstandingLimit'](lane);
		const poll = (rttMs: number | null) => sender['sampleControlRtt']({ ...route, rttMs });
		Object.assign(lane, {
			minRttMs: 315, rttMs: 1400, ackP25Ms: 1050, ackP50Ms: 1150,
			recentAuthRateBps: 350 * 1024, lastAuthBytes: CHUNK_PAYLOAD_BYTES,
			relayStartDone: true
		});
		expect(cap()).toBe(18);
		poll(315);
		poll(631);
		poll(645);
		expect(cap()).toBe(18);
		poll(630);
		expect(cap()).toBe(29);
		lane.lastAuthBytes = 0;
		expect(cap()).toBe(12);
		lane.lastAuthBytes = CHUNK_PAYLOAD_BYTES;
		lane.packetsDiscardedOnSend = 1;
		expect(cap()).toBe(18);
		lane.packetsDiscardedOnSend = 0;
		lane.recentAuthRateBps = 8 * 1024 * 1024;
		expect(cap()).toBe(36);
		lane.recentAuthRateBps = 350 * 1024;
		poll(318);
		expect(cap()).toBe(18);
		poll(631);
		poll(null);
		poll(631);
		poll(631);
		expect(cap()).toBe(18);
		sender['dedicatedControlLane'] = false;
		poll(631);
		expect(sender['controlRttFloorMs']).toBe(0);
		sender.cancel();
	});
});

it('does not replace a closed data lane while awaiting the final ACK for a confirmed file', () => {
	const sender = new HostFileSender();
	sender['dedicatedControlLane'] = true;
	sender['currentTotalBytes'] = 1024;
	sender['fileTransitionActive'] = true;
	sender['receiverConfirmedBytes'] = 1000;
	expect(sender.bulkDeliveryComplete()).toBe(false);
	sender['receiverConfirmedBytes'] = 1024;
	expect(sender.bulkDeliveryComplete()).toBe(true);
	const replace = vi.fn();
	sender['onRequestLaneReplacement'] = replace;
	sender.attachLane(1, { getStats: async () => new Map() } as unknown as RTCPeerConnection,
		Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0 }) as RTCDataChannel,
		{} as AsyncTransferSession);
	sender.detachLane(1);
	expect(replace).not.toHaveBeenCalled();
	sender['fileTransitionActive'] = false;
	expect(sender.bulkDeliveryComplete()).toBe(false);
});
