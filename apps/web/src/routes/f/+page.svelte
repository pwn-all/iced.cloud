<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { closeStalledSocket, openSignalingSocket, preopenSignaling, prepareReceiverSignaling } from '@lib/webrtc/receiverStartup';
	import { appPath } from '@lib/paths';
	import {
		apiRequest,
		ApiClientError,
		CAN_CHOOSE_BACKEND,
		formatBytes,
		formatDuration,
		getApiBaseUrl,
		resolveSignalingWsUrl
	} from '@lib/api';
	import {
		generateResumeTicket,
		parseRoomFragment,
		validatePinOrPassword
	} from '@lib/crypto/p2pCrypto';
	import {
		loadAsyncCryptoEngine,
		type AsyncCryptoEngine,
		type AsyncHostHandshake,
		type AsyncReceiverHandshake,
		type AsyncTransferSession
	} from '@lib/crypto/cryptoWorkerClient';
	import {
		createBoundedSerialQueue,
		createOrderedDcMessageQueue,
		HostPakeBudget,
		MAX_HOST_PAKE_ATTEMPTS
	} from '@lib/webrtc/admissionGuards';
	import {
		buildRtcConfiguration,
		EMPTY_REMOTE_ICE_GRACE_MS,
		ANDROID_ICE_CHECK_MS,
		canShortenIceGrace,
		noRemoteIcePath,
		missingUdpPath,
		hostControlState,
		createEmptyIceDiag as makeEmptyIceDiag,
		failedStagesForWinner,
		formatHostDiagReport as buildHostDiagReport,
		formatReceiverDiagReport,
		formatRouteBadge,
		hasTcpOrTlsTurnServer,
		hasTurnServer,
		iceReceiptTime,
		isTurnIceServer,
		mapConnTypeToStage,
		queryLocalNetworkPermissionState,
		recordCandidateDiag,
		turnLoginEnds,
		type IceDiagSummary,
		type LanProbeResult,
		type PeerRow
	} from '@lib/webrtc/iceHelpers';
	import {
		checkFileSelection,
		clearPendingHostRoom,
		collectFileList,
		detectConnectionDetails,
		getPendingHostRoom,
		getSessionHostRoomMeta,
		HostFileSender,
		isMobileDevice,
		openRttChannel,
		openRttEcho,
		type RttEcho,
		ReceiverFileSaver,
		warmOpfsSupport,
		setPendingHostRoom,
		type FileManifest,
		type PendingHostRoomHandoff,
		type ResumeCheckpoint,
		type SelectedFileItem,
		type SessionHostRoomMeta,
		type TransferTelemetry
	} from '@lib/webrtc/transferEngine';
	import {
		AdaptiveLaneController,
		computeAdaptiveLaneLimits,
		LANE_OPEN_TIMEOUT_MS,
		earlyBulkLaneCount,
		ANDROID_RELAY_WARMUP_BYTES,
		ADAPTIVE_STRIPE_MIN_BYTES,
		LOSSY_DIRECT_RTT_MS
	} from '@lib/webrtc/adaptiveLanes';
	import {
		RELAY_LANES,
		newRelayTicket,
		openRelay,
		preconnectRelay,
		relayControlTicket,
		relaySuitsRoute,
		relayUrl,
		type RelayChannel,
		type RelayOffer
	} from '@lib/webrtc/relayLane';
	import {
		unthrottledClearInterval,
		unthrottledClearTimeout,
		unthrottledSetInterval,
		unthrottledSetTimeout,
		type UnthrottledTimerHandle
	} from '@lib/webrtc/unthrottledTimer';
	import { ScreenWakeLockController, type WakeLockState } from '@lib/webrtc/wakeLock';
	import { t } from '@lib/i18n';
	import MaterialIcons from '@lib/components/MaterialIcons.svelte';
	import QrModal from '@lib/components/QrModal.svelte';
	import ConnectionStageTracker, {
		type ConnectionStage
	} from '@lib/components/ConnectionStageTracker.svelte';

	// P0: Simultaneous ICE gathers host/LAN + STUN + UDP TURN (3478 & 443) in ONE PeerConnection
	// (eliminates 20+ seconds of sequential 4-PC teardown delays & NAT-mapping resets).
	// TLS/TCP TURN (5349) is only tried as an explicit fallback if UDP fails completely.
	const SIMULTANEOUS_ICE_TIMEOUT_MS = 12_000;
	/** After the offer. A distant receiver needs about a second to pair, an old one never does. */
	const RELAY_CONTROL_GRACE_MS = 2_000;
	/** Neighbours have connected this long after the answer. */
	const NEARBY_ICE_MS = 350;
	/** Farther apart than this, a transfer up to this size starts over the relay at once. A larger one
	 * waits for ICE: the start matters less, and a colleague behind a VPN only looks distant. */
	const RELAY_START_MAX_BYTES = 64 * 1024 * 1024;
	/** The largest file that the engine sends over the control lane in a row with others. */
	const DOCUMENT_BYTES = 8 * 1024 * 1024;
	/** Enough for a small one: a direct route needs six round trips before its first data. */
	const RELAY_START_GAP_MS = 25;
	/** Before the server ends an unused pair after five minutes, so that a click never meets a dying one. */
	const EARLY_RELAY_MAX_AGE_MS = 240_000;
	const RELAY_KEEPALIVE_MS = 25_000;
	/** TCP can take a quarter of an hour to notice a dead network. The host sends something every 25 s. */
	const RELAY_SILENCE_MS = 60_000;
	/** Ask the host for a sign after this long. */
	const RELAY_QUIET_MS = 5_000;
	const DTLS_HANDSHAKE_GRACE_MS = 6_000;
	const TURN_TLS_FALLBACK_TIMEOUT_MS = 10_000;
	const LANE_SCALE_TICK_MS = 500;
	const LANE_DRAIN_TIMEOUT_MS = 5_000;

	let lanProbeState: LanProbeResult = 'idle';
	let localNetworkPrewarmPromise: Promise<LanProbeResult> | null = null;

	function createEmptyIceDiag(): IceDiagSummary {
		return makeEmptyIceDiag(lanProbeState, cryptoEngine?.isWorkerBacked ?? false);
	}

	let copiedDiagKey = '';
	let failedDiagKey = '';

	async function copyDiagText(key: string, text: string) {
		try {
			await navigator.clipboard.writeText(text);
			failedDiagKey = '';
			copiedDiagKey = key;
			setTimeout(() => {
				if (copiedDiagKey === key) copiedDiagKey = '';
			}, 1500);
		} catch {
			copiedDiagKey = '';
			failedDiagKey = key;
		}
	}

	function formatHostDiagReport(peer: PeerRow): string {
		return buildHostDiagReport(peer, wakeLockState);
	}

	let roomId = '';
	// The backend this room lives on. It stays fixed when the user selects another one.
	let roomApiBase = getApiBaseUrl();
	let mode: 'loading' | 'host' | 'host_resume' | 'receiver' | 'frozen' | 'closed' | 'unsupported' =
		'loading';
	let errorMsg = '';
	let noticeMsg = '';

	// Host state
	let hostData: PendingHostRoomHandoff | null = null;
	let resumeHostMeta: SessionHostRoomMeta | null = null;
	let resumePin = '';
	let resumeFiles: SelectedFileItem[] = [];
	let resumeFileInput: HTMLInputElement | null = null;
	let resumeTurnUser = '';
	let resumeTurnPassword = '';
	$: resumeTurnUrls = (resumeHostMeta?.customIce ?? []).filter(isTurnIceServer).flatMap((s) => s.urls);
	let hostWs: WebSocket | null = null;
	let peers: PeerRow[] = [];
	let frozenBanner: { title: string; message: string } | null = null;
	let copiedShare = false;
	let showManualLink = false;
	let qrOpen = false;

	const hostHandshakes = new Map<string, { hs: AsyncHostHandshake; epoch: number }>();
	const hostSessions = new Map<string, AsyncTransferSession>();
	const hostPcs = new Map<string, RTCPeerConnection>();
	const hostDcs = new Map<string, RTCDataChannel>();
	const hostPendingIce = new Map<string, RTCIceCandidateInit[]>();
	// Secondary parallel PQ lanes per peer (laneId 1..8) + monotonic incarnations + adaptive lane scaler
	const hostLanePcs = new Map<string, Map<number, RTCPeerConnection>>();
	const hostLaneDcs = new Map<string, Map<number, RTCDataChannel>>();
	const hostLaneSessions = new Map<string, Map<number, AsyncTransferSession>>();
	const hostLanePendingIce = new Map<string, Map<number, RTCIceCandidateInit[]>>();
	const hostLaneIncarnations = new Map<string, Map<number, number>>();
	const hostLaneControllers = new Map<string, AdaptiveLaneController>();
	// Bulk lanes over the server's WebSocket relay on TCP-only paths (relayLane.ts).
	const hostRelayLanes = new Map<string, Map<number, RelayChannel>>();
	// A bulk upgrade can fail even while the control relay works.
	let bulkRelayPausedUntil = 0;
	const bulkRelayUsable = (pc: RTCPeerConnection) =>
		Date.now() >= bulkRelayPausedUntil || relayControlled.has(pc) || relayProven.has(pc);
	// Attempts whose control lane runs over the relay. Their WebRTC connection only told the
	// route, and it may fail without ending the transfer.
	const relayControlled = new WeakSet<RTCPeerConnection>();
	// Attempts in which a relay lane has worked. A refused connect then means that the server restarts.
	const relayProven = new WeakSet<RTCPeerConnection>();
	const controlState = (pc: RTCPeerConnection) => relayControlled.has(pc) ? 'ready' : hostControlState(pc);
	const hostLaneScaleTimers = new Map<string, UnthrottledTimerHandle>();
	const hostLaneDrainTimers = new Map<string, Map<number, ReturnType<typeof setTimeout>>>();
	const hostIceDiags = new Map<string, IceDiagSummary>();
	const approvalIce = new Map<string, Promise<void>>();
	let hostIceRenewal: Promise<RTCIceServer[] | null> | null = null;
	const pendingHostAuth = new Set<string>();
	const hostStageTimers = new Map<string, UnthrottledTimerHandle>();
	const hostSenders = new Map<string, HostFileSender>();
	const hostAttemptSeq = new Map<string, number>();
	const emptyRemoteTimers = new Map<string, ReturnType<typeof setTimeout>>();
	function clearEmptyRemoteTimer(peerId: string) {
		clearTimeout(emptyRemoteTimers.get(peerId));
		emptyRemoteTimers.delete(peerId);
	}
	const hostActiveAttempt = new Map<string, number>();
	const hostPeerQueues = new Map<string, Promise<void>>();
	const RESUME_TICKET_TTL_MS = 600_000; // A resume ticket lasts 10 minutes from the end of its connection
	const RECEIVER_RECONNECT_GRACE_MS = RESUME_TICKET_TTL_MS;
	type HostResumeTicket = { ticket: string; peerId: string; expiresAt: number; paused: boolean };
	const hostResumeTickets = new Map<string, HostResumeTicket>();
	const hostPeerResumeExpected = new Map<string, HostResumeTicket>();
	// Receivers that hold a checkpoint this page cannot verify, for example after a reload.
	const hostPeerResumeUnknown = new Set<string>();
	/** Receivers that lost the server during their transfer. They get no offers any more. */
	const hostPeerUnreachable = new Set<string>();
	let hostPingTimer: ReturnType<typeof setInterval> | null = null;
	let hostReconnectTimer: ReturnType<typeof setTimeout> | null = null;
	let hostReconnectAttempts = 0;
	let hostRefusedUntil = 0;
	let hostRotationUnconfirmed = false;
	let hostAuthenticated = false;
	let hostExplicitlyClosed = false;
	const hostPakeBudget = new HostPakeBudget(MAX_HOST_PAKE_ATTEMPTS); // Independent host-side online PAKE cap (C-01)

	// Screen Wake Lock controller (keeps phone/desktop screen awake while transferring)
	let wakeLock: ScreenWakeLockController | null = null;
	let wakeLockState: WakeLockState = 'idle';

	// Receiver state
	let receiverPin = '';
	let receiverStage:
		| 'enter_pin'
		| 'authenticating'
		| 'awaiting_approval'
		| 'connected'
		| 'transferring'
		| 'reconnecting'
		| 'completed'
		| 'rejected' = 'enter_pin';
	let receiverPeerName = '';
	let receiverSas = '';
	// The proof is on its way. If the host cannot verify it, its user has to compare the code again.
	let receiverProofSent = false;
	let receiverConnStage: ConnectionStage | null = null;
	let receiverFailedStages: ConnectionStage[] = [];
	let receiverConnectedStage: ConnectionStage | null = null;
	let receiverStageDeadlineMs: number | null = null;
	let receiverTurnAvailable = false;
	let receiverRelayAllowed = false;
	let receiverTurnAttemptCount = 0;
	let receiverManifest: FileManifest | null = null;
	let receiverRenamed: Array<{ original: string; saved: string }> = [];
	let receiverTelemetry: TransferTelemetry | null = null;
	let receiverWs: WebSocket | null = null;
	let receiverPingTimer: ReturnType<typeof setInterval> | null = null;
	let receiverPc: RTCPeerConnection | null = null;
	let receiverRttEcho: RttEcho | null = null;
	let receiverPrimaryDc: RTCDataChannel | null = null;
	let receiverRelayControl: RelayChannel | null = null;
	const isRelayControl = (dc: RTCDataChannel) => (dc as unknown) === receiverRelayControl;
	/** Opened while the host decides. Its handshakes cost a distant receiver three round trips. */
	let receiverEarlyRelay: Promise<RelayChannel> | null = null;
	const openReceiverRelay = async (engine: AsyncCryptoEngine, sessionIdHex: string, attempt: number, timeoutMs?: number) =>
		openRelay(relayUrl(signalingUrl()), { role: 'peer', ticket: await relayControlTicket(engine, sessionIdHex, attempt) }, 0, timeoutMs);
	const dropEarlyRelay = () => {
		void receiverEarlyRelay?.then((channel) => channel.close(), () => {});
		receiverEarlyRelay = null;
	};
	/** The host's side of the same channels, one per receiver: opened early or by its running attempt. */
	const hostRelayControl = new Map<string, Promise<RelayChannel | null>>();
	const openHostRelay = async (session: AsyncTransferSession, attempt: number, early = false) => {
		const { roomId, hostToken } = hostData!;
		const ticket = await relayControlTicket(await ensureCrypto(), session.sessionIdHex, attempt);
		// The receiver needs up to five round trips until it stands at the relay, too.
		return openRelay(relayUrl(signalingUrl()), { role: 'host', room_id: roomId, host_token: hostToken, ticket, early }, 0,
			early ? 13_000 : undefined);
	};
	let receiverActiveAttempt: number | null = null;
	const receiverPendingIceByAttempt = new Map<number, RTCIceCandidateInit[]>();
	// Receiver secondary parallel PQ lanes (laneId >= 1)
	const receiverLanePcs = new Map<number, RTCPeerConnection>();
	const receiverLaneSessions = new Map<number, AsyncTransferSession>();
	const receiverLanePendingIce = new Map<number, { incarnation: number; candidate: RTCIceCandidateInit }[]>();
	const receiverRelayLanes = new Map<number, RelayChannel>();
	const receiverLaneIncarnations = new Map<number, number>();
	let activeReceiverSaver: ReceiverFileSaver | null = null;
	let receiverSession: AsyncTransferSession | null = null;
	let receiverDirHandle: FileSystemDirectoryHandle | null = null;
	let supportsDirectoryPicker = false;
	let receiverSignalQueue: Promise<void> = Promise.resolve();
	let receiverStallTimer: ReturnType<typeof setTimeout> | null = null;
	let receiverResumeTicket: string | null = null;
	let receiverResumeCheckpoint: ResumeCheckpoint | null = null;
	let receiverReconnectTimer: ReturnType<typeof setTimeout> | null = null;
	let receiverGraceTimer: ReturnType<typeof setTimeout> | null = null;
	let receiverGraceEndsAt = 0;
	let receiverGraceLeftMs: number | null = null;
	let receiverReconnectAttempts = 0;
	let receiverRateLimitedUntil = 0;
	let receiverReconnectInFlight = false;
	let suspendingSaver: ReceiverFileSaver | null = null;
	/** A cancelled suspension can take a while to end. It must not hold up the next transfer. */
	const receiverSuspending = () => suspendingSaver !== null && suspendingSaver === activeReceiverSaver;
	let receiverSessionGen = 0;
	let receiverUserCancelled = false;
	let receiverProgressTimer: ReturnType<typeof setTimeout> | null = null;
	// The room ended while files were still arriving over the data channel.
	let receiverRoomEnded = '';
	let receiverRejectedUntil = 0;
	let receiverJoin: AbortController | null = null;
	let receiverIceDiag: IceDiagSummary | null = null;

	// From the approval until the transfer ends or no route works.
	$: hasActiveHostTransfer = peers.some(
		(p) => p.stage === 'approving' || p.stage === 'approved' && p.connStage !== null &&
			p.telemetry?.state !== 'completed' && p.telemetry?.state !== 'cancelled'
	);
	$: transferScreenAwakeNeeded =
		(mode === 'host' && hasActiveHostTransfer) ||
		(mode === 'receiver' &&
			(receiverStage === 'authenticating' ||
				receiverStage === 'awaiting_approval' ||
				receiverStage === 'connected' ||
				receiverStage === 'transferring' ||
				receiverStage === 'reconnecting'));
	$: if (wakeLock) {
		void wakeLock.setActive(transferScreenAwakeNeeded);
	}

	let cryptoEngine: AsyncCryptoEngine | null = null;

	/**
	 * Best-effort local-only WebRTC ICE gather on an isolated temporary PeerConnection
	 * (zero signaling, never transmits candidates, never requests camera/mic) triggered on explicit
	 * user click so Local Network Access prompts appear before ICE timers begin.
	 */
	async function prewarmLocalNetworkAccess(): Promise<LanProbeResult> {
		if (lanProbeState === 'host-candidate') return lanProbeState;
		if (typeof RTCPeerConnection === 'undefined') return 'no-host-candidate';
		if (localNetworkPrewarmPromise) return localNetworkPrewarmPromise;

		localNetworkPrewarmPromise = (async (): Promise<LanProbeResult> => {
			const perm = await queryLocalNetworkPermissionState();
			if (perm === 'denied') {
				lanProbeState = 'permission-denied';
				return lanProbeState;
			}
			const maxWaitMs = perm === 'prompt' ? 8000 : 1200;
			let probePc: RTCPeerConnection | null = null;
			try {
				probePc = new RTCPeerConnection({
					iceServers: [],
					iceTransportPolicy: 'all',
					iceCandidatePoolSize: 0
				});
				probePc.createDataChannel('iced-lan-prewarm');
				// Attach listeners BEFORE setLocalDescription, and await AFTER setLocalDescription!
				const resultPromise = new Promise<LanProbeResult>((resolve) => {
					let settled = false;
					const finish = (res: LanProbeResult) => {
						if (settled) return;
						settled = true;
						clearTimeout(timer);
						resolve(res);
					};
					const timer = setTimeout(() => finish('timeout'), maxWaitMs);
					if (probePc) {
						probePc.onicecandidate = (ev) => {
							if (ev.candidate && (ev.candidate.type === 'host' || /\btyp\s+host\b/i.test(ev.candidate.candidate))) {
								finish('host-candidate');
							} else if (ev.candidate === null) {
								finish('no-host-candidate');
							}
						};
						probePc.onicegatheringstatechange = () => {
							if (probePc?.iceGatheringState === 'complete') finish('no-host-candidate');
						};
					}
				});
				const offer = await probePc.createOffer();
				await probePc.setLocalDescription(offer);
				const result = await resultPromise;
				lanProbeState = result;
				return result;
			} catch {
				lanProbeState = 'no-host-candidate';
				return lanProbeState;
			} finally {
				if (probePc) {
					probePc.onicecandidate = null;
					probePc.onicegatheringstatechange = null;
					probePc.close();
				}
				localNetworkPrewarmPromise = null;
			}
		})();

		return localNetworkPrewarmPromise;
	}

	onMount(async () => {
		if (typeof RTCPeerConnection === 'undefined' || typeof WebAssembly === 'undefined') {
			mode = 'unsupported';
			return;
		}
		wakeLock = new ScreenWakeLockController((s) => {
			wakeLockState = s;
		});
		// The first call loads the timer worker, a round trip that a transfer should not pay.
		unthrottledSetTimeout(() => {}, 0);
		if (typeof document !== 'undefined') {
			document.addEventListener('visibilitychange', handleWakeOrOnline);
		}
		if (typeof window !== 'undefined') {
			window.addEventListener('online', handleWakeOrOnline);
			window.addEventListener('offline', handleWakeOrOnline);
		}
		supportsDirectoryPicker =
			typeof (window as unknown as { showDirectoryPicker?: unknown }).showDirectoryPicker ===
			'function';
		const id = parseRoomFragment(window.location.hash);
		if (!id) {
			mode = 'closed';
			errorMsg = 'Invalid or missing 7-character room identifier.';
			return;
		}
		roomId = id;

		const handoff = getPendingHostRoom(id);
		if (handoff) {
			hostData = handoff;
			roomApiBase = handoff.apiBase;
			mode = 'host';
			await startHostSignaling(handoff);
		} else {
			const sessionMeta = getSessionHostRoomMeta(id);
			if (sessionMeta) {
				resumeHostMeta = sessionMeta;
				// A room opened before the backend was stored lives on the selected one.
				roomApiBase = sessionMeta.apiBase ??= roomApiBase;
				mode = 'host_resume';
			} else {
				mode = 'receiver';
				// Only load static assets. The worker loader shares an in-flight
				// promise and clears it on failure so submit can retry.
				void loadAsyncCryptoEngine().catch(() => {});
			}
		}
	});

	/** Opening another room link in this tab changes only the fragment, so the browser does not reload. */
	function handleRoomLinkChange() {
		if (parseRoomFragment(window.location.hash) === roomId) return;
		const inUse = mode === 'host'
			? !hostExplicitlyClosed || peers.some((p) => hostTransferRunning(p.peerId))
			: mode === 'receiver' && (receiverStage === 'transferring' || receiverStage === 'reconnecting');
		if (!inUse) {
			window.location.reload();
			return;
		}
		window.history.replaceState(null, '', appPath(`/f#${roomId}`));
		errorMsg = 'This tab is still busy with this room. Open the other link in a new tab.';
	}

	async function resumeAsHost() {
		if (!resumeHostMeta) return;
		errorMsg = '';
		if (resumeFiles.length === 0) {
			errorMsg = 'Select the files you want to share in this room.';
			return;
		}
		const check = validatePinOrPassword(resumePin, /^\d+$/.test(resumePin) ? 'pin' : 'password');
		if (!check.valid) {
			errorMsg = check.error ?? 'Re-enter your room PIN or password.';
			return;
		}
		try {
			const crypto = await ensureCrypto();
			await checkFileSelection(resumeFiles, (json) => crypto.validateManifestJson(json));
		} catch (err) {
			errorMsg = err instanceof Error ? err.message : 'Invalid file names or duplicate paths in selection.';
			return;
		}
		// Refresh fresh short-lived HMAC TURN credentials from server (sessionStorage deliberately strips them).
		// A TURN server without them would make every connection fail.
		const freshIceServers = (await fetchHostIce(resumeHostMeta)) ??
			resumeHostMeta.iceServers.filter((s) => !isTurnIceServer(s));
		if (hostExplicitlyClosed) return;
		// The user's own servers are not known to the backend, and their password was never stored.
		const customIce = (resumeHostMeta.customIce ?? []).flatMap((s) => {
			if (!isTurnIceServer(s)) return [s];
			return resumeTurnUser && resumeTurnPassword
				? [{ ...s, username: resumeTurnUser, credential: resumeTurnPassword }] : [];
		});
		const restored: PendingHostRoomHandoff = {
			...resumeHostMeta,
			iceServers: [...freshIceServers, ...customIce],
			pinOrPassword: resumePin,
			files: resumeFiles
		};
		setPendingHostRoom(restored);
		hostData = restored;
		mode = 'host';
		await startHostSignaling(restored);
	}

	/** The servers of this deployment with a new TURN login, or null when it cannot be reached. */
	async function fetchHostIce(room: { roomId: string; hostToken: string }): Promise<RTCIceServer[] | null> {
		try {
			const res = await apiRequest<{ ice_servers: RTCIceServer[] }>('/api/v1/rooms/ice', {
				base: roomApiBase,
				method: 'POST',
				body: { room_id: room.roomId, host_token: room.hostToken },
				signal: AbortSignal.timeout(5_000)
			});
			return Array.isArray(res.ice_servers) && res.ice_servers.length > 0 ? res.ice_servers : null;
		} catch {
			return null;
		}
	}

	/**
	 * The TURN login of the server ends long before the room does, and a TURN server refuses new
	 * connections with it. Those that are open go on. Without an answer the old list stays.
	 */
	function renewHostIce() {
		if (!hostData?.fallbackEnabled) return;
		const ownUrls = new Set((hostData.customIce ?? []).map((s) => String(s.urls)));
		const own = hostData.iceServers.filter((s) => ownUrls.has(String(s.urls)));
		if (!turnLoginEnds(hostData.iceServers.filter((s) => !own.includes(s)), hostData.iceReceivedAt)) return;
		hostIceRenewal ??= fetchHostIce(hostData).finally(() => (hostIceRenewal = null));
		return hostIceRenewal.then((fresh) => {
			if (fresh && hostData) hostData = { ...hostData, iceServers: [...fresh, ...own], iceReceivedAt: iceReceiptTime() };
		});
	}

	onDestroy(() => {
		if (typeof document !== 'undefined') {
			document.removeEventListener('visibilitychange', handleWakeOrOnline);
		}
		if (typeof window !== 'undefined') {
			window.removeEventListener('online', handleWakeOrOnline);
			window.removeEventListener('offline', handleWakeOrOnline);
		}
		wakeLock?.destroy();
		wakeLock = null;
		cleanupAll();
	});

	function clearHostStageTimer(peerId: string) {
		const tmr = hostStageTimers.get(peerId);
		if (tmr) {
			unthrottledClearTimeout(tmr);
			hostStageTimers.delete(peerId);
		}
	}

	function clearHostPingTimer() {
		if (hostPingTimer) {
			clearInterval(hostPingTimer);
			hostPingTimer = null;
		}
	}

	function clearHostReconnectTimer() {
		if (hostReconnectTimer) {
			clearTimeout(hostReconnectTimer);
			hostReconnectTimer = null;
		}
	}

	function clearReceiverPingTimer() {
		if (receiverPingTimer) {
			clearInterval(receiverPingTimer);
			receiverPingTimer = null;
		}
	}

	function clearReceiverStallTimer() {
		if (receiverStallTimer) {
			clearTimeout(receiverStallTimer);
			receiverStallTimer = null;
		}
	}

	function clearReceiverReconnectTimers() {
		receiverRateLimitedUntil = 0;
		if (receiverReconnectTimer) {
			clearTimeout(receiverReconnectTimer);
			receiverReconnectTimer = null;
		}
		if (receiverGraceTimer) {
			clearTimeout(receiverGraceTimer);
			receiverGraceTimer = null;
		}
		receiverGraceLeftMs = null;
		clearReceiverProgressTimer();
		receiverReconnectInFlight = false;
	}

	function endReconnectAfter(ms: number, message: string) {
		clearTimeout(receiverGraceTimer ?? undefined);
		receiverGraceTimer = setTimeout(() => {
			if (receiverStage === 'reconnecting') endReceiverAttempt(message);
		}, ms);
	}

	const receiverUnavailable = () =>
		navigator.onLine === false || (isMobileDevice() && document.visibilityState !== 'visible');

	function runReconnectWindow(ms: number) {
		if (receiverUnavailable()) {
			receiverGraceLeftMs = ms;
			clearTimeout(receiverGraceTimer ?? undefined);
			receiverGraceTimer = null;
			return;
		}
		receiverGraceLeftMs = null;
		receiverGraceEndsAt = performance.now() + ms;
		endReconnectAfter(ms, 'Reconnect window expired (10 minutes). Partial data was discarded — please restart the transfer.');
	}

	/** To resume, the host first reads and hashes its copy of the partial file. That is no lost connection. */
	function pauseReconnectWindow() {
		clearReceiverProgressTimer();
		receiverGraceLeftMs ??= Math.max(0, receiverGraceEndsAt - performance.now());
		// Ten minutes, and the time to read the partial file at 10 MB/s.
		endReconnectAfter(
			600_000 + (receiverResumeCheckpoint?.byteOffset ?? 0) / 10_000,
			'The host did not finish checking the partial file in time. Partial data was discarded — please restart the transfer.'
		);
	}

	function continueReconnectWindow() {
		if (receiverGraceLeftMs !== null) runReconnectWindow(receiverGraceLeftMs);
	}

	function clearReceiverProgressTimer() {
		if (receiverProgressTimer) {
			clearTimeout(receiverProgressTimer);
			receiverProgressTimer = null;
		}
	}

	/** Never wait forever for the other side. A resume tries again, a first attempt returns to the form. */
	function expectReceiverProgress(ms: number, message: string) {
		clearReceiverProgressTimer();
		receiverProgressTimer = setTimeout(() => {
			receiverProgressTimer = null;
			if (receiverStage === 'reconnecting') void retryReceiverReconnect();
			else endReceiverAttempt(message);
		}, ms);
	}

	function handleWakeOrOnline() {
		if (hostReconnectTimer && hostData && navigator.onLine !== false) {
			clearHostReconnectTimer();
			void startHostSignaling(hostData);
		}
		if (mode === 'receiver') attemptReceiverReconnect();
	}

	function pruneExpiredResumeTickets() {
		const now = Date.now();
		for (const [key, entry] of hostResumeTickets.entries()) {
			if (entry.expiresAt <= now) {
				hostResumeTickets.delete(key);
				if (!hasResumeTicket(entry.peerId)) updatePeer(entry.peerId, { mayReturn: false });
			}
		}
	}

	const hasResumeTicket = (peerId: string) =>
		Array.from(hostResumeTickets.values()).some((entry) => entry.peerId === peerId);

	/** For a connection that ended: its receiver gets back in without a click while a ticket names it. */
	function showWhetherPeerMayReturn(peerId: string) {
		pruneExpiredResumeTickets();
		updatePeer(peerId, { mayReturn: hasResumeTicket(peerId) });
	}

	function revokeHostTicketsForPeer(peerId: string) {
		for (const [key, entry] of hostResumeTickets.entries()) {
			if (entry.peerId === peerId) {
				hostResumeTickets.delete(key);
			}
		}
	}

	function clearHostLaneScaler(peerId: string) {
		const scaleTmr = hostLaneScaleTimers.get(peerId);
		if (scaleTmr) {
			unthrottledClearInterval(scaleTmr);
			hostLaneScaleTimers.delete(peerId);
		}
		const drains = hostLaneDrainTimers.get(peerId);
		if (drains) {
			for (const t of drains.values()) clearTimeout(t);
			hostLaneDrainTimers.delete(peerId);
		}
		hostLaneControllers.delete(peerId);
	}

	function closeSingleHostLane(peerId: string, laneId: number) {
		if (laneId === 0) return;
		const drains = hostLaneDrainTimers.get(peerId);
		const drainTmr = drains?.get(laneId);
		if (drainTmr) {
			clearTimeout(drainTmr);
			drains?.delete(laneId);
		}
		hostSenders.get(peerId)?.detachLane(laneId);
		const relay = hostRelayLanes.get(peerId)?.get(laneId);
		if (relay) {
			hostRelayLanes.get(peerId)?.delete(laneId);
			relay.close();
		}
		const dcs = hostLaneDcs.get(peerId);
		const dc = dcs?.get(laneId);
		if (dc) {
			dc.onopen = null;
			dc.onmessage = null;
			dc.onclose = null;
			dc.onerror = null;
			try {
				dc.close();
			} catch {
				// ignore
			}
			dcs?.delete(laneId);
		}
		const pcs = hostLanePcs.get(peerId);
		const pc = pcs?.get(laneId);
		if (pc) {
			pc.onicecandidate = null;
			pc.oniceconnectionstatechange = null;
			pc.onconnectionstatechange = null;
			pc.close();
			pcs?.delete(laneId);
		}
		const sessMap = hostLaneSessions.get(peerId);
		const sess = sessMap?.get(laneId);
		if (sess) {
			sessMap?.delete(laneId);
			void sess.free();
		}
		hostLanePendingIce.get(peerId)?.delete(laneId);
	}

	function gracefullyScaleDownHostLane(peerId: string, laneId: number) {
		const sender = hostSenders.get(peerId);
		if (!sender || !sender.startDrainingLane(laneId)) {
			closeSingleHostLane(peerId, laneId);
			return;
		}
		let drains = hostLaneDrainTimers.get(peerId);
		if (!drains) {
			drains = new Map();
			hostLaneDrainTimers.set(peerId, drains);
		}
		const existing = drains.get(laneId);
		if (existing) clearTimeout(existing);
		const deadline = performance.now() + LANE_DRAIN_TIMEOUT_MS;
		const pollDrain = () => {
			const curSender = hostSenders.get(peerId);
			if (!curSender || curSender.isLaneDrained(laneId) || performance.now() >= deadline) {
				closeSingleHostLane(peerId, laneId);
				return;
			}
			const nextTmr = setTimeout(pollDrain, 150);
			hostLaneDrainTimers.get(peerId)?.set(laneId, nextTmr);
		};
		const tmr = setTimeout(pollDrain, 150);
		drains.set(laneId, tmr);
	}

	function closeHostLanes(peerId: string) {
		clearHostLaneScaler(peerId);
		const relays = hostRelayLanes.get(peerId);
		if (relays) {
			hostRelayLanes.delete(peerId);
			for (const relay of relays.values()) relay.close();
		}
		const dcs = hostLaneDcs.get(peerId);
		if (dcs) {
			for (const dc of dcs.values()) {
				dc.onopen = null;
				dc.onmessage = null;
				dc.onclose = null;
				dc.onerror = null;
				try {
					dc.close();
				} catch {
					// ignore
				}
			}
			hostLaneDcs.delete(peerId);
		}
		const pcs = hostLanePcs.get(peerId);
		if (pcs) {
			for (const pc of pcs.values()) {
				pc.onicecandidate = null;
				pc.oniceconnectionstatechange = null;
				pc.onconnectionstatechange = null;
				pc.close();
			}
			hostLanePcs.delete(peerId);
		}
		const sessMap = hostLaneSessions.get(peerId);
		if (sessMap) {
			for (const s of sessMap.values()) void s.free();
			hostLaneSessions.delete(peerId);
		}
		hostLanePendingIce.delete(peerId);
	}

	function closeHostPc(peerId: string) {
		clearEmptyRemoteTimer(peerId);
		clearHostStageTimer(peerId);
		closeHostLanes(peerId);
		const oldDc = hostDcs.get(peerId);
		if (oldDc) {
			oldDc.onopen = null;
			oldDc.onmessage = null;
			oldDc.onclose = null;
			oldDc.onerror = null;
			try {
				oldDc.close();
			} catch {
				// Ignore close errors
			}
			hostDcs.delete(peerId);
		}
		const old = hostPcs.get(peerId);
		if (old) {
			old.onicecandidate = null;
			old.oniceconnectionstatechange = null;
			old.onconnectionstatechange = null;
			old.close();
			hostPcs.delete(peerId);
		}
		hostPendingIce.delete(peerId);
	}

	function cleanupPeer(peerId: string) {
		void hostRelayControl.get(peerId)?.then((channel) => channel?.close());
		hostRelayControl.delete(peerId);
		pendingHostAuth.delete(peerId);
		approvalIce.delete(peerId);
		hostSenders.get(peerId)?.cancel();
		hostSenders.delete(peerId);
		closeHostPc(peerId);
		hostActiveAttempt.delete(peerId);
		hostPeerQueues.delete(peerId);
		hostPeerResumeExpected.delete(peerId);
		hostPeerResumeUnknown.delete(peerId);
		hostPeerUnreachable.delete(peerId);
		const hsEntry = hostHandshakes.get(peerId);
		if (hsEntry) {
			void hsEntry.hs.free();
			hostHandshakes.delete(peerId);
		}
		// Never refund PAKE budget on peer disconnect/cleanup — only confirmed ClientConfirm refunds!
		hostPakeBudget.forgetPeer(peerId);
		const sess = hostSessions.get(peerId);
		if (sess) {
			void sess.free();
			hostSessions.delete(peerId);
		}
	}

	function closeReceiverLanes() {
		const relays = Array.from(receiverRelayLanes.values());
		receiverRelayLanes.clear();
		for (const relay of relays) relay.close();
		for (const pc of receiverLanePcs.values()) {
			pc.onicecandidate = null;
			pc.ondatachannel = null;
			pc.onconnectionstatechange = null;
			pc.close();
		}
		receiverLanePcs.clear();
		for (const sess of receiverLaneSessions.values()) {
			void sess.free();
		}
		receiverLaneSessions.clear();
		receiverLanePendingIce.clear();
	}

	function closeReceiverPc(preserveAttemptId?: number, preserveSaver = false) {
		// A late error of the closed connection must not touch the next attempt.
		receiverSessionGen += 1;
		receiverProofSent = false;
		clearReceiverStallTimer();
		closeReceiverLanes();
		if (receiverPrimaryDc) {
			receiverPrimaryDc.onopen = null;
			receiverPrimaryDc.onmessage = null;
			receiverPrimaryDc.onclose = null;
			receiverPrimaryDc.onerror = null;
			try {
				receiverPrimaryDc.close();
			} catch {
				// Ignore close errors
			}
			receiverPrimaryDc = null;
		}
		receiverRelayControl?.close();
		receiverRelayControl = null;
		dropEarlyRelay();
		if (activeReceiverSaver && !preserveSaver) {
			void activeReceiverSaver.abort();
			activeReceiverSaver = null;
		}
		if (receiverPc) {
			receiverPc.onicecandidate = null;
			receiverPc.ondatachannel = null;
			receiverPc.oniceconnectionstatechange = null;
			receiverPc.onconnectionstatechange = null;
			receiverPc.close();
			receiverPc = null;
		}
		if (typeof preserveAttemptId === 'number') {
			for (const key of Array.from(receiverPendingIceByAttempt.keys())) {
				if (key < preserveAttemptId) receiverPendingIceByAttempt.delete(key);
			}
		} else {
			receiverPendingIceByAttempt.clear();
			receiverActiveAttempt = null;
		}
	}

	function cleanupAll() {
		receiverJoin?.abort();
		hostExplicitlyClosed = true;
		clearHostPingTimer();
		clearHostReconnectTimer();
		clearReceiverPingTimer();
		clearReceiverReconnectTimers();
		hostResumeTickets.clear();
		hostPeerResumeExpected.clear();
		receiverResumeTicket = null;
		receiverResumeCheckpoint = null;
		hostWs?.close();
		hostWs = null;
		receiverWs?.close();
		receiverWs = null;
		closeReceiverPc();
		for (const peerId of Array.from(
			new Set([...hostPcs.keys(), ...hostSenders.keys(), ...hostSessions.keys(), ...hostHandshakes.keys()])
		)) {
			cleanupPeer(peerId);
		}
		hostAttemptSeq.clear();
		hostPakeBudget.unlock();
		void receiverSession?.free();
		receiverSession = null;
	}

	function signalingUrl(): string {
		return resolveSignalingWsUrl(roomApiBase);
	}

	/** Ping the server. After a network change a dead connection can look open, but nothing answers. */
	function keepAlive(ws: WebSocket) {
		let heard = true;
		ws.addEventListener('message', () => (heard = true));
		return setInterval(() => {
			if (ws.readyState !== WebSocket.OPEN) return;
			if (!heard) {
				closeStalledSocket(ws);
				return;
			}
			heard = false;
			ws.send(JSON.stringify({ type: 'ping' }));
		}, 25_000);
	}

	async function ensureCrypto(): Promise<AsyncCryptoEngine> {
		// The shared loader invalidates failed workers between attempts.
		cryptoEngine = await loadAsyncCryptoEngine();
		return cryptoEngine;
	}

	function updatePeer(peerId: string, patch: Partial<PeerRow>) {
		peers = peers.map((p) => (p.peerId === peerId ? { ...p, ...patch } : p));
	}

	// ==================== HOST FLOW ====================

	async function startHostSignaling(data: PendingHostRoomHandoff) {
		try {
			await ensureCrypto();
		} catch (e) {
			errorMsg = e instanceof Error ? e.message : 'WASM crypto unavailable.';
			if (hostReconnectAttempts > 0) scheduleHostReconnect();
			return;
		}
		// The page may have been left, or the room closed, in the meantime.
		if (hostExplicitlyClosed) return;

		clearHostReconnectTimer();
		clearHostPingTimer();

		const ws = openSignalingSocket(signalingUrl());
		hostWs = ws;
		hostAuthenticated = false;

		ws.onopen = () => {
			if (hostWs !== ws) return;
			const current = hostData ?? data;
			ws.send(
				JSON.stringify({
					type: 'auth_host',
					room_id: current.roomId,
					host_token: current.hostToken
				})
			);
			clearHostPingTimer();
			hostPingTimer = keepAlive(ws);
		};

		const handle = (parsed: Record<string, unknown>) => {
			// Serialize per peer (not globally across all peers) and self-prune settled tails
			const queueKey = String(parsed.from_peer_id ?? parsed.peer_id ?? '__room__');
			const prev = hostPeerQueues.get(queueKey) ?? Promise.resolve();
			const run = prev
				.then(() => handleHostServerSignal(parsed))
				.catch((err) => {
					errorMsg = err instanceof Error ? err.message : 'Signaling error.';
				});
			const tail = run.finally(() => {
				if (hostPeerQueues.get(queueKey) === tail) {
					hostPeerQueues.delete(queueKey);
				}
			});
			hostPeerQueues.set(queueKey, tail);
		};

		// Nobody reports a receiver that left while the host was away. The server lists those who are
		// in the room right after "authenticated", and it answers a ping only behind that list.
		let present: Set<string> | null = null;
		ws.onmessage = (ev) => {
			if (hostWs !== ws) return;
			let parsed: Record<string, unknown>;
			try {
				parsed = JSON.parse(String(ev.data)) as Record<string, unknown>;
			} catch {
				return;
			}
			if (parsed.type === 'authenticated' && peers.length > 0) {
				present = new Set();
				ws.send(JSON.stringify({ type: 'ping' }));
			} else if (parsed.type === 'peer_joined') {
				present?.add(String(parsed.peer_id));
			} else if (parsed.type === 'pong' && present) {
				for (const { peerId, stage } of peers) {
					if (stage === 'rejected' || present.has(peerId)) continue;
					handle({ type: 'peer_disconnected', peer_id: peerId });
				}
				present = null;
			}
			handle(parsed);
		};

		ws.onclose = () => {
			if (hostWs !== ws) return;
			clearHostPingTimer();
			// After a network change the prepared relay sockets are dead, too, but nobody would notice.
			for (const [pid, early] of hostRelayControl) {
				if (hostActiveAttempt.has(pid)) continue;
				hostRelayControl.delete(pid);
				void early.then((channel) => channel?.close());
			}
			scheduleHostReconnect();
		};
	}

	// Keep trying until the server says that the room is gone. It closes a room
	// two minutes after its host, and the files and PIN exist only on this page.
	function scheduleHostReconnect() {
		if (hostExplicitlyClosed || mode !== 'host' || !hostData) return;
		hostReconnectAttempts += 1;
		noticeMsg = 'Signaling disconnected — reconnecting... Active P2P transfers continue uninterrupted.';
		clearHostReconnectTimer();
		hostReconnectTimer = setTimeout(() => {
			hostReconnectTimer = null;
			if (hostData) void startHostSignaling(hostData);
		}, Math.min(15_000, 1500 * hostReconnectAttempts));
	}

	/** The server ended the room or gave it to another tab. Transfers run without it. */
	function handleHostRoomEnded(reason: string, roomExists = false) {
		hostExplicitlyClosed = true;
		clearHostReconnectTimer();
		// A reload must not offer to resume a room that is gone.
		if (!roomExists) clearPendingHostRoom(roomId);
		if (peers.some((p) => hostTransferRunning(p.peerId))) {
			// Nobody can be let in any more. Running transfers stay.
			for (const { peerId } of peers) void handleHostServerSignal({ type: 'peer_disconnected', peer_id: peerId });
			frozenBanner = null;
			qrOpen = false;
			noticeMsg = `${reason} Running transfers continue, but nobody else can join.`;
			return;
		}
		cleanupAll();
		mode = 'closed';
		errorMsg = reason;
	}

	function hostTransferRunning(peerId: string): boolean {
		const state = peers.find((p) => p.peerId === peerId)?.telemetry?.state;
		return state !== 'completed' && state !== 'cancelled' &&
			(hostDcs.get(peerId)?.readyState === 'open' || !!hostSenders.get(peerId)?.controlQueue?.pending());
	}

	async function handleHostServerSignal(msg: Record<string, unknown>) {
		if (!hostData || !hostWs) return;

		switch (msg.type) {
			case 'pong': {
				break;
			}
			case 'authenticated': {
				hostAuthenticated = true;
				hostReconnectAttempts = 0;
				if (noticeMsg.startsWith('Signaling disconnected')) noticeMsg = '';
				break;
			}
			case 'peer_joined': {
				const pid = String(msg.peer_id);
				const existing = peers.find((p) => p.peerId === pid);
				if (existing) {
					// The store can say approved before the receiver was notified.
					if (pendingHostAuth.has(pid) && msg.stage === 'authenticating') sendHostAuthOutcome(pid);
					else if (existing.stage === 'approving') sendHostApproval(pid);
					if (existing.stage === 'rejected') rejectPeer(pid);
					updatePeer(pid, {
						peerName: String(msg.peer_name),
						browserFamily: String(msg.browser_family),
						osLabel: String(msg.os_label)
					});
					break;
				}
				const peer: PeerRow = {
					peerId: pid,
					peerName: String(msg.peer_name),
					browserFamily: String(msg.browser_family),
					osLabel: String(msg.os_label),
					stage: 'authenticating',
					sasCode: null,
					connStage: null,
					failedStages: [],
					connectedStage: null,
					stageDeadlineMs: null,
					connError: null,
					telemetry: null
				};
				peers = [...peers, peer];
				break;
			}
			case 'peer_approved': {
				const pid = String(msg.peer_id);
				const session = hostSessions.get(pid);
				if (!session || peers.find((p) => p.peerId === pid)?.stage !== 'approving') break;
				updatePeer(pid, { stage: 'approved', connStage: 'lan' });
				await startHostConnection(pid, false, session);
				break;
			}
			case 'peer_auth_updated': {
				const pid = String(msg.peer_id);
				const stage = String(msg.stage);
				const existing = peers.find((p) => p.peerId === pid);
				if (stage === 'awaiting_host_approval') confirmHostAuth(pid);
				if (existing && existing.stage === 'authenticating') {
					// Only a handshake on this page can put a receiver up for approval, with
					// the code from that handshake. After a reload the server still lists
					// receivers whose keys are gone. They have to join again.
					if (stage === 'awaiting_host_approval') {
						rejectPeer(pid);
						noticeMsg = `${existing.peerName} must open the link and join again because this page was reloaded.`;
					} else if (stage === 'approved') {
						updatePeer(pid, { stage: 'approved' });
					}
				}
				break;
			}
			case 'crypto_client_hello': {
				const fromPeer = String(msg.from_peer_id);
				// One handshake per admission. Another one could swap the receiver
				// after the user has compared the code.
				if (peers.find((p) => p.peerId === fromPeer)?.stage !== 'authenticating') return;
				// Reserve online PAKE attempt SYNCHRONOUSLY before first await & before sending ServerHello (C-01).
				// Abandoned handshakes that omit ClientConfirm keep this attempt consumed.
				const reservation = hostPakeBudget.reserve(fromPeer);
				if (!reservation.allowed) {
					if (!frozenBanner) {
						frozenBanner = {
							title: 'Room locally locked (PAKE attempt limit reached)',
							message:
								'Too many unconfirmed or failed PIN handshake attempts were received. Click Unlock to reset the local host attempt budget.'
						};
					}
					// This receiver did nothing wrong. A failed outcome would count against its network.
					rejectPeer(fromPeer);
					return;
				}
				if (hostData.hostedRelay !== false) preconnectRelay(relayUrl(signalingUrl()), 1);
				try {
					const crypto = await ensureCrypto();
					// Free any superseded handshake for the same peer (do NOT refund its reservation!)
					const prevHs = hostHandshakes.get(fromPeer);
					if (prevHs) {
						hostHandshakes.delete(fromPeer);
						await prevHs.hs.free();
					}
					const hs = await crypto.hostHandshakeRespond(
						hostData.roomId,
						hostData.hostPeerId,
						fromPeer,
						hostData.pinOrPassword,
						String(msg.payload)
					);
					hostHandshakes.set(fromPeer, { hs, epoch: reservation.epoch });
					hostWs.send(
						JSON.stringify({
							type: 'crypto_server_hello',
							to_peer_id: fromPeer,
							payload: hs.serverHelloJson
						})
					);
				} catch {
					// No PIN was checked yet, so this is not a failed attempt.
					rejectPeer(fromPeer);
				}
				break;
			}
			case 'crypto_client_confirm': {
				const fromPeer = String(msg.from_peer_id);
				const hsEntry = hostHandshakes.get(fromPeer);
				hostHandshakes.delete(fromPeer);
				if (!hsEntry) return;
				try {
					const session = await hsEntry.hs.finish(String(msg.payload));
					// Cryptographically verified confirm -> refund reservation ONLY within the same unlock epoch!
					hostPakeBudget.refundConfirmed(fromPeer, hsEntry.epoch);
					hostSessions.set(fromPeer, session);
					// Fresh PQ parent session -> reset monotonic lane incarnation counter safely
					hostLaneIncarnations.delete(fromPeer);
					updatePeer(fromPeer, { stage: 'awaiting_host_approval', sasCode: session.sasCode });
					if (hostData.hostedRelay !== false) {
						const early = openHostRelay(session, 1, true).catch(() => null);
						hostRelayControl.set(fromPeer, early);
						void early.then((channel) => channel && setTimeout(() => {
							if (hostRelayControl.get(fromPeer) === early) channel.close();
						}, EARLY_RELAY_MAX_AGE_MS));
					}
					pendingHostAuth.add(fromPeer);
					sendHostAuthOutcome(fromPeer);
				} catch {
					await hsEntry.hs.free();
					hostPakeBudget.forgetPeer(fromPeer);
					updatePeer(fromPeer, { stage: 'rejected' });
					hostWs.send(
						JSON.stringify({
							type: 'host_auth_outcome',
							peer_id: fromPeer,
							authenticated: false,
							sas_code: null
						})
					);
				}
				break;
			}
			case 'crypto_resume_proof': {
				const fromPeer = String(msg.from_peer_id);
				const proof = String(msg.proof || '');
				const session = hostSessions.get(fromPeer);
				if (!session || !proof) break;
				// The server only forwards proofs after accepting the outcome. An older
				// receiver would send a second, forbidden proof on a repeated notice.
				confirmHostAuth(fromPeer);
				pruneExpiredResumeTickets();
				const crypto = await ensureCrypto();
				const sid = session.sessionIdHex;
				let matchedTicket: string | null = null;
				let matchedEntry: HostResumeTicket | null = null;
				for (const [key, entry] of Array.from(hostResumeTickets.entries())) {
					if (entry.expiresAt <= Date.now()) continue;
					if (await crypto.verifyResumeProof(entry.ticket, sid, proof)) {
						matchedTicket = key;
						matchedEntry = entry;
						break;
					}
				}
				// No await from this check to the hand-over: a ticket never serves two connections.
				if (
					matchedTicket &&
					matchedEntry &&
					hostResumeTickets.get(matchedTicket) === matchedEntry &&
					matchedEntry.expiresAt > Date.now()
				) {
					const previous = matchedEntry.peerId;
					if (previous === fromPeer) break;
					// The receiver uses this ticket until a new connection delivers the next
					// one, so it stays valid. Any other ticket of the transfer is void.
					revokeHostTicketsForPeer(previous);
					matchedEntry.peerId = fromPeer;
					hostResumeTickets.set(matchedTicket, matchedEntry);
					cleanupPeer(previous);
					updatePeer(previous, { stage: 'disconnected', mayReturn: false });
					hostPeerResumeExpected.set(fromPeer, matchedEntry);
					noticeMsg = 'Reconnected peer verified with fresh post-quantum keys — resuming from checkpoint.';
					approveAndSendToPeer(fromPeer);
				} else {
					hostPeerResumeUnknown.add(fromPeer);
					noticeMsg = 'A receiver wants to continue an interrupted transfer that this page cannot verify. Compare the SAS code first. Send starts it again from the beginning.';
				}
				break;
			}
			case 'rtc_answer': {
				const fromPeer = String(msg.from_peer_id);
				const expectedAttempt = hostActiveAttempt.get(fromPeer);
				if (typeof msg.attempt_id === 'number' && expectedAttempt !== undefined && msg.attempt_id !== expectedAttempt) {
					break;
				}
				const laneId = typeof msg.lane_id === 'number' ? msg.lane_id : 0;
				if (laneId > 0) {
					const expectedInc = hostLaneIncarnations.get(fromPeer)?.get(laneId);
					if (
						typeof msg.lane_incarnation === 'number' &&
						expectedInc !== undefined &&
						msg.lane_incarnation !== expectedInc
					) {
						break;
					}
					const lanePc = hostLanePcs.get(fromPeer)?.get(laneId);
					if (lanePc && lanePc.signalingState === 'have-local-offer') {
						try {
							await lanePc.setRemoteDescription({ type: 'answer', sdp: String(msg.sdp) });
							const queued = hostLanePendingIce.get(fromPeer)?.get(laneId) ?? [];
							hostLanePendingIce.get(fromPeer)?.delete(laneId);
							for (const cand of queued) {
								await lanePc.addIceCandidate(cand).catch(() => {});
							}
						} catch {
							// Ignore closed/superseded secondary lane answer
						}
					}
					break;
				}
				const pc = hostPcs.get(fromPeer);
				if (pc && pc.signalingState === 'have-local-offer') {
					try {
						await pc.setRemoteDescription({ type: 'answer', sdp: String(msg.sdp) });
						const queued = hostPendingIce.get(fromPeer) ?? [];
						hostPendingIce.delete(fromPeer);
						for (const cand of queued) {
							try {
								await pc.addIceCandidate(cand);
							} catch {
								// Ignore stale ICE candidate
							}
						}
					} catch {
						// Ignore closed/superseded attempt
					}
				}
				break;
			}
			case 'rtc_ice_candidate': {
				const fromPeer = String(msg.from_peer_id);
				const expectedAttempt = hostActiveAttempt.get(fromPeer);
				if (typeof msg.attempt_id === 'number' && expectedAttempt !== undefined && msg.attempt_id !== expectedAttempt) {
					break;
				}
				const laneId = typeof msg.lane_id === 'number' ? msg.lane_id : 0;
				if (laneId > 0) {
					const expectedInc = hostLaneIncarnations.get(fromPeer)?.get(laneId);
					if (
						typeof msg.lane_incarnation === 'number' &&
						expectedInc !== undefined &&
						msg.lane_incarnation !== expectedInc
					) {
						break;
					}
					const lanePc = hostLanePcs.get(fromPeer)?.get(laneId);
					if (lanePc && msg.candidate) {
						const cand = msg.candidate as RTCIceCandidateInit;
						if (lanePc.remoteDescription) {
							await lanePc.addIceCandidate(cand).catch(() => {});
						} else {
							let pmap = hostLanePendingIce.get(fromPeer);
							if (!pmap) {
								pmap = new Map();
								hostLanePendingIce.set(fromPeer, pmap);
							}
							const list = pmap.get(laneId) ?? [];
							if (list.length < 128) {
								list.push(cand);
								pmap.set(laneId, list);
							}
						}
					}
					break;
				}
				const pc = hostPcs.get(fromPeer);
				if (pc && msg.candidate) {
					const cand = msg.candidate as RTCIceCandidateInit;
					const diag = hostIceDiags.get(fromPeer);
					if (diag) {
						recordCandidateDiag(diag, 'remote', cand.candidate);
						updatePeer(fromPeer, { iceDiag: { ...diag } });
					}
					if (pc.remoteDescription) {
						try {
							await pc.addIceCandidate(cand);
						} catch {
							// Ignore stale candidate
						}
					} else {
						const list = hostPendingIce.get(fromPeer) ?? [];
						if (list.length < 256) {
							list.push(cand);
							hostPendingIce.set(fromPeer, list);
						}
					}
				}
				break;
			}
			case 'room_frozen': {
				showRoomFrozen(msg.title, msg.message);
				break;
			}
			case 'room_closed': {
				handleHostRoomEnded(String(msg.reason || 'Room closed.'));
				break;
			}
			case 'error': {
				const reason = String(msg.message || 'Signaling error');
				// Before the server accepts the host, an unavailable room is gone for good.
				// Later the same code can mean a single receiver, and the reconnect decides.
				if (msg.code === 'UNAUTHORIZED' && performance.now() > hostRefusedUntil) {
					// Some servers answer a short outage like a takeover. Try once more after they hang up.
					hostRefusedUntil = performance.now() + 60_000;
				} else if (msg.code === 'UNAUTHORIZED' || (msg.code === 'ROOM_UNAVAILABLE' && !hostAuthenticated)) {
					// The room may have a new ID although the answer to the rotation got lost.
					// The server repeats that answer when it is asked with the old ID.
					if (msg.code === 'ROOM_UNAVAILABLE' && hostRotationUnconfirmed && (await rotateInvitation())) break;
					handleHostRoomEnded(reason, msg.code === 'UNAUTHORIZED');
				} else {
					errorMsg = reason;
					if (msg.code === 'SERVICE_UNAVAILABLE' || msg.code === 'INTERNAL_ERROR') {
						// Errors have no peer ID. Only unconfirmed outcomes and approvals can need a retry.
						for (const { peerId, stage } of peers) {
							const again = pendingHostAuth.has(peerId) ? sendHostAuthOutcome
								: stage === 'approving' ? sendHostApproval : null;
							if (!again) continue;
							clearHostStageTimer(peerId);
							hostStageTimers.set(peerId, unthrottledSetTimeout(() => again(peerId), 2_500));
						}
					}
				}
				break;
			}
			case 'peer_disconnected': {
				const pid = String(msg.peer_id);
				const peerRow = peers.find((p) => p.peerId === pid);
				if (hostTransferRunning(pid)) {
					// Preserve active direct P2P transfer even if signaling WebSocket dropped
					hostPeerUnreachable.add(pid);
					break;
				}
				const alreadyCompleted = peerRow?.telemetry?.state === 'completed';
				hostSenders.get(pid)?.markTransportLost();
				cleanupPeer(pid);
				if (!alreadyCompleted) {
					updatePeer(pid, { stage: 'disconnected' });
				}
				showWhetherPeerMayReturn(pid);
				break;
			}
		}
	}

	function approveAndSendToPeer(peerId: string) {
		if (!hostData || !hostSessions.has(peerId) ||
			peers.find((p) => p.peerId === peerId)?.stage !== 'awaiting_host_approval') return;
		// A returning receiver needs no click. The roster after the reconnect sends its approval.
		if (hostWs?.readyState !== WebSocket.OPEN && !hostPeerResumeExpected.has(peerId)) {
			errorMsg = 'Not connected to the server. Wait for the reconnect, then press Send again.';
			return;
		}
		errorMsg = '';

		// Acquire Screen Wake Lock synchronously inside user click gesture (critical for Safari iOS!)
		void wakeLock?.setActive(true);

		// Best-effort local-only prewarm from explicit user click (never prompts mic/cam)
		if (!hostPeerResumeExpected.has(peerId)) {
			void prewarmLocalNetworkAccess();
		}

		updatePeer(peerId, { stage: 'approving' });
		sendHostApproval(peerId);
	}

	function confirmHostAuth(peerId: string) {
		if (!pendingHostAuth.delete(peerId)) return;
		clearHostStageTimer(peerId);
		if (peers.find((p) => p.peerId === peerId)?.stage === 'approving') sendHostApproval(peerId);
	}

	function sendHostAuthOutcome(peerId: string) {
		clearHostStageTimer(peerId);
		if (!hostAuthenticated || hostWs?.readyState !== WebSocket.OPEN) return;
		// Without a server error, allow an old receiver's 13s relay preconnect to
		// expire first. A duplicate notice makes it pair the same ticket twice.
		hostStageTimers.set(peerId, unthrottledSetTimeout(() => sendHostAuthOutcome(peerId), 14_000));
		hostWs.send(JSON.stringify({
			type: 'host_auth_outcome', peer_id: peerId, authenticated: true, sas_code: null
		}));
	}

	function sendHostApproval(peerId: string) {
		if (pendingHostAuth.has(peerId) || hostWs?.readyState !== WebSocket.OPEN) return;
		clearHostStageTimer(peerId);
		const ws = hostWs;
		if (!approvalIce.has(peerId)) {
			const renewal = renewHostIce();
			if (renewal) approvalIce.set(peerId, renewal);
		}
		const request = JSON.stringify({ type: 'host_approve_peer', peer_id: peerId });
		const failed = () => {
			approvalIce.delete(peerId);
			hostStageTimers.delete(peerId);
			updatePeer(peerId, { stage: 'awaiting_host_approval' });
			errorMsg = 'The server did not confirm approval. Please press Send again.';
		};
		// Only the host's echo may be lost. Retry before the receiver's offer deadline,
		// then allow two keepalive ticks to detect a dead socket.
		hostStageTimers.set(peerId, unthrottledSetTimeout(() => {
			hostStageTimers.set(peerId, unthrottledSetTimeout(failed, 50_000));
			if (hostWs === ws && ws?.readyState === WebSocket.OPEN) ws.send(request);
		}, 10_000));
		ws?.send(request);
	}

	// One bulk lane over the WebSocket relay. The ticket travels to the
	// receiver inside the encrypted control lane, the lane key comes from the
	// same derivation as a WebRTC lane, and the relay only forwards sealed
	// frames.
	async function startHostRelayLane(peerId: string, laneId: number, primaryAttemptId: number): Promise<boolean> {
		if (!hostData || hostActiveAttempt.get(peerId) !== primaryAttemptId) return false;
		const room = hostData;
		const primarySession = hostSessions.get(peerId);
		const sender = hostSenders.get(peerId);
		const primary = hostPcs.get(peerId);
		if (!primarySession || !sender || !primary || controlState(primary) !== 'ready' ||
			sender.wasTransportLost() || sender.bulkDeliveryComplete() || !bulkRelayUsable(primary)) return false;
		let incMap = hostLaneIncarnations.get(peerId);
		if (!incMap) {
			incMap = new Map();
			hostLaneIncarnations.set(peerId, incMap);
		}
		const incarnation = (incMap.get(laneId) ?? 0) + 1;
		incMap.set(laneId, incarnation);
		const current = () => hostActiveAttempt.get(peerId) === primaryAttemptId &&
			hostSenders.get(peerId) === sender && hostSessions.get(peerId) === primarySession &&
			hostLaneIncarnations.get(peerId)?.get(laneId) === incarnation && hostPcs.get(peerId) === primary &&
			!sender.wasTransportLost() && !sender.bulkDeliveryComplete();
		// A WebRTC lane prewarmed on the same ID would share its session map
		// entry and, when it closes, take the relay lane down with it.
		if (hostLanePcs.get(peerId)?.has(laneId) || hostRelayLanes.get(peerId)?.has(laneId)) {
			closeSingleHostLane(peerId, laneId);
		}
		const ticket = newRelayTicket();
		let channel: RelayChannel | null = null;
		try {
			if (!(await sender.sendRelayOffer({ lane: laneId, incarnation, ticket }))) return false;
			channel = await openRelay(relayUrl(signalingUrl()),
				{ role: 'host', room_id: room.roomId, host_token: room.hostToken, ticket }, laneId);
			if (!current()) {
				channel.close();
				return false;
			}
			const laneSession = await primarySession.deriveLane(laneId, incarnation);
			if (!current() || channel.readyState !== 'open') {
				channel.close();
				await laneSession.free();
				return false;
			}
			if (!hostRelayLanes.has(peerId)) hostRelayLanes.set(peerId, new Map());
			if (!hostLaneSessions.has(peerId)) hostLaneSessions.set(peerId, new Map());
			hostRelayLanes.get(peerId)!.set(laneId, channel);
			hostLaneSessions.get(peerId)!.set(laneId, laneSession);
			const ch = channel;
			ch.addEventListener('close', () => {
				if (hostRelayLanes.get(peerId)?.get(laneId) !== ch) return;
				closeSingleHostLane(peerId, laneId);
			});
			if (!sender.attachLane(laneId, primary, ch as unknown as RTCDataChannel, laneSession, true)) {
				closeSingleHostLane(peerId, laneId);
				return false;
			}
			relayProven.add(primary);
			return true;
		} catch (err) {
			channel?.close();
			// A server without the relay answers the upgrade with an error.
			if (!relayProven.has(primary) && err instanceof Error && /Relay connection failed|refused: bad_hello/.test(err.message)) {
				bulkRelayPausedUntil = Date.now() + 60_000;
			}
			return false;
		}
	}

	async function startHostParallelLane(
		peerId: string,
		laneId: number,
		includeTcpTurn: boolean,
		primaryAttemptId: number
	) {
		if (!hostData || !hostWs || hostWs.readyState !== WebSocket.OPEN) return;
		if (hostActiveAttempt.get(peerId) !== primaryAttemptId) return;
		const primarySession = hostSessions.get(peerId);
		const sender = hostSenders.get(peerId);
		const primary = hostPcs.get(peerId);
		if (!primarySession || !sender || !primary || controlState(primary) !== 'ready' ||
			sender.wasTransportLost() || sender.bulkDeliveryComplete()) return;

		// P0 cryptographic safety: strictly monotonic, non-reusable incarnation per (parentSession, laneId)
		let incMap = hostLaneIncarnations.get(peerId);
		if (!incMap) {
			incMap = new Map();
			hostLaneIncarnations.set(peerId, incMap);
		}
		const incarnation = (incMap.get(laneId) ?? 0) + 1;
		incMap.set(laneId, incarnation);

		const current = () => hostActiveAttempt.get(peerId) === primaryAttemptId &&
			hostSenders.get(peerId) === sender && hostSessions.get(peerId) === primarySession &&
			hostLaneIncarnations.get(peerId)?.get(laneId) === incarnation && hostPcs.get(peerId) === primary &&
			!sender.wasTransportLost() && !sender.bulkDeliveryComplete();
		try {
			await renewHostIce();
			if (!current()) return;
			const laneSession = await primarySession.deriveLane(laneId, incarnation);
			if (!current() || controlState(primary) !== 'ready') {
				await laneSession.free();
				return;
			}
			const rtcCfg = buildRtcConfiguration(
				hostData.iceServers,
				hostData.fallbackEnabled,
				includeTcpTurn
			);
			const lanePc = new RTCPeerConnection(rtcCfg);
			if (!hostLanePcs.has(peerId)) hostLanePcs.set(peerId, new Map());
			if (!hostLaneDcs.has(peerId)) hostLaneDcs.set(peerId, new Map());
			if (!hostLaneSessions.has(peerId)) hostLaneSessions.set(peerId, new Map());
			if (!hostLanePendingIce.has(peerId)) hostLanePendingIce.set(peerId, new Map());

			hostLanePcs.get(peerId)!.set(laneId, lanePc);
			hostLaneSessions.get(peerId)!.set(laneId, laneSession);

			let sentPrimaryRelay = false;
			lanePc.onicecandidate = (e) => {
				if (
					e.candidate &&
					e.candidate.candidate &&
					hostWs?.readyState === WebSocket.OPEN &&
					hostLanePcs.get(peerId)?.get(laneId) === lanePc
				) {
					// In symmetric TURN TCP/TLS mode, send only the first proven-working relay candidate
					// so multi-interface macOS hosts never create asymmetric out/in TURN pairs with Safari iOS.
					if (includeTcpTurn && /\btyp\s+relay\b/i.test(e.candidate.candidate || '')) {
						if (sentPrimaryRelay) return;
						sentPrimaryRelay = true;
					}
					hostWs.send(
						JSON.stringify({
							type: 'rtc_ice_candidate',
							to_peer_id: peerId,
							candidate: e.candidate.toJSON(),
							attempt_id: primaryAttemptId,
							lane_id: laneId,
							lane_incarnation: incarnation
						})
					);
				}
			};

			lanePc.onconnectionstatechange = () => {
				if (
					hostLanePcs.get(peerId)?.get(laneId) === lanePc &&
					lanePc.connectionState === 'failed'
				) {
					hostLaneControllers.get(peerId)?.notifyLaneOpenFailed(laneId, performance.now());
					closeSingleHostLane(peerId, laneId);
				}
			};

			const laneDc = lanePc.createDataChannel(`iced-pq-lane-${laneId}`, { ordered: true });
			laneDc.binaryType = 'arraybuffer';
			hostLaneDcs.get(peerId)!.set(laneId, laneDc);

			// A channel stuck in "connecting" must not block future probes.
			const openingTimer = setTimeout(() => {
				if (hostLaneDcs.get(peerId)?.get(laneId) !== laneDc || laneDc.readyState !== 'connecting') return;
				hostLaneControllers.get(peerId)?.notifyLaneOpenFailed(laneId, performance.now());
				closeSingleHostLane(peerId, laneId);
			}, LANE_OPEN_TIMEOUT_MS);
			laneDc.addEventListener('close', () => clearTimeout(openingTimer), { once: true });
			laneDc.onopen = () => {
				clearTimeout(openingTimer);
				if (hostLanePcs.get(peerId)?.get(laneId) !== lanePc) return;
				sender.attachLane(laneId, lanePc, laneDc, laneSession);
			};
			laneDc.onclose = () => {
				if (hostLanePcs.get(peerId)?.get(laneId) === lanePc) {
					closeSingleHostLane(peerId, laneId);
				}
			};
			laneDc.onerror = () => {
				if (hostLanePcs.get(peerId)?.get(laneId) === lanePc) {
					hostLaneControllers.get(peerId)?.notifyLaneOpenFailed(laneId, performance.now());
					closeSingleHostLane(peerId, laneId);
				}
			};

			const offer = await lanePc.createOffer();
			await lanePc.setLocalDescription(offer);
			if (!current() || hostLanePcs.get(peerId)?.get(laneId) !== lanePc || hostWs.readyState !== WebSocket.OPEN) {
				return;
			}
			hostWs.send(
				JSON.stringify({
					type: 'rtc_offer',
					to_peer_id: peerId,
					sdp: offer.sdp,
					stage: includeTcpTurn ? 'turn_tls' : 'auto',
					attempt_id: primaryAttemptId,
					lane_id: laneId,
					lane_incarnation: incarnation
				})
			);
		} catch {
			if (!current()) return;
			// Secondary lane failure never interrupts primary transfer on lane 0
			hostLaneControllers.get(peerId)?.notifyLaneOpenFailed(laneId, performance.now());
			closeSingleHostLane(peerId, laneId);
		}
	}

	/** `session` is the one the user approved. A retry must not pick up another one. */
	async function startHostConnection(peerId: string, includeTcpTurn: boolean, session: AsyncTransferSession) {
		if (!hostData || hostSessions.get(peerId) !== session) return;

		closeHostPc(peerId);
		const attemptId = (hostAttemptSeq.get(peerId) ?? 0) + 1;
		hostAttemptSeq.set(peerId, attemptId);
		hostActiveAttempt.set(peerId, attemptId);
		const renewal = approvalIce.get(peerId);
		approvalIce.delete(peerId);
		await (renewal ?? renewHostIce());
		if (hostSessions.get(peerId) !== session || hostActiveAttempt.get(peerId) !== attemptId) return;
		if (hostWs?.readyState !== WebSocket.OPEN) {
			updatePeer(peerId, {
				connStage: null,
				stageDeadlineMs: null,
				connError: 'Not connected to the server, so no other route could be tried. The receiver has to join again.'
			});
			showWhetherPeerMayReturn(peerId);
			return;
		}

		const peerOs = peers.find((p) => p.peerId === peerId)?.osLabel ?? '';
		const iosPair = /ios|iphone|ipad|ipod/i.test(peerOs) || /iphone|ipad|ipod/i.test(navigator.userAgent) ||
			(navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
		const androidPair = !iosPair && (/android/i.test(peerOs) || /android/i.test(navigator.userAgent));
		const canFallbackTcpTurn =
			!includeTcpTurn &&
			hostData.fallbackEnabled &&
			hasTcpOrTlsTurnServer(hostData.iceServers);
		const timeoutMs = includeTcpTurn ? TURN_TLS_FALLBACK_TIMEOUT_MS : SIMULTANEOUS_ICE_TIMEOUT_MS;
		const uiStage: ConnectionStage = includeTcpTurn ? 'turn' : 'lan';
		const priorFailed: ConnectionStage[] = includeTcpTurn ? ['lan', 'p2p'] : [];

		updatePeer(peerId, {
			connStage: uiStage,
			failedStages: priorFailed,
			connectedStage: null,
			stageDeadlineMs: null,
			connError: null
		});

		const rtcCfg = buildRtcConfiguration(
			hostData.iceServers,
			hostData.fallbackEnabled,
			includeTcpTurn
		);
		let pc: RTCPeerConnection;
		let dc: RTCDataChannel;

		let opened = false;
		let escalated = false;
		let useRelayControl: ((waitMs?: number) => Promise<boolean>) | null = null;
		let offeredAt = performance.now();
		let pairedRelay: RelayChannel | null = null;
		const relayPaired = () => pairedRelay?.readyState === 'open';
		let awaitingRelay = false;
		let farApart = false;
		let udpBlocked = false;
		let offered = false;
		/** Whether giving up on UDP leads anywhere. An old receiver never pairs. */
		const canLeaveUdp = () => canFallbackTcpTurn || relayPaired();

		const escalateOrFail = () => {
			if (opened || escalated || hostActiveAttempt.get(peerId) !== attemptId) return;
			const graceMs = RELAY_CONTROL_GRACE_MS + offeredAt - performance.now();
			// ICE and the connection report the same failure one after the other.
			if (awaitingRelay) return;
			// Without an offer the receiver does not listen there yet.
			if (offered && useRelayControl && (relayPaired() || graceMs > 0)) {
				// The relay needs no TURN.
				udpBlocked = true;
				const relay = useRelayControl;
				useRelayControl = null;
				awaitingRelay = true;
				void relay(graceMs).then((up) => {
					awaitingRelay = false;
					if (!up) escalateOrFail();
				});
				return;
			}
			escalated = true;
			pairedRelay?.close();
			clearHostStageTimer(peerId);

			if (canFallbackTcpTurn) {
				void startHostConnection(peerId, true, session);
				return;
			}

			closeHostPc(peerId);
			updatePeer(peerId, {
				connStage: null,
				failedStages: hostData?.fallbackEnabled ? ['lan', 'p2p', 'turn'] : ['lan', 'p2p'],
				stageDeadlineMs: null,
				connError:
					hostData?.fallbackEnabled && hasTurnServer(hostData.iceServers)
						? 'All connection routes (LAN, Direct P2P, UDP & TLS TURN) failed. Check firewall or custom TURN credentials.'
						: 'Direct (LAN) and Direct P2P were blocked by NAT/firewall. Enable STUN/TURN fallback with a valid TURN server.'
			});
			showWhetherPeerMayReturn(peerId);
		};

		try {
			const diag = createEmptyIceDiag();
			hostIceDiags.set(peerId, diag);
			updatePeer(peerId, { iceDiag: { ...diag } });

			pc = new RTCPeerConnection(rtcCfg);
			hostPcs.set(peerId, pc);
			hostPendingIce.set(peerId, []);
			// Count from the answer so signaling delays do not eat into the LAN check.
			if (canFallbackTcpTurn || (hostData.hostedRelay !== false && !includeTcpTurn)) {
				pc.addEventListener('signalingstatechange', () => {
					if (hostPcs.get(peerId) !== pc || opened || escalated ||
						pc.signalingState !== 'stable' || pc.remoteDescription?.type !== 'answer') return;
					clearEmptyRemoteTimer(peerId);
					const check = (early: boolean) => {
						if (hostPcs.get(peerId) !== pc) return;
						emptyRemoteTimers.delete(peerId);
						if (opened || escalated) return;
						// Neighbours connect well before the first check, even without an outside address.
						const noPath = relayPaired() ? missingUdpPath(pc, diag)
							: canLeaveUdp() && canShortenIceGrace(pc, diag) && noRemoteIcePath(pc, diag);
						if (early && !noPath) {
							emptyRemoteTimers.set(peerId, setTimeout(() => check(false),
								EMPTY_REMOTE_ICE_GRACE_MS - ANDROID_ICE_CHECK_MS));
							return;
						}
						// Keep checking the current route if we cannot send a new offer.
						if (canLeaveUdp() && (relayPaired() || hostWs?.readyState === WebSocket.OPEN) &&
							(early || missingUdpPath(pc, diag))) escalateOrFail();
					};
					// Any receiver signals its host candidates right behind the
					// answer, so the early check applies to every platform.
					emptyRemoteTimers.set(peerId, setTimeout(() => check(true), ANDROID_ICE_CHECK_MS));
				});
			}

			let sentPrimaryRelay = false;
			pc.onicecandidate = (e) => {
				if (
					e.candidate &&
					e.candidate.candidate &&
					hostWs?.readyState === WebSocket.OPEN &&
					hostPcs.get(peerId) === pc &&
					hostActiveAttempt.get(peerId) === attemptId
				) {
					if (includeTcpTurn && /\btyp\s+relay\b/i.test(e.candidate.candidate || '')) {
						if (sentPrimaryRelay) return;
						sentPrimaryRelay = true;
					}
					recordCandidateDiag(diag, 'local', e.candidate.candidate);
					updatePeer(peerId, { iceDiag: { ...diag } });
					hostWs.send(
						JSON.stringify({
							type: 'rtc_ice_candidate',
							to_peer_id: peerId,
							candidate: e.candidate.toJSON(),
							attempt_id: attemptId,
							lane_id: 0
						})
					);
				}
			};
			let earlyUdpFallbackArmed = false;
			pc.addEventListener('icecandidateerror', (ev) => {
				if (hostPcs.get(peerId) !== pc) return;
				const errEv = ev as RTCPeerConnectionIceErrorEvent;
				// 401 and 438 are TURN's normal authentication and nonce
				// challenges, not a failure of the server or the path.
				if (errEv.errorCode === 401 || errEv.errorCode === 438) return;
				diag.iceErrors += 1;
				diag.lastErrorCode = typeof errEv.errorCode === 'number' ? errEv.errorCode : diag.lastErrorCode;
				updatePeer(peerId, { iceDiag: { ...diag } });
				// When UDP STUN/TURN immediately report 701/timeout errors with zero srflx/UDP-relay gathered,
				// arm a 4.5s grace window (plenty of time for Direct LAN host candidates) then escalate to TURN TCP/TLS
				// instead of making UDP-blocked users wait the full 12s!
				if (
					!opened &&
					!escalated &&
					!earlyUdpFallbackArmed &&
					canLeaveUdp() &&
					diag.iceErrors >= 2 &&
					diag.localSrflx === 0 &&
					diag.localRelay === 0 &&
					diag.remoteSrflx === 0 &&
					diag.remoteRelay === 0 &&
					pc.iceConnectionState !== 'connected' &&
					pc.iceConnectionState !== 'completed'
				) {
					earlyUdpFallbackArmed = true;
					// The ordinary deadline keeps running, in case a candidate stops this one.
					setTimeout(() => {
						if (
							!opened &&
							!escalated &&
							hostPcs.get(peerId) === pc &&
							diag.localSrflx === 0 &&
							diag.localRelay === 0 &&
							diag.remoteSrflx === 0 &&
							diag.remoteRelay === 0 &&
							pc.iceConnectionState !== 'connected' &&
							pc.iceConnectionState !== 'completed'
						) {
							escalateOrFail();
						}
					}, 4_500);
				}
			});

			pc.onicegatheringstatechange = () => {
				if (
					!opened &&
					!escalated &&
					canLeaveUdp() &&
					hostPcs.get(peerId) === pc &&
					pc.iceGatheringState === 'complete' &&
					diag.localSrflx === 0 &&
					diag.localRelay === 0 &&
					diag.remoteSrflx === 0 &&
					diag.remoteRelay === 0 &&
					pc.iceConnectionState !== 'connected' &&
					pc.iceConnectionState !== 'completed'
				) {
					// UDP STUN & TURN completely blocked (0 srflx & 0 UDP relay gathered):
					// Give LAN host candidates a brief 1.8s grace window then immediately escalate to TURN TCP/TLS!
					const fastGraceMs = 1_800;
					clearHostStageTimer(peerId);
					updatePeer(peerId, { stageDeadlineMs: Date.now() + fastGraceMs });
					hostStageTimers.set(peerId, unthrottledSetTimeout(escalateOrFail, fastGraceMs));
				}
			};
			const sender = new HostFileSender();
			const totalBytes = hostData.files.reduce((acc, f) => acc + f.size, 0);
			// Only the ordered primary channel can pipeline files without an ACK between them.
			const useDedicatedControlPlane = totalBytes >= ADAPTIVE_STRIPE_MIN_BYTES &&
				hostData.files.some((f) => f.size > 64 * 1024);
			const openingLanes = new Set<number>();
			const canOffer = () => hostWs?.readyState === WebSocket.OPEN && !hostPeerUnreachable.has(peerId);
			const openWebRtcLane = (id: number) => {
				if (openingLanes.has(id) || hostLanePcs.get(peerId)?.has(id) || !canOffer()) return;
				openingLanes.add(id);
				const noUdp = pc.iceConnectionState === 'failed' ||
					(udpBlocked && pc.iceConnectionState !== 'connected' && pc.iceConnectionState !== 'completed');
				void startHostParallelLane(peerId, id, includeTcpTurn || noUdp, attemptId)
					.finally(() => openingLanes.delete(id));
			};
			const prewarm = (count: number) => {
				for (let lid = 1; lid <= count; lid++) openWebRtcLane(lid);
			};
			let checkedIcePair = false;
			const warmSelectedRelay = async () => {
				if (!useDedicatedControlPlane || checkedIcePair || !androidPair || totalBytes < ANDROID_RELAY_WARMUP_BYTES ||
					hostPeerResumeExpected.has(peerId)) return;
				checkedIcePair = true;
				const path = await detectConnectionDetails(pc);
				if (opened || escalated || hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId ||
					controlState(pc) !== 'ready' || path.transportDetail !== 'TURN TCP/TLS' ||
					(bulkRelayUsable(pc) && hostData?.hostedRelay !== false)) return;
				// Overlap the connection setup already budgeted for this route
				// with the L0 handshake. Data still waits for manifest_ready.
				prewarm(computeAdaptiveLaneLimits({
					connectionType: path.connectionType, initialTransport: path.transportDetail,
					initialRttMs: path.rttMs, isAndroid: androidPair, isIos: iosPair, totalBytes
				}).initialLanes);
			};
			const loseControlPath = async () => {
				await enqueueHostCtrl.drain();
				if (hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId) return;
				// Stop the scaler and in-flight lane setup even if SCTP never
				// fires close. Keep the resume ticket for a fresh handshake.
				sender.markTransportLost();
				closeHostPc(peerId);
			};
			const handleFailure = () => {
				if (hostPcs.get(peerId) !== pc) return;
				if (opened) loseControlPath();
				else escalateOrFail();
			};
			pc.oniceconnectionstatechange = () => {
				if (hostPcs.get(peerId) !== pc) return;
				if (controlState(pc) === 'lost') {
					handleFailure();
				} else if (
					!opened &&
					(pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed')
				) {
					clearEmptyRemoteTimer(peerId);
					void warmSelectedRelay();
					// Data can start now over a long route instead of after DTLS and SCTP.
					firstChecks ??= (async () => {
						for (let i = 0; i < 4; i++) {
							await readRoute();
							await new Promise<void>((r) => unthrottledSetTimeout(r, 60));
						}
					})();
					if (small || documents) void detectConnectionDetails(pc).then((path) => {
						if (relaySuitsRoute(path)) void useRelayControl?.();
					});
					// P1 fix: ICE already succeeded! Never kill it mid-DTLS/SCTP — give a dedicated 6s DTLS grace window
					clearHostStageTimer(peerId);
					updatePeer(peerId, { stageDeadlineMs: Date.now() + DTLS_HANDSHAKE_GRACE_MS });
					hostStageTimers.set(peerId, unthrottledSetTimeout(escalateOrFail, DTLS_HANDSHAKE_GRACE_MS));
				}
			};
			pc.onconnectionstatechange = () => {
				if (controlState(pc) === 'lost') handleFailure();
			};

			dc = pc.createDataChannel('iced-pq-transfer', { ordered: true });
			dc.binaryType = 'arraybuffer';
			hostDcs.set(peerId, dc);
			const rttDc = openRttChannel(pc, false);

			hostSenders.set(peerId, sender);

			let controlFailed = false;
			const abortHostCtrl = (err: Error) => {
				if (hostPcs.get(peerId) !== pc) return;
				controlFailed = true;
				sender.cancel('control_error');
				errorMsg = err.message || 'Invalid receiver control frame — transfer aborted.';
				try {
					dc.close();
				} catch {
					// Ignore close errors
				}
			};
			const enqueueHostCtrl = createBoundedSerialQueue(
				async (bytes) => {
					if (hostPcs.get(peerId) !== pc) return;
					await sender.handleReceiverControlFrame(session, bytes);
				},
				{ onError: abortHostCtrl }
			);
			sender.controlQueue = enqueueHostCtrl;
			const dispatchHostCtrl = createOrderedDcMessageQueue(
				(bytes) => {
					if (hostPcs.get(peerId) !== pc) return;
					enqueueHostCtrl(bytes);
				},
				{ onError: abortHostCtrl }
			);
			const bindControl = () => {
				dc.onmessage = (msgEv) => {
					if (hostPcs.get(peerId) !== pc) return;
					dispatchHostCtrl(msgEv.data);
				};
				dc.onclose = handleFailure;
				dc.onerror = handleFailure;
			};
			bindControl();

			const relayAllowed = bulkRelayUsable(pc) && hostData.hostedRelay !== false;
			// Only a small transfer leaves a working direct route. A large one keeps its control lane
			// there, where a restart of the server does not end it. The exception are documents: each
			// one waits for a confirmation, unless the control lane is fast enough to carry them all.
			const small = totalBytes < ADAPTIVE_STRIPE_MIN_BYTES;
			const documents = hostData.files.filter((f) => f.size <= DOCUMENT_BYTES).length * 32 * 1024 * 1024 > totalBytes;
			let relayAlive: ReturnType<typeof unthrottledSetInterval> | null = null;
			let relayControl: Promise<RelayChannel | null> = Promise.resolve(null);
			if (hostData.hostedRelay !== false && !includeTcpTurn) {
				// The route is known only after ICE. Overlap the handshakes with it: the control
				// channel first, then the bulk lanes. Unused sockets close by themselves.
				const early = attemptId === 1 ? hostRelayControl.get(peerId) : undefined;
				preconnectRelay(relayUrl(signalingUrl()), (early ? 0 : 1) + (useDedicatedControlPlane && relayAllowed ? RELAY_LANES : 0));
				const wanted = () => !escalated && hostPcs.get(peerId) === pc;
				const open = () => wanted() ? openHostRelay(session, attemptId) : Promise.reject(new Error('The attempt has ended.'));
				relayControl = (early?.then((channel) => channel?.readyState === 'open' ? channel : open()) ?? open())
					.then((channel) => {
						if (!wanted()) {
							channel.close();
							return null;
						}
						pairedRelay = channel;
						// Two people this far apart have no short route that would be worth waiting for.
						farApart = channel.rttGapMs > LOSSY_DIRECT_RTT_MS ? documents || totalBytes <= RELAY_START_MAX_BYTES
							: channel.rttGapMs > RELAY_START_GAP_MS && (small || (documents && totalBytes <= RELAY_START_MAX_BYTES));
						if (farApart && offered) void useRelayControl?.();
						return channel;
					}, () => null);
				hostRelayControl.set(peerId, relayControl);
				useRelayControl = async (waitMs) => {
					const channel = await (waitMs === undefined ? relayControl
						: Promise.race([relayControl, new Promise<null>((r) => setTimeout(() => r(null), Math.max(0, waitMs)))]));
					if (!channel || channel.readyState !== 'open' || opened || escalated ||
						hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId) return opened;
					dc.onopen = dc.onmessage = dc.onclose = dc.onerror = null;
					dc = channel as unknown as RTCDataChannel;
					hostDcs.set(peerId, dc);
					relayControlled.add(pc);
					relayProven.add(pc);
					sender.useRelayRoute();
					bindControl();
					relayAlive = unthrottledSetInterval(() => {
						if (dc.readyState === 'open') void sender.keepControlAlive().catch(() => {});
						else if (relayAlive !== null) unthrottledClearInterval(relayAlive);
					}, RELAY_KEEPALIVE_MS);
					void beginTransfer();
					return true;
				};
			}

			// One late answer, from a phone that wakes its radio, must not send a large transfer
			// between neighbours through the server. ICE sends its first three checks within
			// 100 ms, usually before the channel opens. The lowest of them counts.
			let lowestRtt = Infinity;
			const readRoute = async () => {
				const route = await detectConnectionDetails(pc);
				lowestRtt = Math.min(lowestRtt, route.rttMs ?? Infinity);
				return Number.isFinite(lowestRtt) ? { ...route, rttMs: lowestRtt } : route;
			};
			let firstChecks: Promise<void> | null = null;
			const beginTransfer = async () => {
				if (hostPcs.get(peerId) !== pc) return;
				opened = true;
				clearEmptyRemoteTimer(peerId);
				clearHostStageTimer(peerId);
				const viaRelay = relayControlled.has(pc);
				if (!viaRelay) void relayControl.then((channel) => channel?.close());

				let details = await readRoute();
				if (useDedicatedControlPlane && !viaRelay && relaySuitsRoute(details)) {
					await firstChecks;
					details = await readRoute();
				}
				if (hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId) return;
				const winnerStage = viaRelay ? 'turn' : mapConnTypeToStage(details.connectionType, includeTcpTurn ? 'turn' : 'p2p');
				updatePeer(peerId, {
					connStage: winnerStage,
					failedStages: failedStagesForWinner(winnerStage),
					connectedStage: winnerStage,
					stageDeadlineMs: null,
					connError: null
				});

				const lastLaneReplacedAt = new Map<number, number>();
				// Carry bulk data over the server's WebSocket relay where WebRTC is
				// slow (see relaySuitsRoute). The control lane stays on its route.
				// A host that chose its own TURN or direct-only never sends data
				// through iced.cloud; the server enforces the same consent.
				const relayPlanned = useDedicatedControlPlane && bulkRelayUsable(pc) && hostData?.hostedRelay !== false &&
					(includeTcpTurn || viaRelay || relaySuitsRoute(details));
				let startWebRtcLanes: (() => void) | null = null;
				let relayCarriesBulk = false;
				if (useDedicatedControlPlane) {
					const controller = new AdaptiveLaneController({
						connectionType: details.connectionType,
						isIos: iosPair,
						isAndroid: androidPair,
						initialRttMs: details.rttMs,
						initialTransport: details.transportDetail,
						totalBytes
					});
					hostLaneControllers.set(peerId, controller);
					const limits = controller.getLimits();
					startWebRtcLanes = () => {
						startWebRtcLanes = null;
						// A relay attempt can fail after this attempt ended.
						if (hostActiveAttempt.get(peerId) !== attemptId || hostPcs.get(peerId) !== pc ||
							hostSenders.get(peerId) !== sender || hostLaneControllers.get(peerId) !== controller ||
							controlState(pc) !== 'ready' || sender.wasTransportLost() || sender.bulkDeliveryComplete()) return;
					prewarm(limits.initialLanes);
					if (limits.hardMaxLanes > 1) {
						const scaleTmr = unthrottledSetInterval(() => {
							if (hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId ||
								hostLaneControllers.get(peerId) !== controller) return;
							if (sender.bulkDeliveryComplete() || controlState(pc) !== 'ready') return;
							const nowTick = performance.now();
							const snap = sender.getScalingSnapshot();
							snap.openingLaneIds = Array.from(hostLaneDcs.get(peerId) ?? [])
								.filter(([, channel]) => channel.readyState === 'connecting')
								.map(([id]) => id);
							const action = controller.step(snap, nowTick);
							updatePeer(peerId, { scalerDiag: controller.getDiagSummary(nowTick) });
							if (action.type === 'scale_up') {
								openWebRtcLane(action.laneId);
							} else if (action.type === 'scale_down') {
								gracefullyScaleDownHostLane(peerId, action.laneId);
							} else if (
								snap.activeLanes === 0 &&
								snap.drainingLaneIds.length === 0 &&
								(snap.quarantinedLaneIds?.length ?? 0) === 0 &&
								(hostLanePcs.get(peerId)?.size ?? 0) === 0
							) {
								// All bulk lanes closed while L0 is still open -> immediately recover L1
								openWebRtcLane(1);
							}
						}, LANE_SCALE_TICK_MS);
						hostLaneScaleTimers.set(peerId, scaleTmr);
					}
					};
					if (!relayPlanned) startWebRtcLanes();
				}
				// Both clients come from the same deployment, so offer relay lanes
				// with the manifest instead of a round trip later. A receiver that
				// does not answer them, or a failed pairing, falls back to WebRTC.
				const pairing = new Set<number>();
				const openRelayLane = (id: number) => {
					pairing.add(id);
					return startHostRelayLane(peerId, id, attemptId).finally(() => pairing.delete(id));
				};
				/** Until the relay is back a WebRTC lane stands in, unless the control lane carries the data.
				 * It is far slower on a long route, so keep asking also once it is open. */
				const askForRelayLane = (id: number, ms = 3_000): void => void openRelayLane(id).then((up) => {
					if (up) return closeSingleHostLane(peerId, id + RELAY_LANES);
					if (!relayControlled.has(pc)) openWebRtcLane(id + RELAY_LANES);
					if (relayProven.has(pc)) askLater(id, ms);
				});
				const askLater = (id: number, ms: number) => setTimeout(() => {
					if (hostPcs.get(peerId) === pc && !sender.bulkDeliveryComplete() && !pairing.has(id) &&
						!hostRelayLanes.get(peerId)?.has(id)) askForRelayLane(id, Math.min(30_000, 2 * ms));
				}, ms);
				const startRelayLanes = async () => {
					const ids = Array.from({ length: RELAY_LANES }, (_, i) => i + 1);
					const up = await Promise.all(ids.map(openRelayLane));
					relayCarriesBulk = up.includes(true);
					if (!relayCarriesBulk) startWebRtcLanes?.();
					else ids.forEach((id, i) => up[i] || askLater(id, 3_000));
				};

				const resume = hostPeerResumeExpected.get(peerId);
				hostPeerResumeExpected.delete(peerId);
				const rejectResume = hostPeerResumeUnknown.delete(peerId);
				pruneExpiredResumeTickets();
				const ticket = generateResumeTicket();
				const ticketEntry = {
					ticket,
					peerId,
					paused: resume?.paused ?? false,
					expiresAt: Infinity
				};
				hostResumeTickets.set(ticket, ticketEntry);
				if (ticketEntry.paused) sender.pause();
				updatePeer(peerId, { mayReturn: false });
				try {
					const crypto = await ensureCrypto();
					// sendFiles binds the control lane before its first await.
					if (relayPlanned) queueMicrotask(() => void startRelayLanes());
					await sender.sendFiles(
						pc,
						dc,
						session,
						hostData!.files,
						(telemetry) => {
							updatePeer(peerId, { telemetry });
						},
						{
							resumeTicket: ticket,
							roomId,
							expectResumeRequest: Boolean(resume),
							rejectResume,
							createSha256: () => crypto.createSha256(),
							dedicatedControlLane: useDedicatedControlPlane,
							rttChannel: rttDc,
							onPeerReady: (peer) => {
								if (relayPlanned && !peer.relayWs) startWebRtcLanes?.();
							},
							onRequestLaneReplacement: function replace(laneId, reason): boolean {
								if (
									laneId <= 0 || controlState(pc) !== 'ready' ||
									openingLanes.has(laneId) || pairing.has(laneId) ||
									hostLaneDcs.get(peerId)?.get(laneId)?.readyState === 'connecting' ||
									hostPcs.get(peerId) !== pc ||
									hostActiveAttempt.get(peerId) !== attemptId
								) {
									return false;
								}
								const nowRep = performance.now();
								const prevRep = lastLaneReplacedAt.get(laneId) ?? -Infinity;
								const cooldown = prevRep + 8_000 - nowRep;
								if (sender.getActiveBulkLaneCount() > 0 && cooldown > 0) {
									// A closed lane won't be checked again for stalls.
									if (reason === 'relay_closed') setTimeout(() => {
										if (lastLaneReplacedAt.get(laneId) === prevRep && hostLaneControllers.has(peerId) &&
											!sender.bulkDeliveryComplete()) replace(laneId, reason);
									}, cooldown);
									return false;
								}
								const useRelay = laneId <= RELAY_LANES && bulkRelayUsable(pc) &&
									(hostRelayLanes.get(peerId)?.has(laneId) || relayCarriesBulk);
								// A slow lane is better than none while a new one cannot be offered.
								if (!useRelay && !canOffer()) return false;
								lastLaneReplacedAt.set(laneId, nowRep);
								// Detaching the last lane can request its replacement synchronously.
								openingLanes.add(laneId);
								closeSingleHostLane(peerId, laneId);
								openingLanes.delete(laneId);
								if (useRelay) {
									askForRelayLane(laneId);
								} else {
									openWebRtcLane(laneId);
								}
								return true;
							}
						}
					);
					// Only revoke tickets on clean completion or explicit user cancel — NEVER on transport loss!
					if (!sender.wasTransportLost()) {
						revokeHostTicketsForPeer(peerId);
					}
				} catch (err) {
					if (hostDcs.get(peerId) === dc) {
						// Cancelling the sender also rejects sendFiles. Keep the control error that caused it.
						if (!controlFailed) {
							errorMsg = err instanceof Error ? err.message : 'Transfer interrupted — awaiting peer reconnect.';
						}
						await loseControlPath();
					}
				} finally {
					// The relay ends the idle pair, and a finished receiver ignores that.
					if (relayAlive !== null) unthrottledClearInterval(relayAlive);
					ticketEntry.expiresAt = Date.now() + RESUME_TICKET_TTL_MS;
					showWhetherPeerMayReturn(peerId);
					setTimeout(pruneExpiredResumeTickets, RESUME_TICKET_TTL_MS);
					// A prior transfer can finish unwinding after a new attempt.
					if (hostPcs.get(peerId) === pc) {
						hostSenders.delete(peerId);
						closeHostLanes(peerId);
					}
				}
			};

			dc.onopen = () => void beginTransfer();
			// A small transfer need not wait until ICE knows how far away the peer is or that
			// UDP is blocked. A large one does, because the route decides where its bulk data goes.
			if (small) pc.addEventListener('signalingstatechange', () => {
				if (pc.signalingState !== 'stable') return;
				setTimeout(() => {
					if (!opened && pc.iceConnectionState !== 'connected' && pc.iceConnectionState !== 'completed') void useRelayControl?.();
				}, Math.max(NEARBY_ICE_MS, performance.now() - offeredAt));
			});

			const offer = await pc.createOffer();
			await pc.setLocalDescription(offer);
			if (hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId) return;

			offeredAt = performance.now();
			offered = hostWs.readyState === WebSocket.OPEN;
			hostWs.send(
				JSON.stringify({
					type: 'rtc_offer',
					to_peer_id: peerId,
					sdp: offer.sdp,
					stage: includeTcpTurn ? 'turn_tls' : 'auto',
					attempt_id: attemptId,
					lane_id: 0
				})
			);

			if (farApart && offered) void useRelayControl?.();

			// L0 must be offered first. The manifest still gates all file data.
			// On a forced TCP retry the relay replaces WebRTC bulk lanes.
			if (useDedicatedControlPlane && relayAllowed && !useRelayControl) preconnectRelay(relayUrl(signalingUrl()));
			if (useDedicatedControlPlane && !farApart && !(relayAllowed && includeTcpTurn)) {
				prewarm(earlyBulkLaneCount(totalBytes, hostPeerResumeExpected.has(peerId), includeTcpTurn, androidPair));
			}

			updatePeer(peerId, { stageDeadlineMs: Date.now() + timeoutMs });
			// A hidden tab would delay an ordinary timer until the receiver has given up.
			hostStageTimers.set(peerId, unthrottledSetTimeout(escalateOrFail, timeoutMs));
		} catch {
			escalateOrFail();
		}
	}

	function setHostPaused(peerId: string, paused: boolean) {
		for (const entry of hostResumeTickets.values()) {
			if (entry.peerId === peerId) entry.paused = paused;
		}
		const sender = hostSenders.get(peerId);
		if (paused) sender?.pause();
		else sender?.resume();
	}

	function rejectPeer(peerId: string) {
		revokeHostTicketsForPeer(peerId);
		if (hostWs?.readyState === WebSocket.OPEN) {
			hostWs.send(JSON.stringify({ type: 'host_reject_peer', peer_id: peerId }));
		}
		cleanupPeer(peerId);
		updatePeer(peerId, { stage: 'rejected', mayReturn: false });
	}

	async function unlockRoom() {
		if (!hostData) return;
		try {
			await apiRequest('/api/v1/rooms/unlock', {
				base: roomApiBase,
				method: 'POST',
				body: { room_id: hostData.roomId, host_token: hostData.hostToken }
			});
			hostPakeBudget.unlock();
			frozenBanner = null;
			errorMsg = '';
			noticeMsg = 'Room unlocked for new peers (offending IP ban remains active).';
		} catch (err) {
			errorMsg = err instanceof ApiClientError ? err.message : 'Failed to unlock room.';
		}
	}

	/** False only when the server refused for good. Without an answer the room may already have its new ID. */
	async function rotateInvitation(): Promise<boolean> {
		if (!hostData) return false;
		errorMsg = '';
		hostRotationUnconfirmed = true;
		try {
			const res = await apiRequest<{ new_room_id: string; new_share_url: string }>(
				'/api/v1/rooms/rotate',
				{
					base: roomApiBase,
					method: 'POST',
					body: { room_id: hostData.roomId, host_token: hostData.hostToken }
				}
			);
			hostRotationUnconfirmed = false;
			hostData = { ...hostData, roomId: res.new_room_id, shareUrl: res.new_share_url };
			clearPendingHostRoom(roomId);
			setPendingHostRoom(hostData);
			roomId = res.new_room_id;
			window.history.replaceState(null, '', appPath(`/f#${res.new_room_id}`));
			for (const { ticket, peerId } of hostResumeTickets.values()) {
				void hostSenders.get(peerId)?.sendResumeTicket(ticket, roomId).catch(() => {});
			}
			// Nobody who guessed at the old link knows the new one.
			hostPakeBudget.unlock();
			frozenBanner = null;
			noticeMsg = 'Invitation rotated. Old link can no longer accept new joins.';
			return true;
		} catch (err) {
			if (err instanceof ApiClientError && err.status < 500) {
				errorMsg = err.message;
				return err.status === 429;
			}
			errorMsg = 'The server did not answer, so the old link may no longer work. Press Rotate again to get the new one.';
			return true;
		}
	}

	async function closeRoom() {
		if (!hostData) return;
		const hasActiveTransfer = peers.some(
			(p) => p.telemetry?.state === 'transferring' || p.telemetry?.state === 'paused'
		);
		if (hasActiveTransfer && !confirm('An encrypted transfer is in progress. Close the room and disconnect?')) {
			return;
		}
		try {
			await apiRequest('/api/v1/rooms/close', {
				base: roomApiBase,
				method: 'POST',
				body: { room_id: hostData.roomId, host_token: hostData.hostToken }
			});
			clearPendingHostRoom(hostData.roomId);
			cleanupAll();
			mode = 'closed';
			errorMsg = '';
			noticeMsg = 'Room closed and ephemeral state destroyed.';
		} catch (err) {
			errorMsg = err instanceof ApiClientError ? err.message : 'Failed to close room on server.';
		}
	}

	// ==================== RECEIVER FLOW ====================

	async function pickStreamingFolder(): Promise<boolean> {
		const w = window as unknown as {
			showDirectoryPicker?: (opts?: { mode?: 'read' | 'readwrite' }) => Promise<
				FileSystemDirectoryHandle & {
					queryPermission?: (opts: { mode: 'read' | 'readwrite' }) => Promise<string>;
				}
			>;
		};
		if (typeof w.showDirectoryPicker === 'function') {
			try {
				const handle = await w.showDirectoryPicker({ mode: 'readwrite' });
				if (typeof handle.queryPermission === 'function') {
					const perm = await handle.queryPermission({ mode: 'readwrite' });
					if (perm !== 'granted') {
						errorMsg = 'Write permission to the selected folder was not granted.';
						return false;
					}
				}
				receiverDirHandle = handle;
				errorMsg = '';
				noticeMsg = `Save folder selected: ${handle.name || 'chosen directory'} (direct disk streaming enabled).`;
				return true;
			} catch {
				// User cancelled picker
				return false;
			}
		}
		return false;
	}

	function showRoomFrozen(title?: unknown, message?: unknown) {
		frozenBanner = {
			title: String(title || t('room.frozenTitle')),
			message: String(message || t('room.frozenMessage'))
		};
	}

	/** End the attempt, drop partial data and return to the form, where the user can try again. */
	function endReceiverAttempt(message: string) {
		receiverJoin?.abort();
		clearReceiverPingTimer();
		clearReceiverReconnectTimers();
		receiverResumeTicket = null;
		receiverResumeCheckpoint = null;
		receiverWs?.close();
		receiverWs = null;
		closeReceiverPc();
		void receiverSession?.free();
		receiverSession = null;
		receiverSas = '';
		receiverPeerName = '';
		receiverStage = 'enter_pin';
		noticeMsg = '';
		errorMsg = message;
	}

	function cancelReceiverTransfer() {
		receiverUserCancelled = true;
		endReceiverAttempt('Transfer cancelled and partial data discarded.');
	}

	function endRejectedReceiver() {
		clearReceiverReconnectTimers();
		closeReceiverPc();
		receiverStage = 'rejected';
		errorMsg = 'The host rejected your connection request.';
		receiverWs?.close();
	}

	/** The transfer channel closed. Before the first file the host may still offer another route. */
	function handleReceiverChannelClosed(pc: RTCPeerConnection, delayMs = 1_200) {
		if (receiverPc !== pc || receiverSuspending()) return;
		if (receiverStage === 'transferring') {
			void triggerReceiverReconnect(pc, delayMs);
		} else if (receiverStage === 'connected' || receiverStage === 'reconnecting') {
			continueReconnectWindow();
			expectReceiverProgress(5_000, 'Connection lost before the transfer started. Please try again.');
		}
	}

	/** From here on files arrive, and a lost connection can be resumed. */
	function receiveFiles() {
		clearReceiverReconnectTimers();
		receiverStage = 'transferring';
		// The connection may have failed while processing the frame that led here.
		if (!receiverPc) return;
		if (receiverPrimaryDc?.readyState !== 'open' ||
			(!isRelayControl(receiverPrimaryDc) &&
				(receiverPc.connectionState === 'failed' || receiverPc.connectionState === 'closed'))) {
			handleReceiverChannelClosed(receiverPc);
		}
	}

	async function triggerReceiverReconnect(failedPc: RTCPeerConnection, delayMs: number) {
		// P0 single-entry synchronous guard BEFORE any await (prevents concurrent pc/dc error races!)
		if (receiverSuspending()) return;
		if (receiverRoomEnded && receiverPc === failedPc && receiverStage === 'transferring') {
			closeReceiverPc();
			mode = 'closed';
			errorMsg = receiverRoomEnded;
			return;
		}
		if (
			performance.now() < receiverRejectedUntil &&
			receiverPc === failedPc &&
			receiverStage === 'transferring'
		) {
			endRejectedReceiver();
			return;
		}
		if (
			receiverUserCancelled ||
			receiverStage !== 'transferring' ||
			receiverPc !== failedPc ||
			!activeReceiverSaver ||
			!receiverResumeTicket
		) {
			if (receiverPc === failedPc && receiverStage === 'transferring') {
				endReceiverAttempt('Peer connection lost during transfer. Please restart the transfer.');
			}
			return;
		}

		receiverStage = 'reconnecting';
		receiverReconnectAttempts = 0;
		errorMsg = '';
		noticeMsg = '';
		clearReceiverReconnectTimers();
		// Suspension waits for Chrome to finish checking a file that's already closing.
		runReconnectWindow(Math.min(2_147_483_647, RECEIVER_RECONNECT_GRACE_MS + activeReceiverSaver.fileCloseAllowanceMs()));
		// The server connection stays until the next attempt. It can still say that the host ended this.
		await suspendAndReconnect(delayMs);
	}

	/** Leave this resume attempt, keep the partial file and start the next one. */
	async function retryReceiverReconnect(delayMs = receiverBackoffMs()) {
		// Suspending: already on the way. Not suspended: the host just accepted the partial file.
		if (receiverSuspending() || !activeReceiverSaver?.isSuspended()) return;
		receiverJoin?.abort();
		continueReconnectWindow();
		clearReceiverPingTimer();
		clearReceiverProgressTimer();
		receiverWs?.close();
		receiverWs = null;
		await suspendAndReconnect(delayMs);
	}

	/**
	 * An attempt owns its server connection, keys and peer connection. Close the peer
	 * connection here, after its last frames went through, so that the next attempt
	 * starts with nothing but the partial file.
	 */
	async function suspendAndReconnect(delayMs: number) {
		const saver = activeReceiverSaver;
		if (!saver) return;
		suspendingSaver = saver;
		try {
			// Suspend saver without aborting open disk/OPFS writer so exact byte offset + SHA-256 prefix survive sleep
			const checkpoint = await saver.suspendForReconnect();
			// The user, the host or the end of the room may have ended the attempt meanwhile.
			if (mode !== 'receiver' || receiverStage !== 'reconnecting' || activeReceiverSaver !== saver) return;
			if (!checkpoint) {
				endReceiverAttempt('Connection lost before transfer could be checkpointed. Please restart.');
				return;
			}
			closeReceiverPc(undefined, true);
			receiverResumeCheckpoint = checkpoint;
			if ((receiverGraceLeftMs ?? receiverGraceEndsAt - performance.now()) > RECEIVER_RECONNECT_GRACE_MS) {
				runReconnectWindow(RECEIVER_RECONNECT_GRACE_MS);
			}
			scheduleReceiverReconnect(delayMs);
		} catch (err) {
			if (receiverUserCancelled || activeReceiverSaver !== saver) return;
			endReceiverAttempt(err instanceof Error ? err.message : 'Could not save transfer progress. Please restart.');
		} finally {
			if (suspendingSaver === saver) suspendingSaver = null;
		}
	}

	/** A resume attempt that lost the server can still go on once its channel is open. */
	function retryUnlessConnected() {
		if (receiverReconnectInFlight && receiverPrimaryDc?.readyState !== 'open') void retryReceiverReconnect();
	}

	function receiverBackoffMs(): number {
		return Math.min(8000, 1500 * Math.pow(1.6, Math.min(receiverReconnectAttempts, 5)));
	}

	function scheduleReceiverReconnect(delayMs: number) {
		clearTimeout(receiverReconnectTimer ?? undefined);
		receiverReconnectInFlight = false;
		receiverReconnectTimer = setTimeout(attemptReceiverReconnect, delayMs);
	}

	function attemptReceiverReconnect() {
		if (receiverStage !== 'reconnecting') return;
		// The separate deadline for checking a prefix runs even while offline.
		if (receiverGraceLeftMs !== null && receiverGraceTimer) return;
		if (receiverUnavailable()) {
			if (receiverGraceLeftMs === null) runReconnectWindow(Math.max(0, receiverGraceEndsAt - performance.now()));
			return;
		}
		continueReconnectWindow();
		if (receiverReconnectInFlight || receiverSuspending()) return;
		// Online events and Retry now can bypass the normal backoff.
		const wait = receiverRateLimitedUntil - performance.now();
		if (wait > 0) {
			scheduleReceiverReconnect(Math.ceil(wait));
			return;
		}
		clearTimeout(receiverReconnectTimer ?? undefined);
		receiverReconnectTimer = null;
		receiverReconnectInFlight = true;
		receiverReconnectAttempts += 1;
		receiverWs?.close();
		receiverWs = null;
		void joinRoomAsReceiver(true);
	}

	async function joinRoomAsReceiver(isReconnect = false, retriedAdmission = false) {
		if (!isReconnect) {
			receiverUserCancelled = false;
			receiverRoomEnded = '';
			roomApiBase = getApiBaseUrl();
			clearReceiverReconnectTimers();
			// A partial file of an earlier attempt must not turn this one into a resume.
			closeReceiverPc();
			receiverResumeTicket = null;
			receiverResumeCheckpoint = null;
			errorMsg = '';
		}
		receiverConnStage = null;
		receiverFailedStages = [];
		receiverConnectedStage = null;

		if (receiverPin.length < 6) {
			errorMsg = 'Enter the PIN or password (minimum 6 characters).';
			return;
		}

		receiverJoin?.abort();
		const join = new AbortController();
		receiverJoin = join;
		const { signal } = join;

		// Acquire Screen Wake Lock synchronously inside the user submit/tap gesture (required by Safari iOS!)
		if (!isReconnect) {
			void wakeLock?.setActive(true);
		}

		// Require choosing destination folder immediately on browsers supporting File System Access API
		// so large files stream directly to disk and never hit in-memory RAM caps.
		if (!isReconnect && supportsDirectoryPicker && !receiverDirHandle) {
			const picked = await pickStreamingFolder();
			if (signal.aborted) return;
			if (!picked || !receiverDirHandle) {
				void wakeLock?.setActive(false);
				errorMsg ||= 'Please choose a folder to save incoming files directly to disk.';
				return;
			}
		}

		if (!isReconnect) {
			// Best-effort local-only prewarm after folder picker user activation
			void prewarmLocalNetworkAccess();
			receiverStage = 'authenticating';
			expectReceiverProgress(30_000, 'Joining the room timed out. Please try again.');
		} else {
			// The server may still list a host whose connection is dead.
			expectReceiverProgress(15_000, '');
		}

		try {
			const askAdmission = (signal: AbortSignal) => apiRequest<{
				room_id: string;
				admission_token: string;
				peer_id: string;
				peer_name: string;
				host_peer_id: string;
				ice_servers: RTCIceServer[];
				hosted_relay?: boolean;
			}>('/api/v1/rooms/admission', {
				base: roomApiBase,
				method: 'POST',
				body: { room_id: roomId },
				signal
			});
			// A change of network aborts requests that are under way. Ask once more before giving up.
			const requestAdmission = (signal: AbortSignal) => askAdmission(signal).catch(async (err) => {
				if (err instanceof ApiClientError || signal.aborted) throw err;
				await new Promise((r) => setTimeout(r, 500));
				signal.throwIfAborted();
				return askAdmission(signal);
			});
			const { ws, prepared } = await prepareReceiverSignaling(signalingUrl(), signal, async () => {
				signal.throwIfAborted();
				const [crypto, adm] = await Promise.all([ensureCrypto(), requestAdmission(signal)]);
				return { crypto, adm };
			});
			if (signal.aborted) {
				ws.close();
				return;
			}
			const { crypto, adm } = prepared;
			let iceReceivedAt = iceReceiptTime();
			receiverPeerName = adm.peer_name;
			receiverTurnAvailable = hasTurnServer(adm.ice_servers);
			receiverRelayAllowed = adm.hosted_relay ?? receiverTurnAvailable;
			// The PIN check takes as long as these handshakes.
			if (receiverRelayAllowed) preconnectRelay(relayUrl(signalingUrl()), 1);

			clearReceiverPingTimer();
			receiverWs?.close();
			receiverWs = ws;
			if (!isReconnect) expectReceiverProgress(30_000, 'The host did not answer. Please try again.');
			let hs: AsyncReceiverHandshake | null = null;
			let admitted = false;
			let authConfirmed = false;
			let lostReason = 'Signaling disconnected before the transfer started. Please try again.';
			const current = () => !signal.aborted && receiverWs === ws;
			// Only an admission gives a receiver a TURN login, and the approval or a new lane can
			// come after its end. The rest of the new admission stays unused and expires.
			const iceServers = async () => {
				if (turnLoginEnds(adm.ice_servers, iceReceivedAt)) {
					try {
						const { ice_servers } = await requestAdmission(AbortSignal.timeout(5_000));
						if (Array.isArray(ice_servers) && ice_servers.length > 0) {
							adm.ice_servers = ice_servers;
							iceReceivedAt = iceReceiptTime();
						}
					} catch {
						// The other routes may still work.
					}
				}
				return adm.ice_servers;
			};
			const releaseHandshake = async () => {
				const pending = hs;
				hs = null;
				await pending?.free().catch(() => {});
			};

			const authenticate = () => {
				if (!current()) return;
				ws.send(
					JSON.stringify({
						type: 'auth_peer',
						room_id: adm.room_id,
						admission_token: adm.admission_token
					})
				);
				clearReceiverPingTimer();
				receiverPingTimer = keepAlive(ws);
				// The server reads one message after the other, so this need not wait for its answer.
				receiverSignalQueue = receiverSignalQueue.then(startHandshake).catch(failed);
			};
			const startHandshake = async () => {
				await releaseHandshake();
				if (!current()) return;
				hs = await crypto.receiverHandshakeStart(
					adm.room_id,
					adm.host_peer_id,
					adm.peer_id,
					receiverPin
				);
				if (!current()) return releaseHandshake();
				ws.send(
					JSON.stringify({
						type: 'crypto_client_hello',
						payload: hs.clientHelloJson
					})
				);
			};
			const failed = (err: unknown) => {
				if (current()) errorMsg = err instanceof Error ? err.message : 'Signaling error.';
			};

			const disconnected = () => {
				if (current()) clearReceiverPingTimer();
				// Process a final server error before deciding whether to retry.
				receiverSignalQueue = receiverSignalQueue.then(async () => {
					await releaseHandshake();
					if (!current()) return;
					if (
						mode === 'receiver' &&
						(receiverStage === 'authenticating' || receiverStage === 'awaiting_approval')
					) {
						endReceiverAttempt(receiverStage === 'awaiting_approval'
							? 'Signaling disconnected before host approval. Please retry.'
							: 'Signaling disconnected during authentication. Please retry.');
					}
					// No offer can come any more, but a connection that is being set up can still succeed.
					if (receiverStage === 'connected' && !receiverPrimaryDc) expectReceiverProgress(20_000, lostReason);
					if (receiverStage === 'reconnecting') retryUnlessConnected();
				});
			};
			ws.onclose = disconnected;

			ws.onmessage = (ev) => {
				if (!current()) return;
				const raw = String(ev.data);
				// Strictly serialize incoming messages so peer_approved -> rtc_offer -> rtc_ice_candidate never race!
				receiverSignalQueue = receiverSignalQueue
					.then(async () => {
						if (!current()) return;
						const msg = JSON.parse(raw);
						if (msg.type === 'pong') {
							return;
						} else if (
							receiverStage === 'reconnecting' && !receiverReconnectInFlight &&
							msg.type !== 'peer_rejected' && msg.type !== 'room_closed'
						) {
							// Between two attempts only the end of the room or a refusal matters.
							return;
						} else if (msg.type === 'authenticated') {
							admitted = true;
							frozenBanner = null;
						} else if (msg.type === 'crypto_server_hello' && hs) {
							try {
								const finishRes = await hs.finish(String(msg.payload));
								hs = null;
								if (current()) await receiverSession?.free();
								if (!current()) {
									await finishRes.session.free();
									return;
								}
								receiverSession = finishRes.session;
								receiverSas = receiverSession.sasCode;
								ws.send(
									JSON.stringify({
										type: 'crypto_client_confirm',
										payload: finishRes.clientConfirmJson
									})
								);
								if (receiverRelayAllowed) {
									dropEarlyRelay();
									// The server keeps an unpaired socket for twelve seconds.
									receiverEarlyRelay = openReceiverRelay(crypto, receiverSession.sessionIdHex, 1, 13_000);
									receiverEarlyRelay.catch(() => {});
								}
							} catch {
								await releaseHandshake();
								if (!current()) return;
								endReceiverAttempt('Authentication failed (incorrect PIN/password or tampered handshake).');
							}
						} else if (
							msg.type === 'peer_auth_updated' &&
							msg.stage === 'awaiting_host_approval'
						) {
							if (authConfirmed) return;
							authConfirmed = true;
							if (isReconnect && receiverResumeTicket && receiverSession) {
								const proof = await crypto.computeResumeProof(
									receiverResumeTicket,
									receiverSession.sessionIdHex
								);
								if (!current()) return;
								receiverProofSent = true;
								ws.send(JSON.stringify({ type: 'crypto_resume_proof', proof }));
								// A proof is routed only once. Allow time to compare codes after a host reload.
								expectReceiverProgress(60_000, '');
							} else {
								clearReceiverProgressTimer();
								receiverStage = 'awaiting_approval';
								if (!receiverDirHandle) warmOpfsSupport();
							}
						} else if (msg.type === 'peer_approved') {
							if (!isReconnect) {
								receiverStage = 'connected';
							}
							receiverConnStage = 'lan';
							receiverFailedStages = [];
							receiverConnectedStage = null;
							receiverTurnAttemptCount = 0;
							expectReceiverProgress(60_000, 'The host did not start the transfer in time. Please try again.');
						} else if (msg.type === 'peer_rejected') {
							if (receiverStage === 'completed') return;
							if (receiverStage === 'transferring') {
								// A host that cancels closes the channel, too. Some servers also
								// send this when only their record of this receiver ran out.
								receiverRejectedUntil = performance.now() + 5_000;
								return;
							}
							endRejectedReceiver();
						} else if (msg.type === 'rtc_offer') {
							const laneId = typeof msg.lane_id === 'number' ? msg.lane_id : 0;
							const laneIncarnation =
								typeof msg.lane_incarnation === 'number' && msg.lane_incarnation >= 1
									? msg.lane_incarnation
									: 1;
							const includeTcpTurn = msg.stage === 'turn_tls' || msg.stage === 'turn';
							const attemptId =
								typeof msg.attempt_id === 'number'
									? msg.attempt_id
									: (receiverActiveAttempt ?? 0) + 1;
							if (includeTcpTurn) receiverTurnAvailable = true;
							if (laneId > 0 && receiverActiveAttempt !== null && attemptId !== receiverActiveAttempt) {
								return;
							}
							const servers = await iceServers();
							if (!current()) return;
							if (laneId > 0) {
								await handleReceiverParallelLaneOffer(
									laneId,
									laneIncarnation,
									includeTcpTurn,
									attemptId,
									String(msg.sdp),
									servers,
									adm.host_peer_id,
									ws,
									crypto
								);
							} else {
								await handleReceiverOffer(
									includeTcpTurn,
									attemptId,
									String(msg.sdp),
									servers,
									adm.host_peer_id,
									ws,
									crypto
								);
							}
						} else if (msg.type === 'rtc_ice_candidate' && msg.candidate) {
							const cand = msg.candidate as RTCIceCandidateInit;
							const laneId = typeof msg.lane_id === 'number' ? msg.lane_id : 0;
							const attemptId =
								typeof msg.attempt_id === 'number'
									? msg.attempt_id
									: (receiverActiveAttempt ?? 0);
							if (laneId > 0) {
								if (receiverActiveAttempt !== null && attemptId !== receiverActiveAttempt) {
									return;
								}
								// A replacement can gather ICE before its offer reaches us.
								const current = receiverLaneIncarnations.get(laneId) ?? 0;
								const incarnation = typeof msg.lane_incarnation === 'number'
									? msg.lane_incarnation : current || 1;
								const lanePc = receiverLanePcs.get(laneId);
								if (incarnation === current && lanePc?.remoteDescription) {
									await lanePc.addIceCandidate(cand).catch(() => {});
								} else if (incarnation > current) {
									const list = receiverLanePendingIce.get(laneId) ?? [];
									if (list.length < 128) {
										list.push({ incarnation, candidate: cand });
										receiverLanePendingIce.set(laneId, list);
									}
								}
								return;
							}
							if (receiverIceDiag) {
								recordCandidateDiag(receiverIceDiag, 'remote', cand.candidate);
								receiverIceDiag = { ...receiverIceDiag };
							}
							if (
								receiverPc &&
								receiverPc.remoteDescription &&
								receiverActiveAttempt === attemptId
							) {
								try {
									await receiverPc.addIceCandidate(cand);
								} catch {
									// Ignore stale ICE candidate
								}
							} else if (
								receiverActiveAttempt === null ||
								attemptId >= receiverActiveAttempt
							) {
								const list = receiverPendingIceByAttempt.get(attemptId) ?? [];
								if (list.length < 256) {
									list.push(cand);
									receiverPendingIceByAttempt.set(attemptId, list);
								}
							}
						} else if (msg.type === 'room_frozen') {
							showRoomFrozen(msg.title, msg.message);
						} else if (msg.type === 'room_closed') {
							const reason = String(msg.reason || 'Room closed by Host.');
							if (receiverStage === 'transferring') {
								receiverRoomEnded = reason;
								noticeMsg = `${reason} The running transfer continues over the peer connection.`;
							} else if (receiverStage !== 'completed') {
								clearReceiverReconnectTimers();
								closeReceiverPc();
								mode = 'closed';
								errorMsg = reason;
							}
						} else if (msg.type === 'error') {
							const reason = String(msg.message || 'Signaling error');
							if (receiverStage === 'completed') {
								return;
							} else if (receiverStage === 'transferring') {
								// The files arrive over the peer connection. The server cannot end them.
								noticeMsg = `${reason} The running transfer continues over the peer connection.`;
							} else if (receiverStage === 'connected') {
								// The peers may already have all they need to connect.
								lostReason = reason;
								expectReceiverProgress(15_000, reason);
							} else if (
								receiverStage === 'reconnecting' &&
								(msg.code !== 'AUTHENTICATION_FAILED' || !admitted)
							) {
								// The host may be back or unlock the room in a moment. A refused
								// PIN is final: repeating it would block this network.
								if (msg.code === 'ROOM_FROZEN') showRoomFrozen();
								retryUnlessConnected();
							} else if (
								receiverStage === 'authenticating' && !retriedAdmission &&
								!admitted && msg.code === 'AUTHENTICATION_FAILED'
							) {
								// Admission and the socket may have taken different IP routes.
								clearReceiverPingTimer();
								ws.close();
								void joinRoomAsReceiver(false, true);
							} else if (msg.code === 'ROOM_FROZEN') {
								clearReceiverReconnectTimers();
								closeReceiverPc();
								mode = 'frozen';
							} else {
								endReceiverAttempt(reason);
							}
						}
					})
					.catch(failed);
			};
			// The upgrade can finish before admission or after the handlers are attached.
			if (ws.readyState === WebSocket.OPEN) authenticate();
			else if (ws.readyState === WebSocket.CONNECTING) ws.onopen = authenticate;
			else disconnected();
		} catch (err) {
			if (signal.aborted) return;
			join.abort();
			const frozen = err instanceof ApiClientError && err.code === 'ROOM_FROZEN';
			if (frozen && !isReconnect) {
				clearReceiverReconnectTimers();
				closeReceiverPc(undefined, false);
				mode = 'frozen';
			} else if (err instanceof ApiClientError && err.code === 'ROOM_UNAVAILABLE') {
				clearReceiverReconnectTimers();
				closeReceiverPc(undefined, false);
				mode = 'closed';
				errorMsg = err.message;
			} else if (isReconnect) {
				if (frozen) showRoomFrozen();
				const seconds = err instanceof ApiClientError && err.status === 429
					? err.details?.retry_after_seconds : undefined;
				if (typeof seconds === 'number' && Number.isFinite(seconds) && seconds > 0) {
					receiverRateLimitedUntil = performance.now() + Math.min(seconds * 1000, RECEIVER_RECONNECT_GRACE_MS);
				}
				void retryReceiverReconnect();
			} else {
				endReceiverAttempt(err instanceof ApiClientError
					? err.message : 'Unable to join room. Check your connection and retry.');
			}
		}
	}

	// Join a bulk lane over the server's WebSocket relay (relayLane.ts).
	async function handleReceiverRelayLane(offer: RelayOffer, crypto: AsyncCryptoEngine) {
		if (!receiverSession || !activeReceiverSaver || !receiverPc) return;
		const myGen = receiverSessionGen;
		const mySaver = activeReceiverSaver;
		const myPrimarySession = receiverSession;
		const myPrimaryPc = receiverPc;
		const laneId = offer.lane;
		// Only the newest offer for a lane may install itself; the session
		// rejects an incarnation it has already derived.
		if ((receiverLaneIncarnations.get(laneId) ?? 0) >= offer.incarnation) return;
		receiverLaneIncarnations.set(laneId, offer.incarnation);
		const stillWanted = () => myGen === receiverSessionGen && activeReceiverSaver === mySaver &&
			receiverLaneIncarnations.get(laneId) === offer.incarnation;
		let channel: RelayChannel;
		try {
			channel = await openRelay(relayUrl(signalingUrl()), { role: 'peer', ticket: offer.ticket }, laneId);
		} catch {
			return;
		}
		if (!stillWanted()) {
			channel.close();
			return;
		}
		let laneSession: AsyncTransferSession;
		try {
			laneSession = await myPrimarySession.deriveLane(laneId, offer.incarnation);
		} catch {
			channel.close();
			return;
		}
		if (!stillWanted() || channel.readyState !== 'open') {
			channel.close();
			await laneSession.free();
			return;
		}
		const existingPc = receiverLanePcs.get(laneId);
		if (existingPc) {
			receiverLanePcs.delete(laneId);
			existingPc.onicecandidate = null;
			existingPc.ondatachannel = null;
			existingPc.onconnectionstatechange = null;
			existingPc.close();
		}
		// Detach the previous relay channel first so its close handler leaves
		// the session below to this function.
		const previous = receiverRelayLanes.get(laneId);
		if (previous) {
			receiverRelayLanes.delete(laneId);
			previous.close();
		}
		const existingSess = receiverLaneSessions.get(laneId);
		if (existingSess) {
			receiverLaneSessions.delete(laneId);
			await mySaver.waitForLaneDecryptIdle(laneId);
			await existingSess.free();
		}
		if (!stillWanted() || channel.readyState !== 'open') {
			channel.close();
			await laneSession.free();
			if ((existingPc || previous) && myGen === receiverSessionGen) {
				mySaver.setActiveLaneCount(1 + receiverLanePcs.size + receiverRelayLanes.size);
			}
			return;
		}
		receiverRelayLanes.set(laneId, channel);
		receiverLaneSessions.set(laneId, laneSession);
		const laneCount = () => 1 + receiverLanePcs.size + receiverRelayLanes.size;
		const isCurrent = () => myGen === receiverSessionGen && receiverRelayLanes.get(laneId) === channel;
		const onClosed = () => {
			if (receiverRelayLanes.get(laneId) !== channel) return;
			receiverRelayLanes.delete(laneId);
			if (myGen === receiverSessionGen) mySaver.setActiveLaneCount(laneCount());
			void mySaver.waitForLaneDecryptIdle(laneId).then(() => {
				// A replacement or closeReceiverLanes may have freed it meanwhile.
				if (receiverLaneSessions.get(laneId) !== laneSession) return;
				receiverLaneSessions.delete(laneId);
				void laneSession.free();
			});
		};
		channel.addEventListener('close', onClosed);
		const abortLaneReceiver = (err: unknown) => {
			if (myGen !== receiverSessionGen || receiverStage === 'completed') return;
			endReceiverAttempt(err instanceof Error
				? err.message
				: 'Decryption or authentication tag verification failed on relay lane — transfer aborted.');
		};
		const dispatchLaneMsg = createOrderedDcMessageQueue(
			(bytes) => {
				if (!isCurrent() || !receiverPrimaryDc) return;
				void mySaver
					.enqueueEncryptedFrame(
						myPrimaryPc,
						receiverPrimaryDc,
						laneSession,
						myPrimarySession,
						bytes,
						(json) => crypto.validateManifestJson(json),
						(m) => {
							if (myGen !== receiverSessionGen) return;
							receiverManifest = m;
							receiverStage = 'transferring';
						},
						(t) => {
							if (myGen !== receiverSessionGen) return;
							receiverTelemetry = t;
							if (t.state === 'completed') {
								clearReceiverReconnectTimers();
								receiverResumeTicket = null;
								receiverResumeCheckpoint = null;
								closeReceiverLanes();
								receiverStage = 'completed';
							}
						},
						laneId
					)
					.catch(abortLaneReceiver);
			},
			{ onError: abortLaneReceiver }
		);
		receiverRttEcho?.resetLane(laneId);
		channel.onmessage = (msgEv) => {
			if (!isCurrent() || !receiverPrimaryDc) return;
			if (msgEv.data instanceof ArrayBuffer) receiverRttEcho?.noteLaneBytes(laneId, msgEv.data.byteLength);
			dispatchLaneMsg(msgEv.data);
		};
		mySaver.setActiveLaneCount(laneCount());
		if (receiverPrimaryDc) void mySaver.enableRelayLimits(receiverPrimaryDc, myPrimarySession).catch(() => {});
		// It may have closed after the last check, before the listener existed.
		if (channel.readyState !== 'open') onClosed();
	}

	async function handleReceiverParallelLaneOffer(
		laneId: number,
		laneIncarnation: number,
		includeTcpTurn: boolean,
		attemptId: number,
		sdp: string,
		allIceServers: RTCIceServer[],
		hostPeerId: string,
		ws: WebSocket,
		crypto: AsyncCryptoEngine
	) {
		if (!receiverSession || !activeReceiverSaver || !receiverPc) return;
		// Relay and WebRTC offers for a lane share one incarnation sequence.
		if ((receiverLaneIncarnations.get(laneId) ?? 0) >= laneIncarnation) return;
		receiverLaneIncarnations.set(laneId, laneIncarnation);
		// A lane offer before the control lane opens announces a large transfer.
		if (receiverRelayAllowed && !receiverPrimaryDc) preconnectRelay(relayUrl(signalingUrl()));
		const myGen = receiverSessionGen;
		const mySaver = activeReceiverSaver;
		const myPrimarySession = receiverSession;
		const myPrimaryPc = receiverPc;
		try {
			// Rust TransferSession strictly enforces monotonic non-reusable laneIncarnation!
			const laneSession = await myPrimarySession.deriveLane(laneId, laneIncarnation);
			if (myGen !== receiverSessionGen) {
				await laneSession.free();
				return;
			}
			const existingPc = receiverLanePcs.get(laneId);
			if (existingPc) {
				receiverLanePcs.delete(laneId);
				existingPc.onicecandidate = null;
				existingPc.ondatachannel = null;
				existingPc.onconnectionstatechange = null;
				existingPc.close();
			}
			// Its late frames would reach the session that is freed below.
			const previousRelay = receiverRelayLanes.get(laneId);
			if (previousRelay) {
				receiverRelayLanes.delete(laneId);
				previousRelay.close();
			}
			const existingSess = receiverLaneSessions.get(laneId);
			if (existingSess) {
				receiverLaneSessions.delete(laneId);
				await mySaver.waitForLaneDecryptIdle(laneId);
				await existingSess.free();
			}
			if (myGen !== receiverSessionGen || receiverLaneIncarnations.get(laneId) !== laneIncarnation) {
				await laneSession.free();
				return;
			}

			const rtcCfg = buildRtcConfiguration(allIceServers, receiverTurnAvailable, includeTcpTurn);
			const lanePc = new RTCPeerConnection(rtcCfg);
			receiverLanePcs.set(laneId, lanePc);
			receiverLaneSessions.set(laneId, laneSession);

			let sentReceiverLaneRelay = false;
			lanePc.onicecandidate = (e) => {
				if (
					e.candidate &&
					e.candidate.candidate &&
					ws.readyState === WebSocket.OPEN &&
					receiverLanePcs.get(laneId) === lanePc &&
					myGen === receiverSessionGen
				) {
					if (includeTcpTurn && /\btyp\s+relay\b/i.test(e.candidate.candidate || '')) {
						if (sentReceiverLaneRelay) return;
						sentReceiverLaneRelay = true;
					}
					ws.send(
						JSON.stringify({
							type: 'rtc_ice_candidate',
							to_peer_id: hostPeerId,
							candidate: e.candidate.toJSON(),
							attempt_id: attemptId,
							lane_id: laneId,
							lane_incarnation: laneIncarnation
						})
					);
				}
			};

			const cleanupReceiverLane = () => {
				if (receiverLanePcs.get(laneId) !== lanePc) return;
				receiverLanePcs.delete(laneId);
				lanePc.onicecandidate = null;
				lanePc.ondatachannel = null;
				lanePc.onconnectionstatechange = null;
				try {
					lanePc.close();
				} catch {
					// ignore
				}
				if (myGen === receiverSessionGen) {
					mySaver.setActiveLaneCount(1 + receiverLanePcs.size + receiverRelayLanes.size);
				}
				void mySaver.waitForLaneDecryptIdle(laneId).then(() => {
					if (receiverLaneSessions.get(laneId) === laneSession) {
						receiverLaneSessions.delete(laneId);
					}
					void laneSession.free();
				});
			};

			lanePc.onconnectionstatechange = () => {
				if (lanePc.connectionState === 'failed' || lanePc.connectionState === 'closed') {
					cleanupReceiverLane();
				}
			};

			let acceptedLaneDc = false;
			lanePc.ondatachannel = (ev) => {
				const laneDc = ev.channel;
				if (
					acceptedLaneDc ||
					receiverLanePcs.get(laneId) !== lanePc ||
					myGen !== receiverSessionGen
				) {
					try {
						laneDc.close();
					} catch {
						// Ignore duplicate/stale DC close errors
					}
					return;
				}
				acceptedLaneDc = true;
				laneDc.binaryType = 'arraybuffer';
				receiverRttEcho?.resetLane(laneId);
				laneDc.onopen = () => {
					if (myGen !== receiverSessionGen) return;
					mySaver.setActiveLaneCount(1 + receiverLanePcs.size + receiverRelayLanes.size);
				};
				laneDc.onclose = () => {
					cleanupReceiverLane();
				};
				const abortLaneReceiver = (err: unknown) => {
					if (myGen !== receiverSessionGen || receiverStage === 'completed') return;
					endReceiverAttempt(err instanceof Error
						? err.message
						: 'Decryption or authentication tag verification failed on parallel lane — transfer aborted.');
				};
				const dispatchLaneMsg = createOrderedDcMessageQueue(
					(bytes) => {
						if (
							myGen !== receiverSessionGen ||
							receiverLanePcs.get(laneId) !== lanePc ||
							!receiverPrimaryDc
						) {
							return;
						}
						void mySaver
							.enqueueEncryptedFrame(
								myPrimaryPc,
								receiverPrimaryDc,
								laneSession,
								myPrimarySession,
								bytes,
								(json) => crypto.validateManifestJson(json),
								(m) => {
									if (myGen !== receiverSessionGen) return;
									receiverManifest = m;
									receiverStage = 'transferring';
								},
								(t) => {
									if (myGen !== receiverSessionGen) return;
									receiverTelemetry = t;
									if (t.state === 'completed') {
										clearReceiverReconnectTimers();
										receiverResumeTicket = null;
										receiverResumeCheckpoint = null;
										closeReceiverLanes();
										receiverStage = 'completed';
									}
								},
								laneId
							)
							.catch(abortLaneReceiver);
					},
					{ onError: abortLaneReceiver }
				);
				laneDc.onmessage = (msgEv) => {
					if (
						myGen !== receiverSessionGen ||
						receiverLanePcs.get(laneId) !== lanePc ||
						!receiverPrimaryDc
					) {
						return;
					}
					if (msgEv.data instanceof ArrayBuffer) receiverRttEcho?.noteLaneBytes(laneId, msgEv.data.byteLength);
					dispatchLaneMsg(msgEv.data);
				};
			};

			await lanePc.setRemoteDescription({ type: 'offer', sdp });
			const queued = receiverLanePendingIce.get(laneId) ?? [];
			const future = queued.filter((item) => item.incarnation > laneIncarnation);
			if (future.length) receiverLanePendingIce.set(laneId, future);
			else receiverLanePendingIce.delete(laneId);
			for (const { incarnation, candidate } of queued) {
				if (incarnation === laneIncarnation) await lanePc.addIceCandidate(candidate).catch(() => {});
			}
			const ans = await lanePc.createAnswer();
			await lanePc.setLocalDescription(ans);
			if (
				receiverLanePcs.get(laneId) === lanePc &&
				myGen === receiverSessionGen &&
				ws.readyState === WebSocket.OPEN
			) {
				ws.send(
					JSON.stringify({
						type: 'rtc_answer',
						to_peer_id: hostPeerId,
						sdp: ans.sdp,
						attempt_id: attemptId,
						lane_id: laneId,
						lane_incarnation: laneIncarnation
					})
				);
			}
		} catch {
			// Secondary lane failure never interrupts primary lane 0
		}
	}

	async function handleReceiverOffer(
		includeTcpTurn: boolean,
		attemptId: number,
		sdp: string,
		allIceServers: RTCIceServer[],
		hostPeerId: string,
		ws: WebSocket,
		crypto: AsyncCryptoEngine
	) {
		const stageTimeoutMs = includeTcpTurn
			? TURN_TLS_FALLBACK_TIMEOUT_MS
			: SIMULTANEOUS_ICE_TIMEOUT_MS;
		const isResumingTransfer = Boolean(activeReceiverSaver?.isSuspended());
		const early = attemptId === 1 ? receiverEarlyRelay : null;
		if (early) receiverEarlyRelay = null;
		closeReceiverPc(attemptId, isResumingTransfer);
		receiverLaneIncarnations.clear();
		receiverActiveAttempt = attemptId;
		if (!isResumingTransfer) {
			receiverStage = 'connected';
		}
		receiverConnStage = includeTcpTurn ? 'turn' : 'lan';
		receiverConnectedStage = null;
		receiverStageDeadlineMs = Date.now() + stageTimeoutMs;
		continueReconnectWindow();
		expectReceiverProgress(60_000, 'The host did not start the transfer in time. Please try again.');
		// A TCP retry means no UDP path: the host will offer relay lanes as soon
		// as the control lane opens. Overlap their handshakes with its setup.
		if (includeTcpTurn && receiverRelayAllowed) preconnectRelay(relayUrl(signalingUrl()));
		receiverFailedStages = includeTcpTurn ? ['lan', 'p2p'] : [];

		const diag = createEmptyIceDiag();
		receiverIceDiag = diag;

		const rtcCfg = buildRtcConfiguration(allIceServers, receiverTurnAvailable, includeTcpTurn);
		const pc = new RTCPeerConnection(rtcCfg);
		receiverPc = pc;
		// Echo the sender's round-trip probes and report raw lane deliveries
		// (see openRttEcho).
		receiverRttEcho = openRttEcho(pc, (totals) => {
			if (receiverPc === pc) activeReceiverSaver?.sendRelayReceipt(totals);
		});
		pc.addEventListener('icecandidateerror', (ev) => {
			if (receiverPc !== pc) return;
			const errEv = ev as RTCPeerConnectionIceErrorEvent;
			diag.iceErrors += 1;
			diag.lastErrorCode = typeof errEv.errorCode === 'number' ? errEv.errorCode : diag.lastErrorCode;
			receiverIceDiag = { ...diag };
		});
		const fileListLate = 'The host did not send its file list in time. Please try again.';
		const saver: ReceiverFileSaver =
			isResumingTransfer && activeReceiverSaver
				? activeReceiverSaver
				: new ReceiverFileSaver(receiverDirHandle, {
						createSha256: () => crypto.createSha256(),
						onResumeTicket: (ticket, currentRoomId) => {
							receiverResumeTicket = ticket;
							if (!currentRoomId || currentRoomId === roomId) return;
							// The host changed the invitation. Only the new ID leads back to the room.
							roomId = currentRoomId;
							window.history.replaceState(null, '', appPath(`/f#${roomId}`));
						},
						onRelayOffer: (offer) => {
							void handleReceiverRelayLane(offer, crypto);
						},
						onRenamed: (original, saved) => {
							receiverRenamed = [...receiverRenamed, { original, saved }];
						},
						onResumeState: (accepted) => {
							// The answer of a connection that is being left.
							if (receiverSuspending() || activeReceiverSaver !== saver) return;
							clearReceiverReconnectTimers();
							receiverResumeCheckpoint = null;
							if (accepted) {
								noticeMsg =
									'Reconnected with fresh post-quantum keys — resumed from exact checkpoint.';
								receiveFiles();
							} else {
								// A new transfer on this connection. Nothing is left to resume.
								receiverStage = 'connected';
								noticeMsg = 'Checkpoint could not be verified — restarting cleanly from 0%.';
								expectReceiverProgress(60_000, fileListLate);
							}
						}
					});
		activeReceiverSaver = saver;

		const isFinalAttempt =
			includeTcpTurn || !receiverTurnAvailable || !hasTcpOrTlsTurnServer(allIceServers);
		// A host with private TURN credentials can still offer TCP after our direct ICE fails.
		let canEndAttempt = includeTcpTurn;
		const failFinalAttempt = () => {
			if (!canEndAttempt || receiverPc !== pc || receiverPrimaryDc) return;
			const reason = receiverTurnAvailable
				? 'Unable to connect via LAN, Direct P2P, or STUN/TURN relay.'
				: 'Direct (LAN) and Direct P2P could not traverse NAT/firewall. Ask Host to enable STUN/TURN fallback.';
			// The host turns to the relay for the same reason. Its first frame is on the way.
			if (receiverRelayControl?.readyState === 'open') expectReceiverProgress(RELAY_CONTROL_GRACE_MS, reason);
			else if (isResumingTransfer) void retryReceiverReconnect();
			else endReceiverAttempt(reason);
		};
		if (isFinalAttempt) {
			pc.oniceconnectionstatechange = () => {
				if (pc.iceConnectionState === 'failed') failFinalAttempt();
			};
			receiverStallTimer = setTimeout(() => {
				canEndAttempt = true;
				// ICE may have won just before the deadline, with DTLS still negotiating.
				if (pc.connectionState === 'failed' || pc.connectionState === 'closed' ||
					(pc.iceConnectionState !== 'connected' && pc.iceConnectionState !== 'completed' &&
						pc.connectionState !== 'connected')) failFinalAttempt();
			}, stageTimeoutMs + 1500);
		}

		let sentReceiverRelay = false;
		pc.onicecandidate = (e) => {
			if (
				e.candidate &&
				e.candidate.candidate &&
				ws.readyState === WebSocket.OPEN &&
				receiverPc === pc &&
				receiverActiveAttempt === attemptId
			) {
				if (includeTcpTurn && /\btyp\s+relay\b/i.test(e.candidate.candidate || '')) {
					if (sentReceiverRelay) return;
					sentReceiverRelay = true;
				}
				recordCandidateDiag(diag, 'local', e.candidate.candidate);
				receiverIceDiag = { ...diag };
				ws.send(
					JSON.stringify({
						type: 'rtc_ice_candidate',
						to_peer_id: hostPeerId,
						candidate: e.candidate.toJSON(),
						attempt_id: attemptId,
						lane_id: 0
					})
				);
			}
		};

		pc.onconnectionstatechange = () => {
			// Not every lost connection closes its channel. Without a channel yet, the
			// host may still offer another route.
			if (pc.connectionState !== 'failed' && pc.connectionState !== 'closed') return;
			if (receiverPrimaryDc && isRelayControl(receiverPrimaryDc)) return;
			if (receiverPrimaryDc) handleReceiverChannelClosed(pc);
			else failFinalAttempt();
		};

		let acceptedPrimaryDc = false;
		pc.ondatachannel = (ev) => {
			const dc = ev.channel;
			if (acceptedPrimaryDc || receiverPc !== pc) {
				try {
					dc.close();
				} catch {
					// Ignore duplicate/stale DC close errors
				}
				return;
			}
			acceptedPrimaryDc = true;
			dc.binaryType = 'arraybuffer';
			receiverPrimaryDc = dc;
			dc.onopen = async () => {
				if (receiverPc !== pc || receiverPrimaryDc !== dc) return;
				clearReceiverStallTimer();
				if (saver.isSuspended()) pauseReconnectWindow();
				else expectReceiverProgress(60_000, fileListLate);
				const details = await detectConnectionDetails(pc);
				if (receiverPc !== pc || receiverPrimaryDc !== dc || receiverActiveAttempt !== attemptId) return;
				const winnerStage = mapConnTypeToStage(
					details.connectionType,
					includeTcpTurn ? 'turn' : 'p2p'
				);
				receiverConnectedStage = winnerStage;
				receiverConnStage = winnerStage;
				receiverFailedStages = failedStagesForWinner(winnerStage);
				receiverStageDeadlineMs = null;
			};
			const deliver = bindPrimary(dc);
			dc.onmessage = (msgEv) => {
				dc.onmessage = deliver;
				nameCheckpoint(dc);
				deliver(msgEv);
			};
		};

		/** The host speaks first, and on one channel only. A checkpoint on both would end the session. */
		const nameCheckpoint = (dc: RTCDataChannel) => {
			if (saver.isSuspended() && receiverSession) void saver.sendResumeRequest(dc, receiverSession).catch(() => {});
		};

		/** Returns the handler for frames of the control lane arriving on `dc`. */
		const bindPrimary = (dc: RTCDataChannel) => {
			const closed = () => {
				if (receiverPrimaryDc === dc) handleReceiverChannelClosed(pc);
			};
			dc.onclose = closed;
			dc.onerror = closed;
			const abortPrimaryReceiver = (err: unknown) => {
				if (receiverPc !== pc || receiverStage === 'completed') return;
				endReceiverAttempt(err instanceof Error
					? err.message
					: 'Decryption or authentication tag verification failed — transfer aborted.');
			};
			const dispatchPrimaryMsg = createOrderedDcMessageQueue(
				(bytes) => {
					if (!receiverSession || receiverPc !== pc) return;
					// A long file list takes many frames, so only the silence between them counts.
					if (receiverProgressTimer) expectReceiverProgress(60_000, fileListLate);
					if (!receiverConnectedStage) {
						clearReceiverStallTimer();
						void detectConnectionDetails(pc).then((d) => {
							const w = mapConnTypeToStage(d.connectionType, includeTcpTurn ? 'turn' : 'p2p');
							receiverConnectedStage = w;
							receiverConnStage = w;
							receiverFailedStages = failedStagesForWinner(w);
						});
						receiverStageDeadlineMs = null;
					}
					void saver
						.enqueueEncryptedFrame(
							pc,
							dc,
							receiverSession,
							receiverSession,
							bytes,
							(json) => crypto.validateManifestJson(json),
							(m) => {
								if (activeReceiverSaver !== saver) return;
								receiverManifest = m;
								receiverTelemetry = null;
								receiverRenamed = [];
								receiveFiles();
							},
							(t) => {
								if (activeReceiverSaver !== saver) return;
								receiverTelemetry = t;
								if (t.state === 'completed') {
									clearReceiverReconnectTimers();
									receiverResumeTicket = null;
									receiverResumeCheckpoint = null;
									closeReceiverLanes();
									receiverStage = 'completed';
								}
							},
							0
						)
						.catch(abortPrimaryReceiver);
				},
				{ onError: abortPrimaryReceiver }
			);
			return (msgEv: MessageEvent) => {
				if (!receiverSession || receiverPc !== pc || receiverPrimaryDc !== dc) return;
				dispatchPrimaryMsg(msgEv.data);
			};
		};

		if (!includeTcpTurn && receiverRelayAllowed && receiverSession) {
			const { sessionIdHex } = receiverSession;
			let reopened = false;
			const open = () => receiverPc === pc ? openReceiverRelay(crypto, sessionIdHex, attemptId)
				: Promise.reject(new Error('The attempt has ended.'));
			// It may have ended while the host took its time. Frames in it are the start of the transfer.
			const stand = (channel: Promise<RelayChannel>): Promise<void> => channel
				.then((relay) => {
					if (receiverPc !== pc) return relay.close();
					receiverRelayControl = relay;
					const dc = relay as unknown as RTCDataChannel;
					const deliver = bindPrimary(dc);
					let heardAt = 0;
					let longestGap = 0;
					let asked = false;
					dc.onmessage = (msgEv) => {
						const now = performance.now();
						if (heardAt) longestGap = Math.max(now - heardAt, 0.9 * longestGap);
						heardAt = now;
						asked = false;
						// The host chooses the control lane by sending its first frame there.
						if (receiverPc === pc && receiverPrimaryDc !== dc) {
							acceptedPrimaryDc = true;
							receiverPrimaryDc = dc;
							saver.useRelayRoute();
							clearReceiverStallTimer();
							receiverConnectedStage = receiverConnStage = 'turn';
							receiverStageDeadlineMs = null;
							const watch = unthrottledSetInterval(() => {
								if (receiverPc !== pc || receiverPrimaryDc !== dc || receiverStage === 'completed') return unthrottledClearInterval(watch);
								// On a very slow link the frames themselves come seconds apart.
								const quiet = Math.min(RELAY_SILENCE_MS, Math.max(RELAY_QUIET_MS, 3 * longestGap));
								const silent = () => performance.now() - heardAt;
								if ((receiverStage !== 'transferring' && receiverStage !== 'reconnecting') || silent() < quiet) return;
								const leave = (delayMs?: number) => {
									unthrottledClearInterval(watch);
									handleReceiverChannelClosed(pc, delayMs);
								};
								if (silent() >= RELAY_SILENCE_MS) return leave();
								if (!asked) {
									asked = true;
									return saver.askForSign();
								}
								// After an outage TCP tries again only after up to twice its length. If the server
								// answers on a new connection, the transfer goes on there.
								if (preopenSignaling(signalingUrl()).readyState === WebSocket.OPEN) leave(0);
							}, 1_500);
							if (saver.isSuspended()) pauseReconnectWindow();
							else expectReceiverProgress(60_000, fileListLate);
							nameCheckpoint(dc);
						}
						deliver(msgEv);
					};
					const closed = dc.onclose;
					dc.onclose = (ev) => {
						closed?.call(dc, ev);
						// It ended unused at the moment of the click. The host stands at the relay with a new one.
						if (reopened || receiverPc !== pc || receiverPrimaryDc) return;
						reopened = true;
						void stand(open());
					};
					// It may have closed while its frames waited here.
					if (relay.readyState !== 'open') dc.onclose(new Event('close'));
				})
				.catch(() => {
					// The other routes do not need it.
				});
			void stand(early?.then((channel) => channel.readyState === 'open' || channel.hasFrames ? channel : open(), open) ?? open());
		}

		await pc.setRemoteDescription({ type: 'offer', sdp });
		const queued = receiverPendingIceByAttempt.get(attemptId) ?? [];
		receiverPendingIceByAttempt.delete(attemptId);
		for (const cand of queued) {
			try {
				await pc.addIceCandidate(cand);
			} catch {
				// Ignore stale ICE candidate
			}
		}

		const ans = await pc.createAnswer();
		await pc.setLocalDescription(ans);
		if (
			receiverPc === pc &&
			receiverActiveAttempt === attemptId &&
			ws.readyState === WebSocket.OPEN
		) {
			ws.send(
				JSON.stringify({
					type: 'rtc_answer',
					to_peer_id: hostPeerId,
					sdp: ans.sdp,
					attempt_id: attemptId,
					lane_id: 0
				})
			);
		}
	}

	async function copyShareUrl() {
		if (!hostData) return;
		try {
			await navigator.clipboard.writeText(hostData.shareUrl);
			showManualLink = false;
			copiedShare = true;
			setTimeout(() => (copiedShare = false), 2000);
		} catch {
			copiedShare = false;
			showManualLink = true;
		}
	}
</script>

<svelte:window on:hashchange={handleRoomLinkChange} />

<svelte:head>
	<link rel="preconnect" href={appPath('/')} />
</svelte:head>

{#if mode === 'unsupported'}
	<section class="card exec-card">
		<span class="status-pill"><span class="status-dot"></span>UNSUPPORTED</span>
		<h1 class="state-title">Unsupported Browser</h1>
		<p class="muted">
			Secure P2P File Sharing requires WebRTC DataChannel and WebAssembly support. Please use a
			modern version of Chrome, Firefox, Edge, or Safari.
		</p>
		<a href={appPath('/')} class="btn btn-sm">Back to iced.cloud</a>
	</section>
{:else if mode === 'frozen'}
	<section class="card exec-card">
		<span class="status-pill warning"><span class="status-dot"></span>FROZEN</span>
		<h1 class="state-title" style="color:var(--warning)">{t('room.frozenTitle')}</h1>
		<p class="muted">{t('room.frozenMessage')}</p>
		<a href={appPath('/')} class="btn btn-sm">Return to iced.cloud</a>
	</section>
{:else if mode === 'closed'}
	<section class="card exec-card">
		<span class="status-pill"><span class="status-dot"></span>CLOSED</span>
		<h1 class="state-title">Room Unavailable</h1>
		<p class="muted">{errorMsg || noticeMsg || 'This file room has expired or been closed.'}</p>
		<a href={appPath('/')} class="btn btn-primary btn-sm">Create a new room</a>
	</section>
{:else if mode === 'host_resume' && resumeHostMeta}
	<section class="card exec-card">
		<span class="status-pill accent mono-id"><span class="status-dot"></span>HOST · #{resumeHostMeta.roomId}</span>
		<h1 class="state-title">Resume Hosting Room</h1>
		<p class="muted">
			The page was reloaded, so the browser cleared your in-memory files and PIN. Re-select your
			files and re-enter the PIN to resume hosting <span class="mono-id">#{resumeHostMeta.roomId}</span>
			without changing the room link. Use the same PIN as before: receivers who already have it
			cannot join with a different one.
		</p>
		{#if errorMsg}<div class="alert alert-error" role="alert">{errorMsg}</div>{/if}
		<form class="stack" on:submit|preventDefault={resumeAsHost}>
			<button type="button" class="btn" on:click={() => resumeFileInput?.click()}>
				{resumeFiles.length > 0
					? `✓ ${resumeFiles.length} file(s) selected`
					: 'Select files to share'}
			</button>
			<input
				bind:this={resumeFileInput}
				type="file"
				multiple
				hidden
				on:change={(e) => {
					const inp = e.currentTarget as HTMLInputElement;
					if (inp.files) resumeFiles = collectFileList(inp.files);
				}}
			/>
			<label class="sr-only-field">
				<span class="field-lbl">Room PIN or password</span>
				<input
					type="password"
					class="field-input mono-id"
					bind:value={resumePin}
					placeholder="Re-enter room PIN or password"
					autocomplete="off"
					required
				/>
			</label>
			{#if resumeTurnUrls.length > 0}
				<p class="muted">
					This room used your own TURN server
					<span class="mono-id">{resumeTurnUrls.join(', ')}</span>. Its login was not stored. Enter it
					again, or leave it empty to continue without this server.
				</p>
				<input
					type="text"
					class="field-input"
					bind:value={resumeTurnUser}
					placeholder="TURN username"
					aria-label="Room TURN username"
					autocomplete="off"
				/>
				<input
					type="password"
					class="field-input"
					bind:value={resumeTurnPassword}
					placeholder="TURN credential"
					aria-label="Room TURN credential"
					autocomplete="off"
				/>
			{/if}
			<button type="submit" class="btn btn-primary">Resume Host Room</button>
		</form>
	</section>
{:else if mode === 'host' && hostData}
	<section class="page-shell">
		<header class="page-head">
			<div class="page-identity">
				<div class="page-title-row">
					<span class="status-pill" class:active={!hostExplicitlyClosed}>
						<span class="status-dot"></span>
						{hostExplicitlyClosed ? 'HOST · ENDED' : 'HOST · LIVE'}
					</span>
					<h1 class="page-title">File Room <span class="mono-id">#{hostData.roomId}</span></h1>
				</div>
				<p class="page-sub">
					<span>{hostData.files.length} file{hostData.files.length === 1 ? '' : 's'} ready</span>
					<span class="sub-sep">·</span>
					<span>Zero server storage</span>
					<span class="sub-sep">·</span>
					<span>ML-KEM-768 + X25519</span>
				</p>
			</div>
			{#if !hostExplicitlyClosed}
				<div class="page-actions">
					<button type="button" class="btn md-btn-tonal btn-sm" on:click={copyShareUrl}>
						<MaterialIcons name={copiedShare ? 'check' : 'copy'} size={15} />
						<span>{copiedShare ? 'Copied' : 'Copy Link'}</span>
					</button>
					<button type="button" class="btn md-btn-tonal btn-sm" on:click={() => (qrOpen = true)}>
						<MaterialIcons name="qr" size={15} />
						<span>QR</span>
					</button>
					<button type="button" class="btn btn-sm" on:click={rotateInvitation}>
						<MaterialIcons name="key" size={15} />
						<span>Rotate</span>
					</button>
					<button type="button" class="btn btn-danger btn-sm" on:click={closeRoom}>
						<MaterialIcons name="delete" size={15} />
						<span>Close</span>
					</button>
				</div>
			{/if}
		</header>

		{#if showManualLink && !hostExplicitlyClosed}
			<div class="alert alert-error" role="alert">
				Clipboard access denied. Copy this room link manually.
				<code class="mono-id share-inline">{hostData.shareUrl}</code>
			</div>
		{/if}

		<QrModal
			open={qrOpen}
			url={hostData.shareUrl}
			title={`File Room #${hostData.roomId}`}
			subtitle="Scan to join room (PIN/password still required)"
			filename={`iced-room-${hostData.roomId}.svg`}
			onClose={() => (qrOpen = false)}
		/>

		{#if frozenBanner}
			<div class="alert alert-warning" role="alert">
				<div>
					<strong>{frozenBanner.title}</strong>
					<p>{frozenBanner.message}</p>
					<div class="row" style="margin-top:0.55rem">
						<button type="button" class="btn btn-primary btn-sm" on:click={unlockRoom}>Unlock room</button>
						<button type="button" class="btn btn-sm" on:click={rotateInvitation}>Rotate</button>
						<button type="button" class="btn btn-danger btn-sm" on:click={closeRoom}>Close</button>
					</div>
				</div>
			</div>
		{/if}

		{#if errorMsg}<div class="alert alert-error" role="alert">{errorMsg}</div>{/if}
		{#if noticeMsg}<div class="alert alert-success" role="status">{noticeMsg}</div>{/if}

		<article class="exec-card block">
			<div class="card-head">
				<h2 class="card-title">Connected &amp; Waiting Peers</h2>
				<span class="muted-tag">{peers.length} {peers.length === 1 ? 'peer' : 'peers'}</span>
			</div>
			<p class="muted">
				No peer sees your filenames or receives data until PAKE + Post-Quantum authentication
				succeeds and you explicitly click <strong>Send</strong>. Verify the Short Authentication
				String (SAS) out-of-band for sensitive files.
			</p>

			{#if CAN_CHOOSE_BACKEND && !hostExplicitlyClosed}
				<p class="muted">
					The invitation link opens the page of the server that manages this room. A receiver who
					should not have to trust that server can open <code class="mono-id">/f#{hostData.roomId}</code>
					in their own copy of this client, connected to the same backend.
				</p>
			{/if}

			{#if peers.length === 0}
				<div class="empty-peers">
					<p class="muted">
						Waiting for receiver to open <code class="mono-id share-inline">{hostData.shareUrl}</code>
					</p>
				</div>
			{:else}
				<div class="peer-list">
					{#each peers as peer (peer.peerId)}
						<div class="peer-row">
							<div class="peer-top">
								<div class="peer-meta-name">
									<strong>{peer.peerName}</strong>
									<span class="muted"> · {peer.browserFamily} · {peer.osLabel}</span>
								</div>
								<div class="row">
									<span class="badge">{peer.stage.replaceAll('_', ' ')}</span>
									{#if peer.sasCode}
										<span class="badge badge-pq mono-id">SAS: {peer.sasCode}</span>
									{/if}
								</div>
							</div>

							{#if peer.stage === 'awaiting_host_approval'}
								<div class="row">
									<button
										type="button"
										class="btn btn-primary btn-sm"
										on:click={() => approveAndSendToPeer(peer.peerId)}
									>
										Send files to {peer.peerName}
									</button>
									<button
										type="button"
										class="btn btn-danger btn-sm"
										on:click={() => rejectPeer(peer.peerId)}
									>
										Reject
									</button>
								</div>
							{/if}

							{#if peer.stage === 'approved' && (peer.connStage || peer.failedStages.length > 0 || peer.connectedStage)}
								<ConnectionStageTracker
									currentStage={peer.connStage}
									failedStages={peer.failedStages}
									connectedStage={peer.connectedStage}
									stageDeadlineMs={peer.stageDeadlineMs}
									turnEnabled={hostData.fallbackEnabled}
								/>
							{/if}

							{#if peer.connError}
								<div class="alert alert-error">{peer.connError}</div>
							{/if}

							{#if peer.iceDiag}
								<details class="ice-diag-details">
									<summary class="muted" style="font-size:0.74rem;cursor:pointer">
										Connection diagnostics (host {peer.iceDiag.localHost}/{peer.iceDiag.remoteHost} · mDNS {peer.iceDiag.localMdns}/{peer.iceDiag.remoteMdns} · relay {peer.iceDiag.localRelay}/{peer.iceDiag.remoteRelay})
									</summary>
									<pre class="diag-pre mono-id">{formatHostDiagReport(peer)}</pre>
									<button
										type="button"
										class="btn btn-sm"
										style="margin-top:0.35rem;font-size:0.72rem;padding:0.2rem 0.55rem"
										on:click={() => copyDiagText(`host_${peer.peerId}`, formatHostDiagReport(peer))}
									>
										{copiedDiagKey === `host_${peer.peerId}` ? 'Copied diagnostics' : 'Copy diagnostics'}
									</button>
									{#if failedDiagKey === `host_${peer.peerId}`}
										<p role="alert">Clipboard access denied. Select and copy the diagnostics above manually.</p>
									{/if}
								</details>
							{/if}

							{#if peer.telemetry}
								<div class="telemetry">
									<div class="row" style="justify-content:space-between">
										<span class="badge badge-pq">Post-Quantum Protected (ML-KEM-768 + X25519)</span>
										<div class="row" style="gap:0.4rem">
											{#if peer.telemetry.state === 'transferring' && wakeLockState === 'active'}
												<span class="muted-tag">Screen awake</span>
											{/if}
											<span class="muted-tag">{formatRouteBadge(peer.telemetry)}</span>
										</div>
									</div>
									{#if peer.telemetry.state === 'transferring' && peer.telemetry.transportDetail === 'TURN TCP/TLS'}
										<p class="muted" style="font-size:0.76rem;margin:0">
											Using TCP/TLS relay (UDP blocked or timed out) — speed may fluctuate on lossy links.
										</p>
									{/if}
									<div
										class="md-progress"
										role="progressbar"
										aria-label={`Transfer to ${peer.peerName}`}
										aria-valuemin={0}
										aria-valuemax={100}
										aria-valuenow={Math.round(peer.telemetry.progressPercent)}
									>
										<div
											class="md-progress-bar"
											style={`width:${peer.telemetry.progressPercent}%`}
										></div>
									</div>
									<div class="meta-grid">
										<strong>{peer.telemetry.progressPercent.toFixed(1)}%</strong>
										<span
											>{formatBytes(peer.telemetry.transferredBytes)} / {formatBytes(
												peer.telemetry.totalBytes
											)}</span
										>
										<span>{formatBytes(peer.telemetry.currentSpeedBps)}/s</span>
										<span>ETA {formatDuration(peer.telemetry.etaSeconds)}</span>
										<span>Files {peer.telemetry.filesCompleted}/{peer.telemetry.totalFiles}</span>
									</div>
									{#if peer.telemetry.state === 'transferring' || peer.telemetry.state === 'paused'}
										<div class="row">
											<button
												type="button"
												class="btn btn-sm"
												on:click={() => setHostPaused(peer.peerId, peer.telemetry?.state !== 'paused')}
											>
												{peer.telemetry.state === 'paused' ? 'Resume' : 'Pause'}
											</button>
											<button
												type="button"
												class="btn btn-danger btn-sm"
												on:click={() => rejectPeer(peer.peerId)}
											>
												Cancel &amp; Disconnect
											</button>
										</div>
									{/if}
								</div>
							{/if}

							{#if peer.mayReturn}
								<div class="row">
									<span class="muted">The connection broke. This receiver can continue for 10 minutes without asking again.</span>
									<button type="button" class="btn btn-danger btn-sm" on:click={() => rejectPeer(peer.peerId)}>
										End Transfer
									</button>
								</div>
							{/if}
						</div>
					{/each}
				</div>
			{/if}
		</article>
	</section>
{:else if mode === 'receiver'}
	<section class="card exec-card">
		<div class="receiver-badges">
			<span class="status-pill accent mono-id"><span class="status-dot"></span>ROOM #{roomId}</span>
			{#if receiverPeerName && receiverStage !== 'enter_pin'}
				<span class="badge badge-device">
					<MaterialIcons name="devices" size={14} />
					<span>You: <strong>{receiverPeerName}</strong></span>
				</span>
			{/if}
		</div>
		<h1 class="state-title">Join Encrypted File Room</h1>

		{#if frozenBanner}
			<div class="alert alert-warning">
				<strong>{frozenBanner.title}</strong> — {frozenBanner.message}
			</div>
		{/if}
		{#if errorMsg}<div class="alert alert-error" role="alert">{errorMsg}</div>{/if}
		{#if noticeMsg}<div class="alert alert-success" role="status">{noticeMsg}</div>{/if}

		{#if receiverStage === 'enter_pin'}
			<p class="muted">
				Enter the room PIN or password provided by the sender. Your credential is verified
				peer-to-peer via SPAKE2 and is never sent to the server.
			</p>
			<form class="stack" on:submit|preventDefault={() => joinRoomAsReceiver(false)}>
				<label class="sr-only-field">
					<span class="field-lbl">Room PIN or password</span>
					<input
						type="password"
						class="field-input mono-id"
						bind:value={receiverPin}
						on:focus={() => preopenSignaling(signalingUrl())}
						on:input={() => preopenSignaling(signalingUrl())}
						placeholder="Enter PIN or password"
						autocomplete="off"
						required
					/>
				</label>
				{#if supportsDirectoryPicker}
					<button type="button" class="btn btn-sm" on:click={pickStreamingFolder}>
						{receiverDirHandle
							? `✓ Save folder: ${receiverDirHandle.name || 'selected'}`
							: 'Choose save folder (required)'}
					</button>
				{/if}
				<button type="submit" class="btn btn-primary">
					{supportsDirectoryPicker && !receiverDirHandle
						? 'Choose Save Folder & Connect'
						: 'Authenticate & Request Access'}
				</button>
			</form>
		{:else if receiverStage === 'authenticating'}
			<p class="muted">Performing PAKE + Hybrid ML-KEM-768 / X25519 key establishment...</p>
		{:else if receiverStage === 'awaiting_approval'}
			<span class="badge badge-pq mono-id">Session SAS: {receiverSas}</span>
			<p class="muted">
				Authenticated! Ask the Host to approve your device and verify the SAS code.
			</p>
		{:else if receiverStage === 'connected'}
			<span class="badge badge-pq mono-id">Session SAS: {receiverSas}</span>
			<ConnectionStageTracker
				currentStage={receiverConnStage}
				failedStages={receiverFailedStages}
				connectedStage={receiverConnectedStage}
				stageDeadlineMs={receiverStageDeadlineMs}
				turnEnabled={receiverTurnAvailable || receiverRelayAllowed}
			/>
			<p class="muted">
				{#if receiverConnStage === 'lan'}
					Trying Direct (LAN) local connection...
				{:else if receiverConnStage === 'p2p'}
					Direct (LAN) unavailable — trying Direct P2P via STUN...
				{:else if receiverConnStage === 'turn'}
					Direct P2P unavailable — connecting via encrypted STUN/TURN relay...
				{:else}
					Approved by Host. Negotiating encrypted WebRTC DataChannel...
				{/if}
			</p>
		{:else if receiverStage === 'reconnecting'}
			<div class="alert alert-warning" role="status">
				{#if receiverGraceLeftMs !== null && receiverGraceTimer}
					<strong>Connected again</strong> — the host is checking the part you already have. This takes a while for a
					large file. Then the transfer resumes
				{:else}
					<strong>Connection interrupted</strong> — waiting for screen/network to re-authenticate with fresh post-quantum keys and resume
				{/if}
				{#if receiverResumeCheckpoint}
					from {formatBytes(receiverResumeCheckpoint.transferredBytes)} / {formatBytes(
						receiverResumeCheckpoint.totalBytes
					)}
				{/if}
				...
			</div>
			{#if receiverProofSent}
				<span class="badge badge-pq mono-id">Session SAS: {receiverSas}</span>
				<p class="muted">If the Host has to approve your device again, compare this SAS code first.</p>
			{/if}
			{#if receiverConnStage}
				<ConnectionStageTracker
					currentStage={receiverConnStage}
					failedStages={receiverFailedStages}
					connectedStage={receiverConnectedStage}
					stageDeadlineMs={receiverStageDeadlineMs}
					turnEnabled={receiverTurnAvailable || receiverRelayAllowed}
				/>
			{/if}
			<div class="row" style="justify-content:center">
				<button type="button" class="btn btn-primary btn-sm" on:click={() => void retryReceiverReconnect(0)}>
					Retry now
				</button>
				<button type="button" class="btn btn-danger btn-sm" on:click={() => void cancelReceiverTransfer()}>
					Cancel &amp; discard partial file
				</button>
			</div>
		{:else if (receiverStage === 'transferring' || receiverStage === 'completed') && receiverTelemetry}
			<ConnectionStageTracker
				currentStage={receiverConnStage}
				failedStages={receiverFailedStages}
				connectedStage={receiverConnectedStage}
				stageDeadlineMs={receiverStageDeadlineMs}
				turnEnabled={receiverTurnAvailable || receiverRelayAllowed}
			/>
			<div class="row" style="justify-content:center">
				<span class="badge badge-pq">Post-Quantum Protected</span>
				{#if receiverStage === 'transferring' && wakeLockState === 'active'}
					<span class="muted-tag">Screen awake</span>
				{/if}
				<span class="muted-tag">{formatRouteBadge(receiverTelemetry)}</span>
			</div>
			{#if receiverStage === 'transferring' && receiverTelemetry.transportDetail === 'TURN TCP/TLS'}
				<p class="muted" style="font-size:0.76rem">
					Using TCP/TLS relay (UDP blocked or timed out) — speed may fluctuate on lossy links.
				</p>
			{/if}
			{#if receiverStage === 'transferring' && (wakeLockState === 'denied' || wakeLockState === 'unsupported')}
				<p class="muted" style="font-size:0.78rem">
					Keep this screen awake until the transfer finishes (auto-resume is active if interrupted).
				</p>
			{/if}
			<div
				class="md-progress"
				role="progressbar"
				aria-label="Incoming file transfer"
				aria-valuemin={0}
				aria-valuemax={100}
				aria-valuenow={Math.round(receiverTelemetry.progressPercent)}
			>
				<div
					class="md-progress-bar"
					style={`width:${receiverTelemetry.progressPercent}%`}
				></div>
			</div>
			<div class="meta-grid">
				<strong>{receiverTelemetry.progressPercent.toFixed(1)}%</strong>
				<span
					>{formatBytes(receiverTelemetry.transferredBytes)} / {formatBytes(
						receiverTelemetry.totalBytes
					)}</span
				>
				{#if receiverTelemetry.state === 'transferring'}
					<span>{formatBytes(receiverTelemetry.currentSpeedBps)}/s</span>
					<span>ETA {formatDuration(receiverTelemetry.etaSeconds)}</span>
				{/if}
				<span>Avg {formatBytes(receiverTelemetry.averageSpeedBps)}/s</span>
				<span>Files {receiverTelemetry.filesCompleted}/{receiverTelemetry.totalFiles}</span>
			</div>
			{#if receiverManifest}
				<p class="muted file-cur">Current: {receiverTelemetry.currentFileName || 'Completed'}</p>
			{/if}
			{#if receiverRenamed.length > 0}
				<p class="muted" style="font-size:0.78rem;overflow-wrap:anywhere">
					{receiverRenamed.length === 1 ? '1 file has' : `${receiverRenamed.length} files have`} another name in your
					folder, because the original one was taken, too long or refused by the browser. "{receiverRenamed[0].original}" is
					saved as "{receiverRenamed[0].saved}".
				</p>
			{/if}
			{#if receiverStage === 'completed' && !receiverDirHandle}
				<p class="muted" style="font-size:0.78rem">
					Check your browser's download folder. If a file is missing there, the browser blocked or cancelled
					its download: allow downloads for this page and ask the sender to send it again.
				</p>
			{/if}
			{#if receiverTelemetry.diagDetail || receiverIceDiag}
				<details class="ice-diag-details" style="width:100%;text-align:left">
					<summary class="muted" style="font-size:0.74rem;cursor:pointer">
						Transfer flow diagnostics{receiverIceDiag ? ` (relay ${receiverIceDiag.localRelay}/${receiverIceDiag.remoteRelay})` : ''}
					</summary>
					<pre class="diag-pre mono-id">{formatReceiverDiagReport(receiverStage, receiverTelemetry, receiverIceDiag, wakeLockState)}</pre>
					<button
						type="button"
						class="btn btn-sm"
						style="margin-top:0.35rem;font-size:0.72rem;padding:0.2rem 0.55rem"
						on:click={() => copyDiagText('rx_diag', formatReceiverDiagReport(receiverStage, receiverTelemetry, receiverIceDiag, wakeLockState))}
					>
						{copiedDiagKey === 'rx_diag' ? 'Copied diagnostics' : 'Copy diagnostics'}
					</button>
					{#if failedDiagKey === 'rx_diag'}
						<p role="alert">Clipboard access denied. Select and copy the diagnostics above manually.</p>
					{/if}
				</details>
			{/if}
			<p class="muted" style="font-size:0.76rem">
				Security reminder: Because transfers are end-to-end encrypted, iced.cloud cannot scan
				received files for malware. Only accept files from trusted senders.
			</p>
		{:else if receiverStage === 'rejected'}
			<p class="muted">Connection was declined by the Host.</p>
			<a href={appPath('/')} class="btn btn-sm">Return home</a>
		{/if}
	</section>
{/if}

<style>
	.card {
		max-width: 500px;
		width: 100%;
		padding: 1.65rem 1.75rem;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.9rem;
		text-align: center;
	}
	.diag-pre {
		margin: 0.35rem 0 0;
		padding: 0.45rem 0.55rem;
		font-size: 0.68rem;
		line-height: 1.4;
		white-space: pre-wrap;
		word-break: break-word;
		border-radius: 6px;
		background: var(--surface-subtle, rgba(127, 149, 167, 0.08));
		color: var(--text-muted);
		text-align: left;
	}
	.card > .stack,
	.card > .alert,
	.card > .md-progress,
	.card > .meta-grid {
		width: 100%;
	}
	.state-title {
		font-size: 1.24rem;
		font-weight: 600;
		letter-spacing: -0.02em;
		color: var(--md-on-surface);
	}
	.block {
		padding: 1.45rem 1.65rem;
		display: flex;
		flex-direction: column;
		gap: 0.95rem;
	}
	.empty-peers {
		padding: 1.25rem 0.25rem 0.5rem;
		border-top: 1px solid var(--md-outline-variant);
	}
	.share-inline {
		color: var(--md-primary-bright);
		font-size: 0.84rem;
	}
	.peer-list {
		display: flex;
		flex-direction: column;
		border-top: 1px solid var(--md-outline-variant);
	}
	.peer-row {
		padding: 1rem 0.25rem;
		border-bottom: 1px solid var(--md-outline-variant);
		display: flex;
		flex-direction: column;
		gap: 0.7rem;
	}
	.peer-row:last-child {
		border-bottom: none;
		padding-bottom: 0.25rem;
	}
	.peer-top {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.75rem;
		flex-wrap: wrap;
	}
	.peer-meta-name {
		font-size: 0.92rem;
	}
	.telemetry {
		display: flex;
		flex-direction: column;
		gap: 0.55rem;
	}
	.meta-grid {
		display: flex;
		justify-content: space-between;
		gap: 0.7rem;
		flex-wrap: wrap;
		font-size: 0.8rem;
		color: var(--md-on-surface-variant);
		font-variant-numeric: tabular-nums;
	}
	.meta-grid strong {
		color: var(--md-on-surface);
	}
	.stack {
		display: flex;
		flex-direction: column;
		gap: 0.7rem;
	}
	.row {
		display: flex;
		gap: 0.5rem;
		flex-wrap: wrap;
		align-items: center;
	}
	.muted {
		color: var(--md-on-surface-variant);
		font-size: 0.84rem;
		line-height: 1.5;
	}
	.file-cur {
		overflow-wrap: anywhere;
	}
	.sr-only-field {
		display: flex;
		flex-direction: column;
		text-align: left;
		gap: 0.28rem;
		width: 100%;
	}
	.field-lbl {
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
	}
	.receiver-badges {
		display: flex;
		align-items: center;
		justify-content: center;
		gap: 0.45rem;
		flex-wrap: wrap;
	}
	.badge-device {
		border-color: rgba(121, 184, 215, 0.32);
		background: var(--md-primary-container);
		color: var(--md-on-primary-container);
	}
</style>
