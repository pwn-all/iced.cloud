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
		openReceiptChannel,
		openReceipts,
		type Receipts,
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
		closePreconnectedRelay, deriveDirectLane, preconnectRelay, RelayLanes, relayStartBytes, relaySuitsRoute, relayUrl
	} from '@lib/webrtc/relayLane';
	import { StreamReceiver, StreamSender } from '@lib/webrtc/relayStream';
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
	/** After the offer. A distant receiver needs about a second to pair at the relay. */
	const RELAY_GRACE_MS = 2_000;
	/** The same after an outage of the host: both pages have to dial from the start. */
	const RELAY_RETURN_MS = 10_000;
	/** So long after the answer a relay that is ready takes over from an ICE that found nothing:
	 * a small transfer, one up to 64 MiB, and a larger one, which would stay on the server to its end. */
	const NEARBY_ICE_MS = 350;
	const ICE_DEADLINE_MS = 1_200;
	const LARGE_ICE_DEADLINE_MS = 4_500;
	const LARGE_BYTES = 64 * 1024 * 1024;
	/** Nothing from the host for so long beyond the time it announced: the connections are dead. */
	const RELAY_SILENCE_MS = 4_000;
	/** For so long both pages dial the relay again after an outage. */
	const RELAY_GIVE_UP_MS = 600_000;
	/** The server keeps a room for this long without its host. */
	const HOST_ABSENCE_MS = 120_000;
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
	/** A receiver's lanes at the relay, and the stream that runs over them if the relay is chosen. */
	interface HostRelay {
		lanes: RelayLanes;
		stream: StreamSender;
	}
	const hostRelays = new Map<string, HostRelay>();
	const hostLaneScaleTimers = new Map<string, UnthrottledTimerHandle>();
	const hostLaneDrainTimers = new Map<string, Map<number, ReturnType<typeof setTimeout>>>();
	const hostIceDiags = new Map<string, IceDiagSummary>();
	let hostIceRenewal: Promise<RTCIceServer[] | null> | null = null;
	const pendingHostAuth = new Set<string>();
	const hostStageTimers = new Map<string, UnthrottledTimerHandle>();
	/** Outcomes and approvals that nobody has confirmed yet. */
	const confirmTimers = new Map<string, UnthrottledTimerHandle>();
	const hostSenders = new Map<string, HostFileSender>();
	const hostAttemptSeq = new Map<string, number>();
	const routeTimers = new Map<string, UnthrottledTimerHandle[]>();
	function clearRouteTimers(peerId: string) {
		routeTimers.get(peerId)?.forEach(unthrottledClearTimeout);
		routeTimers.delete(peerId);
	}
	const emptyRemoteTimers = new Map<string, ReturnType<typeof setTimeout>>();
	function clearEmptyRemoteTimer(peerId: string) {
		clearTimeout(emptyRemoteTimers.get(peerId));
		emptyRemoteTimers.delete(peerId);
	}
	const hostActiveAttempt = new Map<string, number>();
	const hostPeerQueues = new Map<string, Promise<void>>();
	const RESUME_TICKET_TTL_MS = 600_000; // A resume ticket lasts 10 minutes from the end of its connection
	const RECEIVER_RECONNECT_GRACE_MS = RESUME_TICKET_TTL_MS;
	type HostResumeTicket = { ticket: string; peerId: string; expiresAt: number; paused: boolean; timer?: ReturnType<typeof setTimeout> };
	const hostResumeTickets = new Map<string, HostResumeTicket>();
	const hostPeerResumeExpected = new Map<string, HostResumeTicket>();
	// Receivers that hold a checkpoint this page cannot verify, for example after a reload.
	const hostPeerResumeUnknown = new Set<string>();
	/** After a reconnect a new receiver's first message can overtake the list of receivers. */
	const hellosBeforeJoin = new Map<string, Record<string, unknown>>();
	/** Receivers that lost the server during their transfer. They get no offers any more. */
	const hostPeerUnreachable = new Set<string>();
	// A tab that was hidden for five minutes runs its own timers once a minute, and the server
	// closes a room two minutes after its host.
	let hostPingTimer: UnthrottledTimerHandle | null = null;
	let hostReconnectTimer: UnthrottledTimerHandle | null = null;
	let hostReconnectAttempts = 0;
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
	let receiverManifest: FileManifest | null = null;
	let receiverRenamed: Array<{ original: string; saved: string }> = [];
	let receiverTelemetry: TransferTelemetry | null = null;
	let receiverWs: WebSocket | null = null;
	let receiverPingTimer: UnthrottledTimerHandle | null = null;
	let receiverPc: RTCPeerConnection | null = null;
	let receiverReceipts: Receipts | null = null;
	let receiverPrimaryDc: RTCDataChannel | null = null;
	let receiverRelay: {
		lanes: RelayLanes;
		stream: StreamReceiver;
		watch?: UnthrottledTimerHandle;
		goodbye?: UnthrottledTimerHandle;
	} | null = null;
	let receiverActiveAttempt: number | null = null;
	const receiverPendingIceByAttempt = new Map<number, RTCIceCandidateInit[]>();
	// Receiver secondary parallel PQ lanes (laneId >= 1)
	const receiverLanePcs = new Map<number, RTCPeerConnection>();
	const receiverLaneSessions = new Map<number, AsyncTransferSession>();
	const receiverLanePendingIce = new Map<number, { incarnation: number; candidate: RTCIceCandidateInit }[]>();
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
	let receiverJoin: AbortController | null = null;
	/** Asked for as soon as the PIN is long enough. A distant receiver saves a round trip. */
	let earlyAdmission: { answer: ReturnType<typeof askAdmission>; at: number } | null = null;
	/** The server forgets an unused admission after two minutes. */
	const ADMISSION_MAX_AGE_MS = 100_000;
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
			}
			// Only load static assets. The worker loader shares an in-flight
			// promise and clears it on failure so submit can retry.
			void loadAsyncCryptoEngine().catch(() => {});
		}
	});

	/** Opening another room link in this tab changes only the fragment, so the browser does not reload. */
	function handleRoomLinkChange() {
		if (parseRoomFragment(window.location.hash) === roomId) return;
		const inUse = mode === 'host'
			? !hostExplicitlyClosed || peers.some((p) => hostTransferRunning(p.peerId))
			: mode === 'receiver' && (receiverStage === 'transferring' || receiverStage === 'reconnecting');
		if (!inUse) {
			cleanupAll();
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

	function clearPeerTimer(timers: Map<string, UnthrottledTimerHandle>, peerId: string) {
		unthrottledClearTimeout(timers.get(peerId));
		timers.delete(peerId);
	}
	const clearHostStageTimer = (peerId: string) => clearPeerTimer(hostStageTimers, peerId);

	function confirmWithin(peerId: string, ms: number, late: () => void) {
		clearPeerTimer(confirmTimers, peerId);
		confirmTimers.set(peerId, unthrottledSetTimeout(late, ms));
	}

	function clearHostPingTimer() {
		unthrottledClearInterval(hostPingTimer);
		hostPingTimer = null;
	}

	function clearHostReconnectTimer() {
		unthrottledClearTimeout(hostReconnectTimer);
		hostReconnectTimer = null;
	}

	function clearReceiverPingTimer() {
		unthrottledClearInterval(receiverPingTimer);
		receiverPingTimer = null;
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
		// Once selected, the stream watches the host's heartbeats even during a pause.
		if (receiverRelay?.stream.started) return;
		clearReceiverProgressTimer();
		receiverProgressTimer = setTimeout(() => {
			receiverProgressTimer = null;
			if (receiverStage === 'reconnecting') void retryReceiverReconnect();
			else endReceiverAttempt(message);
		}, ms);
	}

	const LOST_BEFORE_APPROVAL = 'Signaling disconnected before host approval. Please retry.';
	/** When this device last got its network back. */
	let onlineSince = -Infinity;
	function handleWakeOrOnline(ev: Event) {
		if (ev.type === 'online') onlineSince = performance.now();
		if (hostReconnectTimer && hostData && navigator.onLine !== false) {
			clearHostReconnectTimer();
			void startHostSignaling(hostData);
		}
		for (const ws of [hostWs, receiverWs]) {
			if (ws?.readyState !== WebSocket.OPEN || document.visibilityState !== 'visible' || navigator.onLine === false) continue;
			// The connection can have died with the old network. Do not wait for two regular pings.
			let heard = false;
			ws.addEventListener('message', () => (heard = true), { once: true });
			ws.send(JSON.stringify({ type: 'ping' }));
			setTimeout(() => {
				// Offline again: the next `online` asks anew.
				if (!heard && ws.readyState === WebSocket.OPEN && navigator.onLine !== false) closeStalledSocket(ws);
			}, 5_000);
		}
		if (mode === 'receiver') attemptReceiverReconnect();
		if (ev.type === 'online' && receiverStage === 'awaiting_approval' && receiverWs?.readyState === WebSocket.CLOSED) {
			expectReceiverProgress(RELAY_RETURN_MS, LOST_BEFORE_APPROVAL);
		}
		if (navigator.onLine === false || (ev.type === 'visibilitychange' && document.visibilityState === 'hidden')) return;
		// Lanes that are down dial at once, and those that have gone silent start anew.
		for (const relay of [...hostRelays.values(), receiverRelay]) {
			if (relay && (relay.lanes.outageMs > (ev.type === 'online' ? 0 : 3_000) || (ev.type === 'online' && !relay.stream.started) ||
				(relay.stream.started && relay.stream.silence() > 1_000))) relay.lanes.redial();
		}
	}

	function expireHostTicket(entry: HostResumeTicket) {
		if (entry.expiresAt !== Infinity || !hostResumeTickets.has(entry.ticket)) return;
		entry.expiresAt = Date.now() + RESUME_TICKET_TTL_MS;
		entry.timer = setTimeout(pruneExpiredResumeTickets, RESUME_TICKET_TTL_MS);
	}

	function pruneExpiredResumeTickets() {
		const now = Date.now();
		for (const [key, entry] of hostResumeTickets.entries()) {
			if (entry.expiresAt <= now) {
				clearTimeout(entry.timer);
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
				clearTimeout(entry.timer);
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
		clearRouteTimers(peerId);
		hostActiveAttempt.delete(peerId);
		hostIceDiags.delete(peerId);
		hostSenders.delete(peerId);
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

	function closeHostRelay(peerId: string, cancel = false) {
		const relay = hostRelays.get(peerId);
		if (!relay) return;
		hostRelays.delete(peerId);
		relay.lanes.close();
		if (cancel) relay.stream.cancel();
		else relay.stream.close();
	}

	/** `cancel`: the receiver must not keep what it has. Otherwise it may come back. */
	function cleanupPeer(peerId: string, cancel = false) {
		closeHostRelay(peerId, cancel);
		pendingHostAuth.delete(peerId);
		clearPeerTimer(confirmTimers, peerId);
		hostSenders.get(peerId)?.cancel();
		closeHostPc(peerId);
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

	function closeReceiverRelay() {
		if (!receiverRelay) return;
		unthrottledClearInterval(receiverRelay.watch);
		unthrottledClearTimeout(receiverRelay.goodbye);
		receiverRelay.lanes.close();
		receiverRelay.stream.close();
		receiverRelay = null;
	}

	/** With an attempt to preserve, the lanes at the relay stay, too: the host has yet to choose. */
	function closeReceiverPc(preserveAttemptId?: number, preserveSaver = false) {
		if (preserveAttemptId === undefined) closeReceiverRelay();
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
		closePreconnectedRelay();
		receiverJoin?.abort();
		hostExplicitlyClosed = true;
		clearHostPingTimer();
		clearHostReconnectTimer();
		clearReceiverPingTimer();
		clearReceiverReconnectTimers();
		for (const entry of hostResumeTickets.values()) clearTimeout(entry.timer);
		hostResumeTickets.clear();
		hostPeerResumeExpected.clear();
		receiverResumeTicket = null;
		receiverResumeCheckpoint = null;
		receiverWs?.close();
		receiverWs = null;
		if (receiverStage !== 'completed') receiverRelay?.stream.cancel();
		closeReceiverPc();
		for (const peerId of Array.from(
			new Set([...hostPcs.keys(), ...hostSenders.keys(), ...hostSessions.keys(), ...hostHandshakes.keys()])
		)) {
			cleanupPeer(peerId, true);
		}
		hostWs?.close();
		hostWs = null;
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
		return unthrottledSetInterval(() => {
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
			// After a network change the prepared lanes are dead, too, but nobody would notice.
			for (const relay of hostRelays.values()) if (!relay.stream.started) relay.lanes.redial();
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
		hostReconnectTimer = unthrottledSetTimeout(() => {
			hostReconnectTimer = null;
			if (hostData) void startHostSignaling(hostData);
		}, Math.min(15_000, 1500 * hostReconnectAttempts));
	}

	/** The server ended the room or gave it to another tab. Direct transfers run without it. */
	function handleHostRoomEnded(reason: string, roomExists = false) {
		hostExplicitlyClosed = true;
		clearHostReconnectTimer();
		// A reload must not offer to resume a room that is gone.
		if (!roomExists) {
			clearPendingHostRoom(roomId);
			// The server ends all pairs with the room.
			for (const peerId of hostRelays.keys()) {
				revokeHostTicketsForPeer(peerId);
				closeHostRelay(peerId);
				updatePeer(peerId, { telemetry: null, connError: null });
			}
		}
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
		return state !== 'completed' && state !== 'cancelled' && (!!hostRelays.get(peerId)?.stream.started ||
			hostDcs.get(peerId)?.readyState === 'open' || !!hostSenders.get(peerId)?.controlQueue?.pending());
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
				const hello = hellosBeforeJoin.get(pid);
				hellosBeforeJoin.delete(pid);
				if (hello) await handleHostServerSignal(hello);
				break;
			}
			case 'peer_approved': {
				confirmApproval(String(msg.peer_id));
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
				const joined = peers.find((p) => p.peerId === fromPeer);
				if (!joined) hellosBeforeJoin.set(fromPeer, msg);
				// One handshake per admission. Another one could swap the receiver
				// after the user has compared the code.
				if (joined?.stage !== 'authenticating') return;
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
				if (hostData.hostedRelay === true) preconnectRelay(relayUrl(signalingUrl()));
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
					if (hostExplicitlyClosed) return void hs.free();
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
					if (hostExplicitlyClosed) return void session.free();
					// Cryptographically verified confirm -> refund reservation ONLY within the same unlock epoch!
					hostPakeBudget.refundConfirmed(fromPeer, hsEntry.epoch);
					hostSessions.set(fromPeer, session);
					// Fresh PQ parent session -> reset monotonic lane incarnation counter safely
					hostLaneIncarnations.delete(fromPeer);
					updatePeer(fromPeer, { stage: 'awaiting_host_approval', sasCode: session.sasCode });
					if (hostData.hostedRelay === true) void openHostRelay(fromPeer, session);
					pendingHostAuth.add(fromPeer);
					sendHostAuthOutcome(fromPeer);
					void renewHostIce();
				} catch {
					await hsEntry.hs.free();
					hostPakeBudget.forgetPeer(fromPeer);
					updatePeer(fromPeer, { stage: 'rejected' });
					hostWs.send(
						JSON.stringify({
							type: 'host_auth_outcome',
							peer_id: fromPeer,
							authenticated: false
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
				// The server only forwards proofs after accepting the outcome.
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
					matchedEntry.peerId = fromPeer;
					expireHostTicket(matchedEntry);
					revokeHostTicketsForPeer(previous);
					cleanupPeer(previous);
					updatePeer(previous, { stage: 'disconnected', mayReturn: false, telemetry: null, connError: null });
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
				if (msg.attempt_id !== hostActiveAttempt.get(fromPeer)) {
					break;
				}
				const laneId = msg.lane_id as number;
				if (laneId > 0) {
					if (msg.lane_incarnation !== hostLaneIncarnations.get(fromPeer)?.get(laneId)) {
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
				confirmApproval(fromPeer);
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
				if (msg.attempt_id !== hostActiveAttempt.get(fromPeer)) {
					break;
				}
				const laneId = msg.lane_id as number;
				if (laneId > 0) {
					if (msg.lane_incarnation !== hostLaneIncarnations.get(fromPeer)?.get(laneId)) {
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
				if (msg.code === 'UNAUTHORIZED' || (msg.code === 'ROOM_UNAVAILABLE' && !hostAuthenticated)) {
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
								: stage === 'approving' ? sendHostApproval : stage === 'rejected' ? rejectPeer : null;
							if (again) confirmWithin(peerId, 2_500, () => again(peerId));
						}
					}
				}
				break;
			}
			case 'peer_disconnected': {
				const pid = String(msg.peer_id);
				const peerRow = peers.find((p) => p.peerId === pid);
				const relay = hostRelays.get(pid);
				// ICE needs the connection that is gone, the relay does not.
				if (relay?.lanes.works && !relay.stream.started && hostSessions.has(pid) && !hostTransferRunning(pid) &&
					(peerRow?.stage === 'approving' || peerRow?.stage === 'approved')) void sendOverRelay(pid, relay);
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

		updatePeer(peerId, { stage: 'approving' });
		sendHostApproval(peerId);
	}

	function confirmHostAuth(peerId: string) {
		if (!pendingHostAuth.delete(peerId)) return;
		clearPeerTimer(confirmTimers, peerId);
		if (peers.find((p) => p.peerId === peerId)?.stage === 'approving') sendHostApproval(peerId);
	}

	function sendHostAuthOutcome(peerId: string) {
		clearPeerTimer(confirmTimers, peerId);
		if (!hostAuthenticated || hostWs?.readyState !== WebSocket.OPEN) return;
		confirmWithin(peerId, 10_000, () => sendHostAuthOutcome(peerId));
		hostWs.send(JSON.stringify({
			type: 'host_auth_outcome', peer_id: peerId, authenticated: true
		}));
	}

	/** The offer goes out right behind the approval. A distant host saves a round trip to the server. */
	function sendHostApproval(peerId: string, again = false) {
		const session = hostSessions.get(peerId);
		if (!session || pendingHostAuth.has(peerId) || hostWs?.readyState !== WebSocket.OPEN) return;
		hostWs.send(JSON.stringify({ type: 'host_approve_peer', peer_id: peerId }));
		// Try once more before the receiver gives up, then allow two keepalive ticks to detect a dead socket.
		confirmWithin(peerId, again ? 50_000 : 10_000, () => {
			if (!again) return sendHostApproval(peerId, true);
			clearPeerTimer(confirmTimers, peerId);
			if (hostRelays.get(peerId)?.stream.started) return;
			hostSenders.get(peerId)?.markTransportLost();
			closeHostPc(peerId);
			updatePeer(peerId, { stage: 'awaiting_host_approval', connStage: null, stageDeadlineMs: null });
			errorMsg = 'The server did not confirm approval. Please press Send again.';
		});
		void startHostConnection(peerId, false, session);
	}

	/** The server's echo, or a sign of the receiver, who got the offer only because of the approval. */
	function confirmApproval(peerId: string) {
		if (peers.find((p) => p.peerId === peerId)?.stage !== 'approving') return;
		clearPeerTimer(confirmTimers, peerId);
		updatePeer(peerId, { stage: 'approved' });
	}

	/** Both pages dial the relay while the host compares the code. The click then finds warm lanes. */
	async function openHostRelay(peerId: string, session: AsyncTransferSession) {
		const crypto = await ensureCrypto();
		if (!hostData || hostSessions.get(peerId) !== session) return;
		const relay: HostRelay = {
			stream: new StreamSender(hostData.files, (telemetry) => {
				if (hostRelays.get(peerId) !== relay) return;
				if (relay.stream.heard) confirmApproval(peerId);
				updatePeer(peerId, { telemetry });
			}),
			lanes: new RelayLanes(relayUrl(signalingUrl()), session, {
				ticket: (name) => crypto.computeResumeProof(name, session.sessionIdHex),
				// The invitation, and with it the ID of the room, can change at any time.
				hello: (ticket, n) => ({
					role: 'host', room_id: hostData!.roomId, host_token: hostData!.hostToken, ticket, n,
					early: peers.find((p) => p.peerId === peerId)?.stage === 'awaiting_host_approval'
				}),
				onLane: (lane) => {
					if (relay.stream.started && !relay.stream.laneCount) updatePeer(peerId, { connError: null });
					relay.stream.attach(lane);
				}
			})
		};
		hostRelays.set(peerId, relay);
	}

	/** Everything goes over the relay now. Lost lanes come back by themselves until one side gives up. */
	async function sendOverRelay(peerId: string, relay: HostRelay) {
		closeHostPc(peerId);
		const resume = hostPeerResumeExpected.get(peerId);
		hostPeerResumeExpected.delete(peerId);
		hostPeerResumeUnknown.delete(peerId);
		pruneExpiredResumeTickets();
		const ticket: HostResumeTicket = {
			ticket: generateResumeTicket(), peerId, paused: resume?.paused ?? false, expiresAt: Infinity
		};
		hostResumeTickets.set(ticket.ticket, ticket);
		if (ticket.paused) relay.stream.pause();
		updatePeer(peerId, {
			connStage: 'turn', connectedStage: 'turn', failedStages: failedStagesForWinner('turn'),
			stageDeadlineMs: null, connError: null, mayReturn: false
		});
		const watch = unthrottledSetInterval(() => {
			const down = relay.lanes.outageMs;
			// A receiver that left while its approval was on the way has nothing to come back for.
			// One that has changed its network is back within a minute.
			const gone = !resume && !relay.stream.heard && hostPeerUnreachable.has(peerId);
			if (down >= (gone ? 60_000 : RELAY_GIVE_UP_MS)) closeHostRelay(peerId);
			else if (down >= 3_000) {
				updatePeer(peerId, { connError: 'Connection lost. The transfer goes on as soon as both devices are online again.' });
			}
		}, 1_000);
		let problem: string | null = null;
		let done = false;
		try {
			relay.stream.setTicket(ticket.ticket, hostData!.roomId);
			done = await relay.stream.start(!resume) === 'completed';
			if (!done) problem = hostRelays.get(peerId) === relay ? 'The receiver cancelled the transfer.'
				: 'The receiver did not come back in time.';
		} catch (err) {
			problem = err instanceof Error ? err.message : 'The transfer was interrupted.';
		}
		unthrottledClearInterval(watch);
		relay.lanes.close();
		// Otherwise the receiver has come back on a new connection, or this side has cancelled.
		if (hostResumeTickets.get(ticket.ticket) !== ticket || ticket.peerId !== peerId) return;
		confirmApproval(peerId);
		revokeHostTicketsForPeer(peerId);
		if (hostRelays.get(peerId) === relay) hostRelays.delete(peerId);
		const { telemetry } = peers.find((p) => p.peerId === peerId) ?? {};
		updatePeer(peerId, {
			connError: problem,
			...(!done && { connStage: null, connectedStage: null, failedStages: [],
				telemetry: telemetry ? { ...telemetry, state: 'cancelled' as const } : null })
		});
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
		if (!primarySession || !sender || !primary || hostControlState(primary) !== 'ready' ||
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
			const laneSession = await deriveDirectLane(primarySession, laneId, incarnation);
			if (!current() || hostControlState(primary) !== 'ready') {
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
				if (!sender.attachLane(laneId, lanePc, laneDc, laneSession)) closeSingleHostLane(peerId, laneId);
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
		const relay = includeTcpTurn ? undefined : hostRelays.get(peerId);
		// A repeated approval does not touch a transfer that runs over the relay already.
		if (relay?.stream.started) return;
		const totalBytes = hostData.files.reduce((acc, f) => acc + f.size, 0);
		if (relay?.stream.laneCount && totalBytes <= relayStartBytes(relay.lanes.rttMs)) return sendOverRelay(peerId, relay);
		// A relay that had no place for waiting pairs may have one for this transfer.
		relay?.lanes.wake();

		// Still in the click, so that the browser asks for the local network before the ICE timers begin.
		if (!hostPeerResumeExpected.has(peerId)) void prewarmLocalNetworkAccess();

		// The attempt before a repeated approval may already be sending.
		hostSenders.get(peerId)?.markTransportLost();
		closeHostPc(peerId);
		const attemptId = (hostAttemptSeq.get(peerId) ?? 0) + 1;
		hostAttemptSeq.set(peerId, attemptId);
		hostActiveAttempt.set(peerId, attemptId);
		await renewHostIce();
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
		let offeredAt = performance.now();
		const timers: UnthrottledTimerHandle[] = [];
		routeTimers.set(peerId, timers);
		const after = (fn: () => void, ms: number) => timers.push(unthrottledSetTimeout(fn, ms));
		let awaitingRelay = false;
		let offline = false;
		const relayReady = () => !!relay?.stream.laneCount;
		/** Leave ICE for the relay if that is ready within `waitMs`. */
		const takeRelay = async (waitMs = 0) => {
			if (!relay || opened || escalated || hostPcs.get(peerId) !== pc) return;
			if (!relayReady() && waitMs > 0) {
				await Promise.race([relay.lanes.ready, new Promise<void>((r) => after(r, waitMs))]);
			}
			if (!relayReady() || opened || escalated || hostPcs.get(peerId) !== pc) return;
			opened = true;
			void sendOverRelay(peerId, relay);
		};
		/** Whether giving up on UDP leads anywhere. */
		const canLeaveUdp = () => canFallbackTcpTurn || relayReady();

		const escalateOrFail = () => {
			// ICE and the connection report the same failure one after the other.
			if (opened || escalated || awaitingRelay || hostActiveAttempt.get(peerId) !== attemptId) return;
			const wasOffline = offline;
			// A dead connection can look open for a while.
			offline = hostWs?.readyState !== WebSocket.OPEN || navigator.onLine === false;
			// Without a network of its own the host waits, and gives the relay its time once that is back.
			if (relay && offline) offeredAt = performance.now();
			if (wasOffline && !offline) onlineSince = performance.now();
			// An attempt from before the outage ended would only run into its time limit.
			if (relay && !offline && wasOffline && !relayReady()) relay.lanes.redial();
			if (relay && offline) {
				updatePeer(peerId, { connError: 'No connection to the server. The transfer starts as soon as it is back.' });
			}
			const graceMs = Math.max(offeredAt + RELAY_GRACE_MS, onlineSince + RELAY_RETURN_MS) - performance.now();
			if (relay && (relayReady() || graceMs > 0)) {
				// The relay needs no TURN.
				awaitingRelay = true;
				void takeRelay(graceMs).then(() => {
					awaitingRelay = false;
					escalateOrFail();
				});
				return;
			}
			escalated = true;
			closeHostRelay(peerId);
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
			const deadline = totalBytes < ADAPTIVE_STRIPE_MIN_BYTES ? NEARBY_ICE_MS
				: totalBytes <= LARGE_BYTES ? ICE_DEADLINE_MS : LARGE_ICE_DEADLINE_MS;
			/** The relay takes over in so many milliseconds, unless ICE has connected. */
			const relayAfter = (ms: number) => relay && after(() => void relay.lanes.ready.then(() => {
				if (pc.iceConnectionState !== 'connected' && pc.iceConnectionState !== 'completed') void takeRelay();
			}), ms);
			// Count from the answer so signaling delays do not eat into the LAN check.
			if (canFallbackTcpTurn || relay) {
				pc.addEventListener('signalingstatechange', () => {
					if (hostPcs.get(peerId) !== pc || opened || escalated ||
						pc.signalingState !== 'stable' || pc.remoteDescription?.type !== 'answer') return;
					relayAfter(Math.max(deadline, performance.now() - offeredAt));
					clearEmptyRemoteTimer(peerId);
					const check = (early: boolean) => {
						if (hostPcs.get(peerId) !== pc) return;
						emptyRemoteTimers.delete(peerId);
						if (opened || escalated) return;
						// Neighbours connect well before the first check, even without an outside address.
						const noPath = relayReady() ? missingUdpPath(pc, diag)
							: canLeaveUdp() && canShortenIceGrace(diag) && noRemoteIcePath(pc, diag);
						if (early && !noPath) {
							emptyRemoteTimers.set(peerId, setTimeout(() => check(false),
								EMPTY_REMOTE_ICE_GRACE_MS - ANDROID_ICE_CHECK_MS));
							return;
						}
						// Keep checking the current route if we cannot send a new offer.
						if (canLeaveUdp() && (relayReady() || hostWs?.readyState === WebSocket.OPEN) &&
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
					after(() => {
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
			// Only the ordered primary channel can pipeline files without an ACK between them.
			const useDedicatedControlPlane = totalBytes >= ADAPTIVE_STRIPE_MIN_BYTES &&
				hostData.files.some((f) => f.size > 64 * 1024);
			const openingLanes = new Set<number>();
			const canOffer = () => hostWs?.readyState === WebSocket.OPEN && !hostPeerUnreachable.has(peerId);
			const openWebRtcLane = (id: number) => {
				if (openingLanes.has(id) || hostLanePcs.get(peerId)?.has(id) || !canOffer()) return;
				openingLanes.add(id);
				void startHostParallelLane(peerId, id, includeTcpTurn || pc.iceConnectionState === 'failed', attemptId)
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
					hostControlState(pc) !== 'ready' || path.transportDetail !== 'TURN TCP/TLS' || relay) return;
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
				if (hostControlState(pc) === 'lost') {
					handleFailure();
				} else if (
					!opened &&
					(pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed')
				) {
					clearEmptyRemoteTimer(peerId);
					void warmSelectedRelay();
					// A long route is for the relay, which can start now instead of after DTLS and SCTP.
					firstChecks ??= (async () => {
						let route = await readRoute();
						// A small transfer can afford to believe the first answer.
						for (let i = 0; i < 2 && lowestRtt > (small ? Number.MAX_VALUE : LOSSY_DIRECT_RTT_MS); i++) {
							if (opened || hostPcs.get(peerId) !== pc) break;
							await new Promise<void>((r) => after(r, 60));
							route = await readRoute();
						}
						return route;
					})();
					void firstChecks.then((route) => {
						if (relaySuitsRoute(route)) void relay?.lanes.ready.then(() => takeRelay());
					});
					// P1 fix: ICE already succeeded! Never kill it mid-DTLS/SCTP — give a dedicated 6s DTLS grace window
					clearHostStageTimer(peerId);
					updatePeer(peerId, { stageDeadlineMs: Date.now() + DTLS_HANDSHAKE_GRACE_MS });
					hostStageTimers.set(peerId, unthrottledSetTimeout(escalateOrFail, DTLS_HANDSHAKE_GRACE_MS));
				}
			};
			pc.onconnectionstatechange = () => {
				if (hostControlState(pc) === 'lost') handleFailure();
			};

			dc = pc.createDataChannel('iced-pq-transfer', { ordered: true });
			dc.binaryType = 'arraybuffer';
			hostDcs.set(peerId, dc);
			const receiptDc = openReceiptChannel(pc);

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
					if (confirmTimers.has(peerId)) confirmApproval(peerId);
					dispatchHostCtrl(msgEv.data);
				};
				dc.onclose = handleFailure;
				dc.onerror = handleFailure;
			};
			bindControl();

			const small = totalBytes < ADAPTIVE_STRIPE_MIN_BYTES;
			// Two browsers whose distances from the server differ have no short route to wait for.
			void relay?.lanes.ready.then(() => {
				if (totalBytes <= relayStartBytes(relay.lanes.rttMs)) void takeRelay();
			});

			// One late answer, from a phone that wakes its radio, must not send a large transfer
			// between neighbours through the server. ICE sends its first three checks within
			// 100 ms, usually before the channel opens. The lowest of them counts.
			let lowestRtt = Infinity;
			const readRoute = async () => {
				const route = await detectConnectionDetails(pc);
				lowestRtt = Math.min(lowestRtt, route.rttMs ?? Infinity);
				return Number.isFinite(lowestRtt) ? { ...route, rttMs: lowestRtt } : route;
			};
			let firstChecks: ReturnType<typeof readRoute> | null = null;
			const beginTransfer = async () => {
				if (hostPcs.get(peerId) !== pc) return;
				opened = true;
				clearRouteTimers(peerId);
				clearEmptyRemoteTimer(peerId);
				clearHostStageTimer(peerId);
				if (relay) closeHostRelay(peerId);

				const details = await readRoute();
				if (hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId) return;
				const winnerStage = mapConnTypeToStage(details.connectionType, includeTcpTurn ? 'turn' : 'p2p');
				updatePeer(peerId, {
					connStage: winnerStage,
					failedStages: failedStagesForWinner(winnerStage),
					connectedStage: winnerStage,
					stageDeadlineMs: null,
					connError: null
				});

				const lastLaneReplacedAt = new Map<number, number>();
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
					prewarm(limits.initialLanes);
					if (limits.hardMaxLanes > 1) {
						const scaleTmr = unthrottledSetInterval(() => {
							if (hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId ||
								hostLaneControllers.get(peerId) !== controller) return;
							if (sender.bulkDeliveryComplete() || hostControlState(pc) !== 'ready') return;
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
				}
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
							receiptChannel: receiptDc,
							onRequestLaneReplacement: (laneId): boolean => {
								if (
									laneId <= 0 || hostControlState(pc) !== 'ready' || openingLanes.has(laneId) ||
									hostLaneDcs.get(peerId)?.get(laneId)?.readyState === 'connecting' ||
									hostPcs.get(peerId) !== pc ||
									hostActiveAttempt.get(peerId) !== attemptId
								) {
									return false;
								}
								const nowRep = performance.now();
								const prevRep = lastLaneReplacedAt.get(laneId) ?? -Infinity;
								const cooldown = prevRep + 8_000 - nowRep;
								if (sender.getActiveBulkLaneCount() > 0 && cooldown > 0) return false;
								// A slow lane is better than none while a new one cannot be offered.
								if (!canOffer()) return false;
								lastLaneReplacedAt.set(laneId, nowRep);
								// Detaching the last lane can request its replacement synchronously.
								openingLanes.add(laneId);
								closeSingleHostLane(peerId, laneId);
								openingLanes.delete(laneId);
								openWebRtcLane(laneId);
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
					expireHostTicket(ticketEntry);
					showWhetherPeerMayReturn(peerId);
					// A prior transfer can finish unwinding after a new attempt.
					if (hostPcs.get(peerId) === pc) {
						hostSenders.delete(peerId);
						closeHostLanes(peerId);
					}
				}
			};

			dc.onopen = () => {
				if (!relay || (small && !relayReady())) return void beginTransfer();
				// A long route is worth a moment of waiting until the relay is ready.
				void (small || !firstChecks ? readRoute() : firstChecks).then(async (route) => {
					if (route.rttMs === null || route.connectionType === 'Secure Relay') route = await readRoute();
					if (relaySuitsRoute(route)) await takeRelay(offeredAt + RELAY_GRACE_MS - performance.now());
					// TURN passes a server as well, and the lanes through this one are open and faster.
					else if (route.connectionType === 'Secure Relay') await takeRelay();
					if (!opened && dc.readyState === 'open') void beginTransfer();
				});
			};
			const offer = await pc.createOffer();
			await pc.setLocalDescription(offer);
			if (hostPcs.get(peerId) !== pc || hostActiveAttempt.get(peerId) !== attemptId) return;

			offeredAt = performance.now();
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

			// L0 must be offered first. The manifest still gates all file data.
			if (useDedicatedControlPlane) {
				prewarm(earlyBulkLaneCount(totalBytes, hostPeerResumeExpected.has(peerId), includeTcpTurn, androidPair));
			}

			// The answer comes only once and can get lost.
			after(() => { if (!pc.remoteDescription) relayAfter(0); }, deadline + RELAY_GRACE_MS);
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
		for (const sender of [hostSenders.get(peerId), hostRelays.get(peerId)?.stream]) {
			if (paused) sender?.pause();
			else sender?.resume();
		}
	}

	function rejectPeer(peerId: string) {
		revokeHostTicketsForPeer(peerId);
		if (hostWs?.readyState === WebSocket.OPEN) {
			hostWs.send(JSON.stringify({ type: 'host_reject_peer', peer_id: peerId }));
		}
		cleanupPeer(peerId, true);
		updatePeer(peerId, { stage: 'rejected', mayReturn: false, telemetry: null, connError: null });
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
				const relay = hostRelays.get(peerId);
				if (relay?.stream.started) relay.stream.setTicket(ticket, roomId);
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
		closePreconnectedRelay();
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
		receiverRelay?.stream.cancel();
		endReceiverAttempt('Transfer cancelled and partial data discarded.');
	}

	function endRejectedReceiver() {
		endReceiverAttempt('The host rejected your connection request.');
		receiverStage = 'rejected';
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
			receiverPc.connectionState === 'failed' || receiverPc.connectionState === 'closed') {
			handleReceiverChannelClosed(receiverPc);
		}
	}

	async function triggerReceiverReconnect(failedPc: RTCPeerConnection | null, delayMs: number) {
		// P0 single-entry synchronous guard BEFORE any await (prevents concurrent pc/dc error races!)
		if (receiverSuspending()) return;
		if (receiverRoomEnded && receiverPc === failedPc && receiverStage === 'transferring') {
			closeReceiverPc();
			mode = 'closed';
			errorMsg = receiverRoomEnded;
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
		// A lane that comes back now would write behind the checkpoint.
		closeReceiverRelay();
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

	async function askAdmission(signal: AbortSignal) {
		const adm = await apiRequest<{
			room_id: string;
			admission_token: string;
			peer_id: string;
			peer_name: string;
			host_peer_id: string;
			ice_servers: RTCIceServer[];
			hosted_relay: boolean;
		}>('/api/v1/rooms/admission', { base: roomApiBase, method: 'POST', body: { room_id: roomId }, signal });
		return { ...adm, receivedAt: iceReceiptTime() };
	}

	function prepareToJoin() {
		preopenSignaling(signalingUrl());
		if (receiverPin.length < 6 || (earlyAdmission && performance.now() - earlyAdmission.at < ADMISSION_MAX_AGE_MS)) return;
		earlyAdmission = { answer: askAdmission(AbortSignal.timeout(30_000)), at: performance.now() };
		// Joining asks again and reports what is wrong.
		earlyAdmission.answer.catch(() => {});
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
			// The prepared connections are only good for a few seconds.
			const warm = setInterval(prepareToJoin, 1_000);
			const picked = await pickStreamingFolder().finally(() => clearInterval(warm));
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
			// A change of network aborts requests that are under way. Ask once more before giving up.
			const requestAdmission = (signal: AbortSignal) => askAdmission(signal).catch(async (err) => {
				if (err instanceof ApiClientError || signal.aborted) throw err;
				await new Promise((r) => setTimeout(r, 500));
				signal.throwIfAborted();
				return askAdmission(signal);
			});
			const early = !isReconnect && earlyAdmission && performance.now() - earlyAdmission.at < ADMISSION_MAX_AGE_MS
				? earlyAdmission.answer : null;
			earlyAdmission = null;
			const { ws, prepared } = await prepareReceiverSignaling(signalingUrl(), signal, async () => {
				signal.throwIfAborted();
				const [crypto, adm] = await Promise.all([
					ensureCrypto(), early?.catch(() => requestAdmission(signal)) ?? requestAdmission(signal)
				]);
				return { crypto, adm };
			});
			if (signal.aborted) {
				ws.close();
				return;
			}
			const { crypto, adm } = prepared;
			receiverPeerName = adm.peer_name;
			receiverTurnAvailable = hasTurnServer(adm.ice_servers);
			receiverRelayAllowed = adm.hosted_relay === true;
			// The PIN check takes as long as these handshakes.
			if (receiverRelayAllowed) preconnectRelay(relayUrl(signalingUrl()));

			clearReceiverPingTimer();
			receiverWs?.close();
			receiverWs = ws;
			// A step of the last connection can wait for ever for a closed RTCPeerConnection.
			receiverSignalQueue = Promise.resolve();
			if (!isReconnect) expectReceiverProgress(30_000, 'The host did not answer. Please try again.');
			let hs: AsyncReceiverHandshake | null = null;
			let admitted = false;
			let authConfirmed = false;
			let lostReason = 'Signaling disconnected before the transfer started. Please try again.';
			const current = () => !signal.aborted && receiverWs === ws;
			// Only an admission gives a receiver a TURN login, and the approval or a new lane can
			// come after its end. The rest of the new admission stays unused and expires.
			const iceServers = async () => {
				if (turnLoginEnds(adm.ice_servers, adm.receivedAt)) {
					try {
						const { ice_servers, receivedAt } = await requestAdmission(AbortSignal.timeout(5_000));
						if (Array.isArray(ice_servers) && ice_servers.length > 0) Object.assign(adm, { ice_servers, receivedAt });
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
					if (mode === 'receiver' && receiverStage === 'authenticating') {
						endReceiverAttempt('Signaling disconnected during authentication. Please retry.');
					}
					if (mode === 'receiver' && receiverStage === 'awaiting_approval') {
						// The host may have pressed Send meanwhile. Then its files come over new lanes, without a notice.
						if (receiverRelay?.lanes.works) {
							receiverRelay.lanes.redial();
							// The host waits a minute for a receiver without a network.
							expectReceiverProgress(navigator.onLine === false ? 60_000 : RELAY_RETURN_MS, LOST_BEFORE_APPROVAL);
						} else endReceiverAttempt(LOST_BEFORE_APPROVAL);
					}
					// No offer can come any more, but a connection that is being set up can still succeed.
					if (receiverStage === 'connected' && !receiverPrimaryDc) {
						// After a change of network the prepared lanes are dead, too. The host waits for new ones for a minute.
						if (receiverRelay && !receiverRelay.stream.started) receiverRelay.lanes.redial();
						expectReceiverProgress(receiverRelay ? 60_000 : 20_000, lostReason);
					}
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
						if (msg.type === 'pong' || (receiverStage === 'completed' && msg.type !== 'room_closed')) {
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
								if (receiverRelayAllowed) openReceiverRelay(crypto, receiverSession);
							} catch {
								await releaseHandshake();
								if (!current()) return;
								endReceiverAttempt('Authentication failed (incorrect PIN/password or tampered handshake).');
							}
						} else if (
							msg.type === 'peer_auth_updated' &&
							msg.stage === 'awaiting_host_approval'
						) {
							if (authConfirmed || receiverRelay?.stream.started) return;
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
								if (!receiverDirHandle && !activeReceiverSaver) warmOpfsSupport();
							}
						} else if (msg.type === 'peer_approved') {
							// The first files can be faster than this notice.
							if (receiverRelay?.stream.started || receiverStage === 'transferring') return;
							receiverRelay?.lanes.wake();
							if (!isReconnect) {
								receiverStage = 'connected';
							}
							receiverConnStage = 'lan';
							receiverFailedStages = [];
							receiverConnectedStage = null;
							expectReceiverProgress(receiverRelay?.lanes.works ? HOST_ABSENCE_MS : 60_000,
								'The host did not start the transfer in time. Please try again.');
						} else if (msg.type === 'peer_rejected') {
							endRejectedReceiver();
						} else if (msg.type === 'rtc_offer') {
							const laneId = msg.lane_id;
							const includeTcpTurn = msg.stage === 'turn_tls';
							const attemptId = msg.attempt_id;
							if (receiverActiveAttempt !== null) {
								if (laneId === 0 ? attemptId <= receiverActiveAttempt : attemptId !== receiverActiveAttempt) return;
							}
							if (includeTcpTurn) receiverTurnAvailable = true;
							const servers = await iceServers();
							if (!current()) return;
							if (laneId > 0) {
								await handleReceiverParallelLaneOffer(
									laneId,
									msg.lane_incarnation,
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
							const laneId = msg.lane_id;
							const attemptId = msg.attempt_id;
							if (laneId > 0) {
								if (receiverActiveAttempt !== null && attemptId !== receiverActiveAttempt) {
									return;
								}
								// A replacement can gather ICE before its offer reaches us.
								const current = receiverLaneIncarnations.get(laneId) ?? 0;
								const incarnation = msg.lane_incarnation;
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
							if (receiverStage === 'completed') {
								closeReceiverRelay();
							} else if (receiverStage === 'transferring' && receiverRelay?.stream.complete) {
								receiverRelay.lanes.close();
								noticeMsg = `${reason} All files have arrived and are being saved.`;
							} else if (receiverStage === 'transferring' && !receiverRelay) {
								receiverRoomEnded = reason;
								noticeMsg = `${reason} The running transfer continues over the peer connection.`;
							} else {
								endReceiverAttempt(reason);
								mode = 'closed';
							}
						} else if (msg.type === 'error') {
							const reason = String(msg.message || 'Signaling error');
							if (receiverStage === 'transferring') {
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
				closeReceiverPc();
				mode = 'frozen';
			} else if (err instanceof ApiClientError && err.code === 'ROOM_UNAVAILABLE') {
				clearReceiverReconnectTimers();
				closeReceiverPc();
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

	/** Collects the files, whichever route the host chooses. After an interruption the old one goes on. */
	function receiverSaver(crypto: AsyncCryptoEngine): ReceiverFileSaver {
		if (activeReceiverSaver) return activeReceiverSaver;
		const saver = new ReceiverFileSaver(receiverDirHandle, {
			createSha256: () => crypto.createSha256(),
			onResumeTicket: keepResumeTicket,
			onRenamed: (original, saved) => {
				receiverRenamed = [...receiverRenamed, { original, saved }];
			},
			onResumeState: (accepted) => {
				// The answer of a connection that is being left.
				if (receiverSuspending() || activeReceiverSaver !== saver) return;
				clearReceiverReconnectTimers();
				receiverResumeCheckpoint = null;
				if (accepted) {
					noticeMsg = RESUMED;
					receiveFiles();
				} else {
					// A new transfer on this connection. Nothing is left to resume.
					receiverStage = 'connected';
					noticeMsg = 'Checkpoint could not be verified — restarting cleanly from 0%.';
					expectReceiverProgress(60_000, FILE_LIST_LATE);
				}
			}
		});
		return (activeReceiverSaver = saver);
	}

	const RESUMED = 'Reconnected with fresh post-quantum keys — resumed from exact checkpoint.';
	const FILE_LIST_LATE = 'The host did not send its file list in time. Please try again.';
	const INTERRUPTED = 'Connection interrupted. Reconnecting — received data is kept.';

	function keepResumeTicket(ticket: string, currentRoomId: string | null) {
		receiverResumeTicket = ticket;
		if (!currentRoomId || currentRoomId === roomId) return;
		// The host changed the invitation. Only the new ID leads back to the room.
		roomId = currentRoomId;
		window.history.replaceState(null, '', appPath(`/f#${roomId}`));
	}

	function transferCompleted() {
		clearReceiverReconnectTimers();
		receiverResumeTicket = null;
		receiverResumeCheckpoint = null;
		receiverStage = 'completed';
	}

	/** Both pages dial the relay while the host compares the code. If it chooses the relay, its first
	 * files arrive here before any other notice. */
	function openReceiverRelay(crypto: AsyncCryptoEngine, session: AsyncTransferSession) {
		const saver = receiverSaver(crypto);
		const current = () => receiverRelay === relay;
		let patience = RELAY_SILENCE_MS;
		const stream = new StreamReceiver(saver, {
			validateManifestJson: (json) => crypto.validateManifestJson(json),
			onStart: () => {
				// The stream changed its started flag outside Svelte.
				receiverRelay = relay;
				closeReceiverPc(receiverActiveAttempt ?? 0, true);
				receiverConnectedStage = receiverConnStage = 'turn';
				receiverFailedStages = failedStagesForWinner('turn');
				receiverStageDeadlineMs = null;
				if (saver.streamPosition) {
					noticeMsg = RESUMED;
					receiveFiles();
				} else {
					clearReceiverReconnectTimers();
					receiverStage = 'connected';
				}
			},
			onTicket: keepResumeTicket,
			onManifest: (m) => {
				if (!current()) return;
				receiverManifest = m;
				receiverTelemetry = null;
				receiverRenamed = [];
				receiveFiles();
			},
			onProgress: (t) => {
				if (!current()) return;
				patience = RELAY_SILENCE_MS;
				receiverTelemetry = t;
				if (t.state === 'completed') {
					transferCompleted();
					// The host says goodbye when it knows. Until then another lane can bring it the confirmation.
					relay.goodbye = unthrottledSetTimeout(closeReceiverRelay, RELAY_GIVE_UP_MS);
				}
			},
			onEnd: () => {
				if (!current()) return;
				if (receiverStage === 'completed') return closeReceiverRelay();
				// The host has left, and what is here only needs saving.
				if (stream.complete) return relay.lanes.close();
				const running = receiverStage === 'transferring';
				endRejectedReceiver();
				if (running) errorMsg = 'The host cancelled the transfer.';
			},
			onError: (err) => {
				if (current()) endReceiverAttempt(err.message);
			}
		});
		const relay: NonNullable<typeof receiverRelay> = {
			stream,
			lanes: new RelayLanes(relayUrl(signalingUrl()), session, {
				ticket: (name) => crypto.computeResumeProof(name, session.sessionIdHex),
				hello: (ticket, n) => ({ role: 'peer', ticket, n }),
				onLane: (lane) => {
					if (noticeMsg === INTERRUPTED) noticeMsg = '';
					stream.attach(lane);
				}
			})
		};
		receiverRelay = relay;

		relay.watch = unthrottledSetInterval(() => {
			if (!stream.started) return;
			if (stream.laneCount) {
				if (stream.silence() > Math.max(patience, Math.min(60_000, 3 * stream.gap))) {
					// A slow line may need longer than that for one message.
					patience = Math.min(60_000, 2 * patience);
					relay.lanes.redial();
				}
				return;
			}
			if (stream.complete) return;
			if (relay.lanes.outageMs >= RELAY_GIVE_UP_MS) {
				endReceiverAttempt('The connection did not come back within ten minutes. Please restart the transfer.');
			} else if (receiverStage === 'connected' && relay.lanes.alone >= 2 && relay.lanes.outageMs > HOST_ABSENCE_MS) {
				endReceiverAttempt('The host left before the first file arrived. Please try again.');
			} else if (receiverStage === 'transferring' && relay.lanes.alone >= 2 && receiverResumeTicket && !receiverUnavailable()) {
				// The server answers, but the host is not there: its page may have been reloaded.
				void triggerReceiverReconnect(receiverPc, 0);
			} else if (relay.lanes.outageMs > 1_500) {
				noticeMsg = INTERRUPTED;
			}
		}, 1_000);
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
		if ((receiverLaneIncarnations.get(laneId) ?? 0) >= laneIncarnation) return;
		receiverLaneIncarnations.set(laneId, laneIncarnation);
		const myGen = receiverSessionGen;
		const mySaver = activeReceiverSaver;
		const myPrimarySession = receiverSession;
		const myPrimaryPc = receiverPc;
		try {
			// Rust TransferSession strictly enforces monotonic non-reusable laneIncarnation!
			const laneSession = await deriveDirectLane(myPrimarySession, laneId, laneIncarnation);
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
					mySaver.setActiveLaneCount(1 + receiverLanePcs.size);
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
				receiverReceipts?.resetLane(laneId);
				laneDc.onopen = () => {
					if (myGen !== receiverSessionGen) return;
					mySaver.setActiveLaneCount(1 + receiverLanePcs.size);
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
										closeReceiverLanes();
										transferCompleted();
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
					if (msgEv.data instanceof ArrayBuffer) receiverReceipts?.noteLaneBytes(laneId, msgEv.data.byteLength);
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
		// The host has chosen the relay before this notice came.
		if (receiverRelay?.stream.started || receiverStage === 'completed') return;
		const isResumingTransfer = Boolean(activeReceiverSaver?.isSuspended());
		closeReceiverPc(attemptId, isResumingTransfer || !!receiverRelay);
		receiverLaneIncarnations.clear();
		receiverActiveAttempt = attemptId;
		if (!isResumingTransfer) {
			receiverStage = 'connected';
		}
		receiverConnStage = includeTcpTurn ? 'turn' : 'lan';
		receiverConnectedStage = null;
		receiverStageDeadlineMs = Date.now() + stageTimeoutMs;
		continueReconnectWindow();
		expectReceiverProgress(!includeTcpTurn && receiverRelay?.lanes.works ? HOST_ABSENCE_MS : 60_000,
			'The host did not start the transfer in time. Please try again.');
		receiverFailedStages = includeTcpTurn ? ['lan', 'p2p'] : [];

		const diag = createEmptyIceDiag();
		receiverIceDiag = diag;

		const rtcCfg = buildRtcConfiguration(allIceServers, receiverTurnAvailable, includeTcpTurn);
		const pc = new RTCPeerConnection(rtcCfg);
		receiverPc = pc;
		receiverReceipts = openReceipts(pc);
		pc.addEventListener('icecandidateerror', (ev) => {
			if (receiverPc !== pc) return;
			const errEv = ev as RTCPeerConnectionIceErrorEvent;
			diag.iceErrors += 1;
			diag.lastErrorCode = typeof errEv.errorCode === 'number' ? errEv.errorCode : diag.lastErrorCode;
			receiverIceDiag = { ...diag };
		});
		const saver = receiverSaver(crypto);

		const isFinalAttempt =
			includeTcpTurn || !receiverTurnAvailable || !hasTcpOrTlsTurnServer(allIceServers);
		// A host with private TURN credentials can still offer TCP after our direct ICE fails.
		let canEndAttempt = includeTcpTurn;
		const failFinalAttempt = () => {
			if (!canEndAttempt || receiverPc !== pc || receiverPrimaryDc) return;
			const reason = receiverTurnAvailable
				? 'Unable to connect via LAN, Direct P2P, or STUN/TURN relay.'
				: 'Direct (LAN) and Direct P2P could not traverse NAT/firewall. Ask Host to enable STUN/TURN fallback.';
			// The host turns to the relay for the same reason, unless it is offline for a moment.
			if (isResumingTransfer) {
				if (receiverRelay?.stream.laneCount) expectReceiverProgress(RELAY_GRACE_MS, reason);
				else void retryReceiverReconnect();
			} else if (!includeTcpTurn && receiverRelay?.lanes.works) expectReceiverProgress(HOST_ABSENCE_MS, reason);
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
				else expectReceiverProgress(60_000, FILE_LIST_LATE);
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
				// The host has chosen the direct route by speaking here.
				closeReceiverRelay();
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
					if (receiverProgressTimer) expectReceiverProgress(60_000, FILE_LIST_LATE);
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
									closeReceiverLanes();
									transferCompleted();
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

		// The relay may have won meanwhile.
		if (receiverPc !== pc) return;
		const ans = await pc.createAnswer();
		if (receiverPc !== pc) return;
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
										on:pointerenter={() => hostRelays.get(peer.peerId)?.stream.expectClick()}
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
						on:focus={prepareToJoin}
						on:input={prepareToJoin}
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
				{#if receiverRelay?.stream.started}
					Connected over the encrypted relay. Waiting for the file list.
				{:else if receiverConnStage === 'lan'}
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
		{#if (receiverStage === 'transferring' || receiverStage === 'connected') && receiverRelay?.stream.started}
			<button type="button" class="btn btn-danger btn-sm" on:click={cancelReceiverTransfer}>
				Cancel &amp; discard partial file
			</button>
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
