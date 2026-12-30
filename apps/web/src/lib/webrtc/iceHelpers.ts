// Pure, unit-testable WebRTC ICE configuration, route-stage classification,
// and Host/Receiver diagnostics formatting helpers extracted from `/f/+page.svelte`.

import { formatBytes, formatDuration } from '@lib/api';
import type { ConnectionStage } from '@lib/components/ConnectionStageTracker.svelte';
import type { ConnectionTypeLabel, TransferTelemetry } from './protocolFrames';
import type { WakeLockState } from './wakeLock';

export type LocalNetworkPermissionState = 'granted' | 'prompt' | 'denied' | 'unsupported';
export type LanProbeResult =
	| 'idle'
	| 'host-candidate'
	| 'permission-denied'
	| 'no-host-candidate'
	| 'timeout';

export interface IceDiagSummary {
	localHost: number;
	localMdns: number;
	localSrflx: number;
	localRelay: number;
	remoteHost: number;
	remoteMdns: number;
	remoteSrflx: number;
	remoteRelay: number;
	iceErrors: number;
	lastErrorCode: number | null;
	lanProbe: LanProbeResult;
	workerBacked: boolean;
}

// Allow time for LAN candidates even when STUN and TURN are silent.
export const EMPTY_REMOTE_ICE_GRACE_MS = 4_500;
// The receiver signals its host candidates right behind the answer on the
// same socket. A phone on cellular data with UDP disabled sends none, and
// every second spent here delays the TCP relay retry.
export const ANDROID_ICE_CHECK_MS = 1_200;

// A healthy local STUN and TURN response distinguishes asymmetric
// gathering from a slow or incomplete setup at both ends. One reflexive
// and one relayed candidate prove that. Another STUN server timing out
// (701, often an unreachable IPv6 or a blocked public server) neither
// disproves it nor should hold the retry until gathering completes.
export function canShortenIceGrace(
	_pc: Pick<RTCPeerConnection, 'iceGatheringState'>, diag: IceDiagSummary
): boolean {
	return diag.localSrflx > 0 && diag.localRelay > 0;
}

export function noRemoteIcePath(
	pc: Pick<RTCPeerConnection, 'remoteDescription' | 'iceConnectionState' | 'connectionState'>,
	diag: IceDiagSummary
): boolean {
	const answer = pc.remoteDescription;
	return answer?.type === 'answer' && !/^a=candidate:/im.test(answer.sdp) &&
		pc.connectionState !== 'connected' && pc.connectionState !== 'closed' &&
		(pc.iceConnectionState === 'new' || pc.iceConnectionState === 'checking') &&
		diag.remoteHost + diag.remoteMdns + diag.remoteSrflx + diag.remoteRelay === 0 &&
		diag.localHost + diag.localSrflx + diag.localRelay > 0;
}

export function missingUdpPath(pc: RTCPeerConnection, diag: IceDiagSummary): boolean {
	if (pc.iceConnectionState !== 'new' && pc.iceConnectionState !== 'checking') return false;
	if (pc.connectionState === 'connected' || pc.connectionState === 'closed') return false;
	// Candidates in the offer or answer need not arrive separately.
	const path = /^a=candidate:.*\btyp\s+(?:srflx|prflx|relay)\b/im;
	return (diag.localSrflx + diag.localRelay === 0 && !path.test(pc.localDescription?.sdp ?? '')) ||
		(diag.remoteSrflx + diag.remoteRelay === 0 && !path.test(pc.remoteDescription?.sdp ?? ''));
}

// A data channel can still report "open" after its underlying ICE pair
// has failed. A transient disconnection only pauses new bulk connections.
export function hostControlState(
	pc: Pick<RTCPeerConnection, 'iceConnectionState' | 'connectionState'>
): 'lost' | 'hold' | 'ready' {
	const { iceConnectionState: ice, connectionState: state } = pc;
	if (state === 'failed' || state === 'closed' || ice === 'failed' || ice === 'closed') return 'lost';
	if (state === 'disconnected' || ice === 'disconnected') return 'hold';
	return 'ready';
}

export interface PeerRow {
	peerId: string;
	peerName: string;
	browserFamily: string;
	osLabel: string;
	stage: 'authenticating' | 'awaiting_host_approval' | 'approving' | 'approved' | 'rejected' | 'disconnected';
	sasCode: string | null;
	connStage: ConnectionStage | null;
	failedStages: ConnectionStage[];
	connectedStage: ConnectionStage | null;
	stageDeadlineMs: number | null;
	connError: string | null;
	iceDiag?: IceDiagSummary;
	scalerDiag?: string;
	telemetry: TransferTelemetry | null;
	/** The connection broke, and the receiver still holds a valid resume ticket. */
	mayReturn?: boolean;
}

export function formatRouteBadge(tel: TransferTelemetry): string {
	const parts: string[] = [tel.connectionType];
	if (tel.transportDetail) parts.push(tel.transportDetail);
	if (typeof tel.rttMs === 'number' && tel.rttMs > 0) parts.push(`${tel.rttMs} ms`);
	if (typeof tel.activeLanes === 'number' && tel.activeLanes > 1) {
		parts.push(`${tel.activeLanes} lanes`);
	}
	return parts.join(' · ');
}

export function mapConnTypeToStage(
	ct: ConnectionTypeLabel,
	fallbackStage: ConnectionStage
): ConnectionStage {
	if (ct === 'Local network') return 'lan';
	if (ct === 'Direct P2P') return 'p2p';
	if (ct === 'Secure Relay') return 'turn';
	return fallbackStage;
}

export function failedStagesForWinner(winner: ConnectionStage): ConnectionStage[] {
	if (winner === 'lan') return [];
	if (winner === 'p2p') return ['lan'];
	return ['lan', 'p2p'];
}

export function createEmptyIceDiag(
	lanProbe: LanProbeResult,
	workerBacked: boolean
): IceDiagSummary {
	return {
		localHost: 0,
		localMdns: 0,
		localSrflx: 0,
		localRelay: 0,
		remoteHost: 0,
		remoteMdns: 0,
		remoteSrflx: 0,
		remoteRelay: 0,
		iceErrors: 0,
		lastErrorCode: null,
		lanProbe,
		workerBacked
	};
}

export function recordCandidateDiag(
	diag: IceDiagSummary,
	side: 'local' | 'remote',
	candStr: string | undefined | null
): void {
	if (!candStr) return;
	const typMatch = /\btyp\s+(host|srflx|prflx|relay)\b/i.exec(candStr);
	const typ = typMatch?.[1]?.toLowerCase();
	const isMdns = /\.local\b/i.test(candStr);
	if (side === 'local') {
		if (typ === 'host') {
			diag.localHost += 1;
			if (isMdns) diag.localMdns += 1;
		} else if (typ === 'srflx' || typ === 'prflx') {
			diag.localSrflx += 1;
		} else if (typ === 'relay') {
			diag.localRelay += 1;
		}
	} else {
		if (typ === 'host') {
			diag.remoteHost += 1;
			if (isMdns) diag.remoteMdns += 1;
		} else if (typ === 'srflx' || typ === 'prflx') {
			diag.remoteSrflx += 1;
		} else if (typ === 'relay') {
			diag.remoteRelay += 1;
		}
	}
}

export function formatHostDiagReport(peer: PeerRow, wakeLockState: WakeLockState): string {
	const lines: string[] = [];
	lines.push(`[HOST] peer=${peer.browserFamily}/${peer.osLabel} · wake=${wakeLockState}`);
	if (peer.iceDiag) {
		const d = peer.iceDiag;
		lines.push(
			`ice: host=${d.localHost}/${d.remoteHost} · mDNS=${d.localMdns}/${d.remoteMdns} · srflx=${d.localSrflx}/${d.remoteSrflx} · relay=${d.localRelay}/${d.remoteRelay} · err=${d.iceErrors}${d.lastErrorCode ? `(${d.lastErrorCode})` : ''} · lanProbe=${d.lanProbe} · crypto=${d.workerBacked ? 'worker' : 'main'}`
		);
	}
	if (peer.telemetry) {
		const t = peer.telemetry;
		lines.push(
			`route: ${formatRouteBadge(t)} · state=${t.state} · ${t.progressPercent.toFixed(1)}% (${formatBytes(t.transferredBytes)}/${formatBytes(t.totalBytes)}) · cur=${formatBytes(t.currentSpeedBps)}/s · avg=${formatBytes(t.averageSpeedBps)}/s · eta=${formatDuration(t.etaSeconds)}`
		);
		if (t.diagDetail) lines.push(t.diagDetail);
	}
	if (peer.scalerDiag) {
		lines.push(`scaler: ${peer.scalerDiag}`);
	}
	return lines.join('\n');
}

export function formatReceiverDiagReport(
	stage: string,
	tel: TransferTelemetry | null,
	iceDiag: IceDiagSummary | null,
	wake: WakeLockState
): string {
	const lines: string[] = [];
	lines.push(`[RECEIVER] wake=${wake} · stage=${stage}`);
	if (iceDiag) {
		const d = iceDiag;
		lines.push(
			`ice: host=${d.localHost}/${d.remoteHost} · mDNS=${d.localMdns}/${d.remoteMdns} · srflx=${d.localSrflx}/${d.remoteSrflx} · relay=${d.localRelay}/${d.remoteRelay} · err=${d.iceErrors}${d.lastErrorCode ? `(${d.lastErrorCode})` : ''} · lanProbe=${d.lanProbe} · crypto=${d.workerBacked ? 'worker' : 'main'}`
		);
	}
	if (tel) {
		const t = tel;
		lines.push(
			`route: ${formatRouteBadge(t)} · state=${t.state} · ${t.progressPercent.toFixed(1)}% (${formatBytes(t.transferredBytes)}/${formatBytes(t.totalBytes)}) · cur=${formatBytes(t.currentSpeedBps)}/s · avg=${formatBytes(t.averageSpeedBps)}/s · eta=${formatDuration(t.etaSeconds)}`
		);
		if (t.diagDetail) lines.push(t.diagDetail);
	}
	return lines.join('\n');
}

export function isTurnIceServer(server: RTCIceServer): boolean {
	const urls = Array.isArray(server.urls) ? server.urls : [server.urls];
	return urls.some((u) => /^turns?:/i.test(u));
}

export function iceReceiptTime() {
	return { wall: Date.now(), monotonic: performance.now() };
}

// Rooms issue one-hour logins. Allow ten minutes for setup without comparing the two clocks.
export function turnLoginEnds(servers: RTCIceServer[], receivedAt: ReturnType<typeof iceReceiptTime> | undefined): boolean {
	// The wall clock can move back, and the monotonic clock can pause during sleep.
	const age = receivedAt ? Math.max(Date.now() - receivedAt.wall, performance.now() - receivedAt.monotonic) : Infinity;
	return age >= 50 * 60_000 &&
		servers.some((s) => isTurnIceServer(s) && /^\d+:/.test(s.username ?? ''));
}

export function isUdpTurnUrl(url: string): boolean {
	return /^turn:/i.test(url) && !/[?&]transport=tcp\b/i.test(url);
}

export function isTcpOrTlsTurnUrl(url: string): boolean {
	return /^turns:/i.test(url) || (/^turn:/i.test(url) && /[?&]transport=tcp\b/i.test(url));
}

export function hasTurnServer(servers: RTCIceServer[]): boolean {
	return servers.some(isTurnIceServer);
}

export function hasUdpTurnServer(servers: RTCIceServer[]): boolean {
	return servers.some((s) => {
		const urls = Array.isArray(s.urls) ? s.urls : [s.urls];
		return urls.some(isUdpTurnUrl);
	});
}

export function hasTcpOrTlsTurnServer(servers: RTCIceServer[]): boolean {
	return servers.some((s) => {
		const urls = Array.isArray(s.urls) ? s.urls : [s.urls];
		return urls.some(isTcpOrTlsTurnUrl);
	});
}

export async function queryLocalNetworkPermissionState(): Promise<LocalNetworkPermissionState> {
	if (typeof navigator === 'undefined' || !navigator.permissions?.query) {
		return 'unsupported';
	}
	for (const name of ['local-network', 'local-network-access'] as const) {
		try {
			const status = await navigator.permissions.query({
				name: name as unknown as PermissionName
			});
			if (status.state === 'granted' || status.state === 'prompt' || status.state === 'denied') {
				return status.state;
			}
		} catch {
			// Browser does not implement this permission name
		}
	}
	return 'unsupported';
}

export function buildRtcConfiguration(
	allIceServers: RTCIceServer[],
	fallbackEnabled: boolean,
	includeTcpTurn: boolean
): RTCConfiguration {
	let selectedServers: RTCIceServer[];
	let transportPolicy: RTCIceTransportPolicy = 'all';
	if (!fallbackEnabled) {
		// Direct-only mode: STUN only (never TURN)
		selectedServers = [];
		for (const s of allIceServers) {
			const urls = (Array.isArray(s.urls) ? s.urls : [s.urls]).filter((u) => /^stuns?:/i.test(u));
			if (urls.length > 0) selectedServers.push({ urls });
		}
	} else if (!includeTcpTurn && hasUdpTurnServer(allIceServers)) {
		// Stage 1 — Simultaneous ICE: gather host/LAN + STUN + UDP TURN in parallel.
		// Excludes TCP/TLS TURN initially so ICE never accidentally nominates TCP TURN on healthy UDP links.
		selectedServers = [];
		for (const s of allIceServers) {
			const urls = (Array.isArray(s.urls) ? s.urls : [s.urls]).filter(
				(u) => /^stuns?:/i.test(u) || isUdpTurnUrl(u)
			);
			if (urls.length > 0) selectedServers.push({ ...s, urls });
		}
	} else if (includeTcpTurn && hasTcpOrTlsTurnServer(allIceServers)) {
		// Stage 2 — Symmetric TURN TCP/TLS fallback (ONLY after Stage 1 LAN/P2P/UDP-TURN failed):
		// Forces BOTH peers onto TCP/TLS TURN relay so BOTH internet legs get native BBR + fq dynamic pacing.
		selectedServers = [];
		for (const s of allIceServers) {
			const urls = (Array.isArray(s.urls) ? s.urls : [s.urls]).filter(isTcpOrTlsTurnUrl);
			if (urls.length > 0) selectedServers.push({ ...s, urls });
		}
		transportPolicy = 'relay';
	} else {
		selectedServers = allIceServers;
	}
	return {
		iceServers: selectedServers,
		iceTransportPolicy: transportPolicy,
		bundlePolicy: 'max-bundle',
		rtcpMuxPolicy: 'require',
		iceCandidatePoolSize: 0
	};
}
