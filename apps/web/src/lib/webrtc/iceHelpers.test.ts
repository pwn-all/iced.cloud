import { describe, expect, it } from 'vitest';
import {
	buildRtcConfiguration,
	createEmptyIceDiag,
	failedStagesForWinner,
	formatHostDiagReport,
	formatReceiverDiagReport,
	formatRouteBadge,
	hasTcpOrTlsTurnServer,
	hasTurnServer,
	hasUdpTurnServer,
	mapConnTypeToStage,
	recordCandidateDiag
} from './iceHelpers';
import type { TransferTelemetry } from './protocolFrames';

const MIXED_ICE_SERVERS: RTCIceServer[] = [
	{ urls: ['stun:turn.example.com:3478'] },
	{
		urls: [
			'turn:turn.example.com:3478?transport=udp',
			'turn:turn.example.com:3478?transport=tcp',
			'turns:turn.example.com:5349?transport=tcp'
		],
		username: 'u',
		credential: 'p'
	}
];

describe('iceHelpers', () => {
	it('splits direct-only, Stage 1 UDP simultaneous ICE, and Stage 2 TCP/TLS relay cleanly', () => {
		expect(hasTurnServer(MIXED_ICE_SERVERS)).toBe(true);
		expect(hasUdpTurnServer(MIXED_ICE_SERVERS)).toBe(true);
		expect(hasTcpOrTlsTurnServer(MIXED_ICE_SERVERS)).toBe(true);

		const directOnly = buildRtcConfiguration(MIXED_ICE_SERVERS, false, false);
		expect(directOnly.iceTransportPolicy).toBe('all');
		expect(directOnly.iceServers).toEqual([{ urls: ['stun:turn.example.com:3478'] }]);

		const stage1 = buildRtcConfiguration(MIXED_ICE_SERVERS, true, false);
		expect(stage1.iceTransportPolicy).toBe('all');
		expect(stage1.iceServers).toHaveLength(2);
		expect(stage1.iceServers?.[1].urls).toEqual(['turn:turn.example.com:3478?transport=udp']);

		const stage2 = buildRtcConfiguration(MIXED_ICE_SERVERS, true, true);
		expect(stage2.iceTransportPolicy).toBe('relay');
		expect(stage2.iceServers).toHaveLength(1);
		expect(stage2.iceServers?.[0].urls).toEqual([
			'turn:turn.example.com:3478?transport=tcp',
			'turns:turn.example.com:5349?transport=tcp'
		]);
	});

	it('classifies candidates and formats Host/Receiver diagnostic reports accurately', () => {
		const diag = createEmptyIceDiag('host-candidate', true);
		recordCandidateDiag(
			diag,
			'local',
			'candidate:1 1 udp 2122260223 abc.local 51000 typ host generation 0'
		);
		recordCandidateDiag(
			diag,
			'local',
			'candidate:2 1 udp 1686052607 198.51.100.1 51001 typ srflx raddr 0.0.0.0 rport 0'
		);
		recordCandidateDiag(
			diag,
			'remote',
			'candidate:3 1 udp 41885439 203.0.113.5 52000 typ relay raddr 0.0.0.0 rport 0'
		);

		expect(diag.localHost).toBe(1);
		expect(diag.localMdns).toBe(1);
		expect(diag.localSrflx).toBe(1);
		expect(diag.remoteRelay).toBe(1);

		const tel: TransferTelemetry = {
			state: 'transferring',
			transferredBytes: 1024 * 1024,
			totalBytes: 4 * 1024 * 1024,
			progressPercent: 25,
			currentSpeedBps: 2 * 1024 * 1024,
			averageSpeedBps: 1.5 * 1024 * 1024,
			etaSeconds: 2,
			currentFileName: 'archive.tar',
			filesCompleted: 0,
			totalFiles: 1,
			connectionType: 'Direct P2P',
			transportDetail: 'UDP',
			rttMs: 18,
			activeLanes: 4,
			postQuantumActive: true
		};

		expect(formatRouteBadge(tel)).toBe('Direct P2P · UDP · 18 ms · 4 lanes');
		expect(mapConnTypeToStage('Local network', 'turn')).toBe('lan');
		expect(failedStagesForWinner('p2p')).toEqual(['lan']);
		expect(failedStagesForWinner('turn')).toEqual(['lan', 'p2p']);

		const hostReport = formatHostDiagReport(
			{
				peerId: 'p1',
				peerName: 'Alice',
				browserFamily: 'Chrome',
				osLabel: 'Linux',
				stage: 'approved',
				sasCode: '123456',
				connStage: 'p2p',
				failedStages: ['lan'],
				connectedStage: 'p2p',
				stageDeadlineMs: null,
				connError: null,
				iceDiag: diag,
				telemetry: tel
			},
			'active'
		);
		expect(hostReport).toContain('[HOST] peer=Chrome/Linux · wake=active');
		expect(hostReport).toContain('host=1/0 · mDNS=1/0 · srflx=1/0 · relay=0/1');
		expect(hostReport).toContain('Direct P2P · UDP · 18 ms · 4 lanes');

		const rxReport = formatReceiverDiagReport('transferring', tel, diag, 'active');
		expect(rxReport).toContain('[RECEIVER] wake=active · stage=transferring');
		expect(rxReport).toContain('crypto=worker');
	});
});
