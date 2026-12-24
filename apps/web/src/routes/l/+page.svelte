<script lang="ts">
	import { onMount } from 'svelte';
	import { appPath } from '@lib/paths';
	import {
		apiRequest,
		ApiClientError,
		formatDuration,
		getApiBaseUrl,
		OS_PLATFORMS,
		type PowChallenge,
		type PowSolution
	} from '@lib/api';
	import { parseLinkFragment } from '@lib/crypto/p2pCrypto';
	import SnowflakeIcon from '@lib/components/SnowflakeIcon.svelte';
	import MaterialIcons from '@lib/components/MaterialIcons.svelte';
	import QrModal from '@lib/components/QrModal.svelte';
	import CountryMultiSelect from '@lib/components/CountryMultiSelect.svelte';
	import WorldDotMap, { countryFlag, countryName } from '@lib/components/WorldDotMap.svelte';
	import VisitsAreaChart, { type AreaChartSlot } from '@lib/components/VisitsAreaChart.svelte';
	import RadarChart, { type RadarAxisItem } from '@lib/components/RadarChart.svelte';
	import { t } from '@lib/i18n';

	type ViewState =
		| 'loading'
		| 'http_warning'
		| 'suspicious_warning'
		| 'melted'
		| 'geo_blocked'
		| 'tor_blocked'
		| 'vpn_blocked'
		| 'device_blocked'
		| 'unsafe'
		| 'unavailable'
		| 'pow_fallback'
		| 'manage';

	type AnalyticsGranularity = 'minute' | 'hour' | 'day';
	type ChartRange = 'minute_60' | 'hour_24' | 'day_7' | 'day_30';
	type RadarTab = 'os' | 'browsers' | 'devices';

	interface LinkInfo {
		id: string;
		status: string;
		created_at: string;
		expires_at: string;
		max_expires_at: string;
		remaining_seconds: number;
		max_opens: number | null;
		successful_opens: number;
		remaining_opens: number | null;
		geo_allow_countries: string[];
		geo_block_countries: string[];
		block_tor: boolean;
		block_vpn: boolean;
		allowed_os: string[];
		reputation_verdict: string;
	}

	interface TimeseriesPoint {
		bucket_start?: string;
		bucket_hour: string;
		successful_opens: number;
		blocked_requests: number;
	}

	interface AnalyticsSummary {
		granularity?: AnalyticsGranularity;
		total_successful_opens: number;
		allowed_requests: number;
		blocked_requests: number;
		rejected_bot_requests: number;
		direct_traffic: number;
		timeseries: TimeseriesPoint[];
		countries: Array<{ label: string; count: number }>;
		operating_systems: Array<{ label: string; count: number }>;
		browsers: Array<{ label: string; count: number }>;
		devices: Array<{ label: string; count: number }>;
		referrers: Array<{ label: string; count: number }>;
		attribution: Array<{ label: string; count: number }>;
	}

	const CHART_RANGES: Array<{
		id: ChartRange;
		label: string;
		granularity: AnalyticsGranularity;
		caption: string;
	}> = [
		{ id: 'minute_60', label: '1h · Min', granularity: 'minute', caption: 'Last 60 minutes' },
		{ id: 'hour_24', label: '24h · Hr', granularity: 'hour', caption: 'Last 24 hours' },
		{ id: 'day_7', label: '7 Days', granularity: 'day', caption: 'Last 7 days (UTC)' },
		{ id: 'day_30', label: '30 Days', granularity: 'day', caption: 'Last 30 days (UTC)' }
	];

	const CANONICAL_OS = [
		{ key: 'windows', label: 'Windows' },
		{ key: 'macos', label: 'macOS' },
		{ key: 'linux', label: 'Linux' },
		{ key: 'android', label: 'Android' },
		{ key: 'ios', label: 'iOS' },
		{ key: 'other', label: 'Other' }
	];

	let view: ViewState = 'loading';
	let statusMessage = 'Verifying link integrity...';
	let destinationUrl = '';
	let warningReasons: string[] = [];
	let errorDetail = '';

	// Management mode state
	let linkId = '';
	let csrfToken = '';
	let info: LinkInfo | null = null;
	let analytics: AnalyticsSummary | null = null;
	let chartRange: ChartRange = 'hour_24';
	let radarTab: RadarTab = 'os';
	let selectedCountry: string | null = null;
	let chartLoading = false;
	let rotatedAdminUrl = '';
	let rotating = false;
	let rotationUnanswered = false;
	let mgmtNotice = '';
	let mgmtError = '';
	let qrOpen = false;
	let copiedPublic = false;

	$: publicShareUrl =
		typeof window !== 'undefined' && info ? window.location.origin + appPath(`/l#${info.id}`) : '';

	// Editable policies
	let editGeoAllow: string[] = [];
	let editGeoBlock: string[] = [];
	let editBlockTor = false;
	let editBlockVpn = false;
	let editAllowedOs: string[] = [];
	let saving = false;

	// Fallback PoW state
	let pendingChallenge: PowChallenge | null = null;
	let challengeReceivedAt = 0;
	let powNextNonce = 0;
	let clientSessionId = '';
	let analyticsReqGen = 0;
	// The range the user asked for last. chartRange follows once its figures are here.
	let wantedRange: ChartRange = chartRange;

	// Leaving the page or opening another link ends all work for the current one.
	let visit = new AbortController();
	// Tokens stay with the backend that issued them, also when the user selects another one.
	const apiBase = getApiBaseUrl();
	const request: typeof apiRequest = (path, options) =>
		apiRequest(path, { base: apiBase, signal: visit.signal, ...options });

	onMount(() => {
		void openLink();
		window.addEventListener('hashchange', openLink);
		return () => {
			window.removeEventListener('hashchange', openLink);
			visit.abort();
		};
	});

	async function openLink() {
		visit.abort();
		visit = new AbortController();
		rotatedAdminUrl = mgmtNotice = mgmtError = '';
		rotating = rotationUnanswered = false;
		const parsed = parseLinkFragment(window.location.hash);
		if (!parsed) {
			view = 'melted';
			return;
		}
		linkId = parsed.id;
		const isManageReload = new URLSearchParams(window.location.search).get('manage') === '1';

		if (parsed.adminSecret) {
			await initManagementMode(parsed.id, parsed.adminSecret);
		} else if (isManageReload) {
			await restoreManagementSession(parsed.id);
		} else {
			await initPublicResolve(parsed.id);
		}
	}

	async function initPublicResolve(id: string) {
		const { signal } = visit;
		view = 'loading';
		statusMessage = 'Running anti-bot & safety checks...';

		const rnd = new Uint8Array(12);
		crypto.getRandomValues(rnd);
		clientSessionId = Array.from(rnd, (b) => b.toString(16).padStart(2, '0')).join('');

		try {
			const challenge = await request<PowChallenge>('/api/v1/links/challenge', {
				method: 'POST',
				body: { id, client_session: clientSessionId }
			});
			pendingChallenge = challenge;
			challengeReceivedAt = performance.now();

			const solution = await solvePowInWorker(challenge);
			await submitResolve(id, solution);
		} catch (err) {
			if (signal.aborted) return;
			if (err instanceof Error && err.message === 'POW_TIMEOUT') {
				view = 'pow_fallback';
				return;
			}
			handleResolveError(err);
		}
	}

	async function solvePowInWorker(
		challenge: PowChallenge,
		maxMs = 6000,
		startNonce = 0
	): Promise<PowSolution> {
		if (typeof Worker === 'undefined') {
			throw new Error('POW_TIMEOUT');
		}
		const { signal } = visit;
		signal.throwIfAborted();
		const worker = new Worker(new URL('@lib/workers/pow.worker.ts', import.meta.url), {
			type: 'module'
		});
		return new Promise((resolve, reject) => {
			signal.addEventListener('abort', () => {
				worker.terminate();
				reject(signal.reason);
			}, { once: true });
			worker.onmessage = (e: MessageEvent) => {
				worker.terminate();
				if (typeof e.data?.nextNonce === 'number') {
					powNextNonce = e.data.nextNonce;
				}
				if (e.data.ok) {
					resolve(e.data.solution as PowSolution);
				} else {
					reject(new Error(e.data.error || 'POW_TIMEOUT'));
				}
			};
			worker.onerror = () => {
				worker.terminate();
				reject(new Error('POW_TIMEOUT'));
			};
			worker.postMessage({ challenge, maxMs, startNonce });
		});
	}

	async function handleAccessibleConfirmFallback() {
		if (!pendingChallenge) return;
		const { signal } = visit;
		view = 'loading';
		statusMessage = 'Completing verification...';
		try {
			// A challenge lives 90 s by the clock of the server, and solving it here may take 25 s.
			if (performance.now() - challengeReceivedAt > 60_000) {
				powNextNonce = 0;
				pendingChallenge = await request<PowChallenge>('/api/v1/links/challenge', {
					method: 'POST',
					body: { id: linkId, client_session: clientSessionId }
				});
			}
			const solution = await solvePowInWorker(pendingChallenge, 25000, powNextNonce);
			await submitResolve(linkId, solution);
		} catch (err) {
			if (signal.aborted) return;
			handleResolveError(err);
		}
	}

	async function submitResolve(id: string, pow: PowSolution) {
		const params = new URLSearchParams(window.location.search);
		const attribution: Record<string, string> = {};
		params.forEach((v, k) => {
			attribution[k] = v;
		});

		const { signal } = visit;
		const res = await request<{
			destination_url: string;
			warning_http: boolean;
			warning_suspicious?: boolean;
			warning_reasons?: string[];
		}>(
			'/api/v1/links/resolve',
			{
				method: 'POST',
				body: {
					id,
					pow,
					client_session: clientSessionId,
					referrer: document.referrer || null,
					attribution,
					platform_hint: navigator.platform || null
				}
			}
		);

		signal.throwIfAborted();
		let parsedTarget: URL;
		try {
			parsedTarget = new URL(res.destination_url);
		} catch {
			view = 'unsafe';
			errorDetail = 'Invalid destination URL received.';
			return;
		}
		if (parsedTarget.protocol !== 'https:' && parsedTarget.protocol !== 'http:') {
			view = 'unsafe';
			errorDetail = 'Blocked disallowed destination protocol.';
			return;
		}

		destinationUrl = parsedTarget.toString();
		warningReasons = Array.isArray(res.warning_reasons) ? res.warning_reasons : [];
		if (res.warning_suspicious) {
			view = 'suspicious_warning';
		} else if (res.warning_http || parsedTarget.protocol === 'http:') {
			view = 'http_warning';
		} else {
			window.location.replace(destinationUrl);
		}
	}

	function handleResolveError(err: unknown) {
		if (err instanceof ApiClientError) {
			errorDetail = err.message;
			switch (err.code) {
				case 'GEO_BLOCKED':
					view = 'geo_blocked';
					break;
				case 'TOR_BLOCKED':
					view = 'tor_blocked';
					break;
				case 'VPN_BLOCKED':
					view = 'vpn_blocked';
					break;
				case 'DEVICE_BLOCKED':
					view = 'device_blocked';
					break;
				case 'UNSAFE_DESTINATION':
					view = 'unsafe';
					break;
				case 'POW_INVALID':
					// Too old: the clock of this page may stand still while the device sleeps.
					challengeReceivedAt = -Infinity;
					view = 'pow_fallback';
					break;
				case 'SERVICE_UNAVAILABLE':
				case 'REPUTATION_CHECK_UNAVAILABLE':
				case 'RATE_LIMITED':
					view = 'unavailable';
					break;
				default:
					view = 'melted';
			}
		} else {
			errorDetail = 'Service temporarily unavailable.';
			view = 'unavailable';
		}
	}

	async function initManagementMode(id: string, adminSecret: string) {
		const { signal } = visit;
		view = 'loading';
		statusMessage = 'Authorizing private link management...';
		try {
			const auth = await request<{ csrf_token: string }>('/api/v1/manage/session', {
				method: 'POST',
				body: { id, admin_secret: adminSecret }
			});
			csrfToken = auth.csrf_token;
			try {
				window.sessionStorage.setItem(csrfKey(id), csrfToken);
			} catch {
				// ignore
			}
			// CRITICAL SECURITY RULE: Remove `!ADMIN_SECRET` from address bar immediately via History API,
			// while preserving `?manage=1` so page reloads NEVER fall into public resolution and consume a one-time link!
			window.history.replaceState(null, '', appPath(`/l?manage=1#${id}`));

			await refreshManagementData(id);
			view = 'manage';
		} catch (err) {
			if (signal.aborted) return;
			errorDetail = err instanceof ApiClientError ? err.message : 'Authorization failed.';
			view = 'unavailable';
		}
	}

	function csrfKey(id: string): string {
		return `iced_mgmt_csrf_${apiBase}${id}`;
	}

	async function restoreManagementSession(id: string) {
		const { signal } = visit;
		view = 'loading';
		statusMessage = 'Restoring private link management session...';
		try {
			try {
				csrfToken = window.sessionStorage.getItem(csrfKey(id)) || '';
			} catch {
				csrfToken = '';
			}
			await refreshManagementData(id);
			view = 'manage';
		} catch (err) {
			if (signal.aborted) return;
			errorDetail =
				err instanceof ApiClientError
					? `${err.message} Re-open your private management link (!ADMIN_SECRET) to authenticate again.`
					: 'Management session expired. Re-open your private management link to authenticate again.';
			view = 'unavailable';
		}
	}

	function granularityForRange(range: ChartRange): AnalyticsGranularity {
		return CHART_RANGES.find((r) => r.id === range)?.granularity ?? 'hour';
	}

	/** Load the figures for a range. Only the newest request may change the chart. */
	async function loadAnalytics(id: string, range: ChartRange) {
		const reqId = ++analyticsReqGen;
		wantedRange = range;
		chartLoading = true;
		try {
			const res = await request<AnalyticsSummary>(
				`/api/v1/manage/links/${id}/analytics?granularity=${granularityForRange(range)}`
			);
			if (reqId !== analyticsReqGen) return;
			analytics = res;
			chartRange = range;
		} catch (err) {
			if (reqId !== analyticsReqGen) return;
			wantedRange = chartRange;
			throw err;
		} finally {
			if (reqId === analyticsReqGen) chartLoading = false;
		}
	}

	async function refreshManagementData(id: string, initDraft = true) {
		const [linkRes] = await Promise.all([
			request<LinkInfo>(`/api/v1/manage/links/${id}`),
			loadAnalytics(id, wantedRange)
		]);
		info = linkRes;
		if (initDraft) {
			editGeoAllow = [...linkRes.geo_allow_countries];
			editGeoBlock = [...linkRes.geo_block_countries];
			editBlockTor = linkRes.block_tor;
			editBlockVpn = linkRes.block_vpn;
			editAllowedOs = [...linkRes.allowed_os];
		}
	}

	async function selectChartRange(range: ChartRange) {
		if (!info) return;
		if (analytics && granularityForRange(chartRange) === granularityForRange(range)) {
			// The figures are already here. Drop a request for another range.
			analyticsReqGen += 1;
			chartLoading = false;
			chartRange = wantedRange = range;
			return;
		}
		try {
			await loadAnalytics(info.id, range);
		} catch (err) {
			mgmtError = err instanceof ApiClientError ? err.message : 'Failed to load analytics.';
		}
	}

	async function refreshAnalyticsOnly() {
		if (!info) return;
		try {
			await refreshManagementData(info.id, false);
		} catch (err) {
			mgmtError = err instanceof ApiClientError ? err.message : 'Failed to refresh analytics.';
		}
	}

	async function copyPublicLink() {
		if (!publicShareUrl) return;
		try {
			await navigator.clipboard.writeText(publicShareUrl);
			copiedPublic = true;
			setTimeout(() => (copiedPublic = false), 1800);
		} catch {
			mgmtError = 'Unable to access clipboard.';
		}
	}

	function buildChartSlots(summary: AnalyticsSummary | null, range: ChartRange): AreaChartSlot[] {
		const byBucket = new Map<number, { opens: number; blocked: number }>();
		if (summary) {
			for (const pt of summary.timeseries) {
				const raw = pt.bucket_start ?? pt.bucket_hour;
				const parsed = Date.parse(raw);
				if (Number.isNaN(parsed)) continue;
				let key: number;
				if (range === 'minute_60') {
					key = Math.floor(parsed / 60_000) * 60_000;
				} else if (range === 'hour_24') {
					key = Math.floor(parsed / 3_600_000) * 3_600_000;
				} else {
					const d = new Date(parsed);
					key = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
				}
				const cur = byBucket.get(key) ?? { opens: 0, blocked: 0 };
				cur.opens += pt.successful_opens;
				cur.blocked += pt.blocked_requests;
				byBucket.set(key, cur);
			}
		}

		const nowMs = Date.now();
		const slots: AreaChartSlot[] = [];

		if (range === 'minute_60') {
			const end = Math.floor(nowMs / 60_000) * 60_000;
			const step = 60_000;
			const count = 60;
			const timeFmt = new Intl.DateTimeFormat(undefined, {
				hour: '2-digit',
				minute: '2-digit',
				hour12: false
			});
			const fullFmt = new Intl.DateTimeFormat(undefined, {
				month: 'short',
				day: 'numeric',
				hour: '2-digit',
				minute: '2-digit',
				hour12: false
			});
			for (let i = count - 1; i >= 0; i--) {
				const ts = end - i * step;
				const idx = count - 1 - i;
				const val = byBucket.get(ts) ?? { opens: 0, blocked: 0 };
				const d = new Date(ts);
				slots.push({
					ts,
					opens: val.opens,
					blocked: val.blocked,
					shortLabel: timeFmt.format(d),
					fullLabel: fullFmt.format(d),
					showTick: idx % 12 === 0 || idx === count - 1
				});
			}
		} else if (range === 'hour_24') {
			const end = Math.floor(nowMs / 3_600_000) * 3_600_000;
			const step = 3_600_000;
			const count = 24;
			const timeFmt = new Intl.DateTimeFormat(undefined, {
				hour: '2-digit',
				minute: '2-digit',
				hour12: false
			});
			const fullFmt = new Intl.DateTimeFormat(undefined, {
				month: 'short',
				day: 'numeric',
				hour: '2-digit',
				minute: '2-digit',
				hour12: false
			});
			for (let i = count - 1; i >= 0; i--) {
				const ts = end - i * step;
				const idx = count - 1 - i;
				const val = byBucket.get(ts) ?? { opens: 0, blocked: 0 };
				const d = new Date(ts);
				slots.push({
					ts,
					opens: val.opens,
					blocked: val.blocked,
					shortLabel: timeFmt.format(d),
					fullLabel: fullFmt.format(d),
					showTick: idx % 4 === 0 || idx === count - 1
				});
			}
		} else {
			const count = range === 'day_7' ? 7 : 30;
			const now = new Date(nowMs);
			const endUtcDay = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
			const step = 86_400_000;
			const shortFmt = new Intl.DateTimeFormat(undefined, {
				month: 'short',
				day: 'numeric',
				timeZone: 'UTC'
			});
			const fullFmt = new Intl.DateTimeFormat(undefined, {
				weekday: 'short',
				month: 'short',
				day: 'numeric',
				year: 'numeric',
				timeZone: 'UTC'
			});
			for (let i = count - 1; i >= 0; i--) {
				const ts = endUtcDay - i * step;
				const idx = count - 1 - i;
				const val = byBucket.get(ts) ?? { opens: 0, blocked: 0 };
				const d = new Date(ts);
				slots.push({
					ts,
					opens: val.opens,
					blocked: val.blocked,
					shortLabel: shortFmt.format(d),
					fullLabel: `${fullFmt.format(d)} (UTC)`,
					showTick: count === 7 ? true : idx % 6 === 0 || idx === count - 1
				});
			}
		}
		return slots;
	}

	function buildRadarItems(summary: AnalyticsSummary | null, tab: RadarTab): RadarAxisItem[] {
		if (!summary) return [];
		if (tab === 'os') {
			const counts = new Map<string, number>();
			for (const o of summary.operating_systems) {
				const k = o.label.toLowerCase();
				counts.set(k, (counts.get(k) ?? 0) + o.count);
			}
			return CANONICAL_OS.map((c) => ({
				label: c.label,
				count: counts.get(c.key) ?? 0
			}));
		}
		if (tab === 'browsers') {
			const base = ['Chrome', 'Safari', 'Firefox', 'Edge', 'Opera', 'Other'];
			const map = new Map<string, number>();
			for (const b of summary.browsers) {
				map.set(b.label, b.count);
			}
			const list: RadarAxisItem[] = summary.browsers.slice(0, 6).map((b) => ({
				label: b.label,
				count: b.count
			}));
			for (const fallback of base) {
				if (list.length >= 6) break;
				if (!list.some((x) => x.label.toLowerCase() === fallback.toLowerCase())) {
					list.push({ label: fallback, count: map.get(fallback) ?? 0 });
				}
			}
			return list;
		}
		// Devices
		const baseDev = ['Desktop', 'Mobile', 'Tablet', 'Other'];
		const devMap = new Map<string, number>();
		for (const d of summary.devices) {
			devMap.set(d.label.toLowerCase(), d.count);
		}
		return baseDev.map((label) => ({
			label,
			count: devMap.get(label.toLowerCase()) ?? 0
		}));
	}

	async function savePolicies() {
		if (!info) return;
		saving = true;
		mgmtError = '';
		mgmtNotice = '';
		try {
			info = await request<LinkInfo>(`/api/v1/manage/links/${info.id}`, {
				method: 'PATCH',
				csrfToken,
				body: {
					geo_allow_countries: editGeoAllow,
					geo_block_countries: editGeoBlock,
					block_tor: editBlockTor,
					block_vpn: editBlockVpn,
					allowed_os: editAllowedOs
				}
			});
			mgmtNotice = 'Access policies updated.';
		} catch (err) {
			mgmtError = err instanceof ApiClientError ? err.message : 'Failed to update policies.';
		} finally {
			saving = false;
		}
	}

	async function togglePause() {
		if (!info) return;
		const nextStatus = info.status === 'active' ? 'paused' : 'active';
		try {
			info = await request<LinkInfo>(`/api/v1/manage/links/${info.id}`, {
				method: 'PATCH',
				csrfToken,
				body: { status: nextStatus }
			});
			mgmtNotice = nextStatus === 'paused' ? 'Link temporarily paused.' : 'Link reactivated.';
		} catch (err) {
			mgmtError = err instanceof ApiClientError ? err.message : 'Failed to toggle status.';
		}
	}

	async function rotateAdminKey() {
		// One at a time: only the key of the last rotation works.
		if (!info || rotating) return;
		const { signal } = visit;
		rotating = true;
		mgmtError = '';
		mgmtNotice = '';
		try {
			const res = await request<{ admin_url: string; admin_secret: string }>(
				`/api/v1/manage/links/${info.id}/rotate-key`,
				{ method: 'POST', csrfToken }
			);
			rotatedAdminUrl = res.admin_url;
			rotationUnanswered = false;
			mgmtNotice =
				'Key rotated. The old private link and all other management sessions no longer work. Save the new link below.';
		} catch (err) {
			if (signal.aborted) return;
			if (err instanceof ApiClientError && err.status < 500) {
				mgmtError = err.message;
			} else {
				// The server may have changed the key all the same.
				rotatedAdminUrl = '';
				rotationUnanswered = true;
			}
		} finally {
			if (!signal.aborted) rotating = false;
		}
	}

	async function deleteLink() {
		if (!info) return;
		if (!confirm('Permanently delete this link, its destination URL, and all analytics?')) return;
		try {
			await request(`/api/v1/manage/links/${info.id}`, {
				method: 'DELETE',
				csrfToken
			});
			view = 'melted';
		} catch (err) {
			mgmtError = err instanceof ApiClientError ? err.message : 'Failed to delete link.';
		}
	}

	$: chartSlots = buildChartSlots(analytics, chartRange);
	$: windowOpens = chartSlots.reduce((acc, s) => acc + s.opens, 0);
	$: windowBlocked = chartSlots.reduce((acc, s) => acc + s.blocked, 0);
	$: activeRangeMeta = CHART_RANGES.find((r) => r.id === chartRange) ?? CHART_RANGES[1];
	$: radarItems = buildRadarItems(analytics, radarTab);
	$: topCountries = analytics ? analytics.countries.slice(0, 5) : [];
	$: countryDenom = Math.max(
		1,
		analytics?.total_successful_opens ||
			topCountries.reduce((acc, c) => acc + c.count, 0)
	);
	// Rejected bots are already counted inside `blocked_requests`; never double-count them!
	$: totalRequests = analytics
		? analytics.allowed_requests + analytics.blocked_requests
		: 0;
	$: allowedPct =
		totalRequests > 0 && analytics
			? Math.round((analytics.allowed_requests / totalRequests) * 100)
			: 100;
</script>

{#if view === 'loading'}
	<section class="state-card surface-panel">
		<div class="spin"><SnowflakeIcon size={38} /></div>
		<h1>iced.cloud</h1>
		<p class="muted">{statusMessage}</p>
	</section>
{:else if view === 'suspicious_warning'}
	<section class="state-card surface-panel">
		<h1 style="color:var(--warning, #f59e0b)">Potentially Risky Destination</h1>
		<div class="alert alert-warning">
			This link triggered automated security risk heuristics. Verify the destination domain carefully
			before continuing.
			{#if warningReasons.length > 0}
				<ul style="margin:0.5rem 0 0 1.2rem;text-align:left">
					{#each warningReasons as reason}
						<li>{reason}</li>
					{/each}
				</ul>
			{/if}
		</div>
		<code class="mono-id url-preview">{destinationUrl}</code>
		<div class="row">
			<a href={appPath('/')} class="btn btn-primary">Return to safety</a>
			<a href={destinationUrl} rel="noopener noreferrer" class="btn">
				Continue at your own risk →
			</a>
		</div>
	</section>
{:else if view === 'http_warning'}
	<section class="state-card surface-panel">
		<h1>Unencrypted HTTP Destination</h1>
		<div class="alert alert-warning">
			This destination uses plain <strong>HTTP</strong> instead of HTTPS. Traffic to the target site
			is not encrypted in transit.
		</div>
		<code class="mono-id url-preview">{destinationUrl}</code>
		<div class="row">
			<a href={appPath('/')} class="btn">Cancel</a>
			<a href={destinationUrl} rel="noopener noreferrer" class="btn btn-primary">
				Continue to HTTP Site →
			</a>
		</div>
	</section>
{:else if view === 'melted'}
	<section class="state-card surface-panel">
		<SnowflakeIcon size={38} />
		<h1>{t('links.meltedTitle')}</h1>
		<p class="muted">{t('links.meltedSubtitle')}</p>
		<a href={appPath('/')} class="btn btn-primary">Create a new link</a>
	</section>
{:else if view === 'geo_blocked'}
	<section class="state-card surface-panel">
		<h1>{t('links.geoBlocked')}</h1>
		<p class="muted">Geographic access restrictions prevent opening this link from your region.</p>
		<a href={appPath('/')} class="btn">Return to iced.cloud</a>
	</section>
{:else if view === 'tor_blocked' || view === 'vpn_blocked' || view === 'device_blocked'}
	<section class="state-card surface-panel">
		<h1>Access Restricted</h1>
		<p class="muted">{errorDetail}</p>
		<a href={appPath('/')} class="btn">Return to iced.cloud</a>
	</section>
{:else if view === 'unsafe'}
	<section class="state-card surface-panel">
		<h1 style="color:var(--error)">Unsafe Destination Blocked</h1>
		<p class="muted">
			{errorDetail || 'This link was flagged as phishing or malware and has been disabled.'}
		</p>
		<a href={appPath('/')} class="btn">Return to safety</a>
	</section>
{:else if view === 'pow_fallback'}
	<section class="state-card surface-panel">
		<h1>Confirm Link Resolution</h1>
		<p class="muted">
			Your device took longer than expected to complete automatic anti-bot verification.
		</p>
		<button type="button" class="btn btn-primary" on:click={handleAccessibleConfirmFallback}>
			Continue to link
		</button>
	</section>
{:else if view === 'unavailable'}
	<section class="state-card surface-panel">
		<h1>Service Temporarily Unavailable</h1>
		<p class="muted">{errorDetail || 'Unable to verify request at this time.'}</p>
		<a href={appPath('/')} class="btn">Return to iced.cloud</a>
	</section>
{:else if view === 'manage' && info && analytics}
	<section class="dash-wrap">
		<!-- Compact Top Action Bar -->
		<header class="dash-topbar">
			<div class="dash-identity">
				<div class="dash-title-row">
					<span class="status-pill" class:active={info.status === 'active'}>
						<span class="status-dot"></span>
						{info.status.toUpperCase()}
					</span>
					<h1 class="dash-id">
						Link <span class="mono-id">#{info.id}</span>
					</h1>
				</div>
				<p class="dash-sub">
					<span>{formatDuration(info.remaining_seconds)} remaining</span>
					<span class="sub-sep">·</span>
					{#if info.remaining_opens !== null}
						<span>{info.remaining_opens} / {info.max_opens} opens left</span>
					{:else}
						<span>Unlimited opens within lifetime</span>
					{/if}
					<span class="sub-sep">·</span>
					<span>Aggregated privacy-first metrics</span>
				</p>
			</div>

			<div class="dash-actions">
				<button type="button" class="btn md-btn-tonal btn-sm" on:click={copyPublicLink}>
					<MaterialIcons name={copiedPublic ? 'check' : 'copy'} size={16} />
					<span>{copiedPublic ? 'Copied' : 'Copy Link'}</span>
				</button>
				<button type="button" class="btn md-btn-tonal btn-sm" on:click={() => (qrOpen = true)}>
					<MaterialIcons name="qr" size={16} />
					<span>QR</span>
				</button>
				<button type="button" class="btn btn-sm" on:click={togglePause}>
					<MaterialIcons name={info.status === 'active' ? 'pause' : 'play'} size={15} />
					<span>{info.status === 'active' ? 'Pause' : 'Resume'}</span>
				</button>
				<button type="button" class="btn btn-sm" disabled={rotating} on:click={rotateAdminKey} title="Rotate private admin key">
					<MaterialIcons name="key" size={15} />
					<span>Rotate</span>
				</button>
				<button type="button" class="btn btn-danger btn-sm" on:click={deleteLink}>
					<MaterialIcons name="delete" size={15} />
					<span>Delete</span>
				</button>
				<button
					type="button"
					class="md-icon-btn"
					title="Refresh analytics"
					aria-label="Refresh analytics"
					on:click={refreshAnalyticsOnly}
				>
					<MaterialIcons name="refresh" size={18} />
				</button>
			</div>
		</header>

		<QrModal
			open={qrOpen}
			url={publicShareUrl}
			title={`Link #${info.id}`}
			subtitle="Scan to open public link"
			filename={`iced-link-${info.id}.svg`}
			onClose={() => (qrOpen = false)}
		/>

		{#if mgmtNotice}
			<div class="alert alert-success" role="status">{mgmtNotice}</div>
		{/if}
		{#if mgmtError}
			<div class="alert alert-error" role="alert">{mgmtError}</div>
		{/if}
		{#if rotationUnanswered}
			<div class="alert alert-warning" role="alert">
				The server did not answer, so your private link may no longer work. Press Rotate again to get a new one
				before you leave this page.
			</div>
		{/if}
		{#if rotatedAdminUrl}
			<div class="alert alert-warning">
				<div>
					<strong>New Private Management Link (save now):</strong><br />
					<code class="mono-id">{rotatedAdminUrl}</code>
				</div>
			</div>
		{/if}

		<!-- HERO CARD: Dotted World Map + Top Countries (Dribbble top panel) -->
		<article class="exec-card hero-card">
			<div class="card-head">
				<div class="card-title-group">
					<h2 class="card-title">Geographic Reach</h2>
					<span
						class="info-dot"
						title="Server-side MaxMind GeoLite2 country breakdown. Raw IP addresses are never stored."
						aria-label="About Geographic Reach"
					>
						i
					</span>
				</div>
				<nav class="inline-tabs" aria-label="Analytics timeframe">
					{#each CHART_RANGES as r}
						<button
							type="button"
							class="inline-tab"
							class:active={chartRange === r.id}
							aria-pressed={chartRange === r.id}
							on:click={() => selectChartRange(r.id)}
						>
							{r.label}
						</button>
					{/each}
				</nav>
			</div>

			<div class="hero-grid">
				<div class="hero-map-col">
					<WorldDotMap
						countries={analytics.countries}
						totalOpens={analytics.total_successful_opens}
						activeCode={selectedCountry}
						onSelect={(code) => (selectedCountry = code)}
					/>
				</div>

				<div class="hero-list-col">
					{#if topCountries.length > 0}
						{#each topCountries as item (item.label)}
							{@const code = item.label.toUpperCase()}
							{@const pct = Math.round((item.count / countryDenom) * 100)}
							<button
								type="button"
								class="country-row"
								class:active={selectedCountry === code}
								on:mouseenter={() => (selectedCountry = code)}
								on:focus={() => (selectedCountry = code)}
								on:click={() => (selectedCountry = code)}
							>
								<div class="country-row-top">
									<span class="country-title">
										<span class="c-flag" aria-hidden="true">{countryFlag(code)}</span>
										<span>{countryName(code)}</span>
									</span>
									<span class="c-pct-pill">{pct}%</span>
								</div>
								<div class="country-row-body">
									<div class="c-stat">
										<span class="c-stat-label">Opens</span>
										<strong class="c-stat-val">{item.count.toLocaleString()}</strong>
									</div>
									<div class="c-stat">
										<span class="c-stat-label">Code</span>
										<strong class="c-stat-val mono-id">{code}</strong>
									</div>
									<div class="c-bar-wrap" aria-hidden="true">
										<div class="c-bar-track">
											<div class="c-bar-fill" style={`width:${Math.max(4, pct)}%`}></div>
										</div>
									</div>
								</div>
							</button>
						{/each}
					{:else}
						<div class="empty-list">
							<p class="empty-title">Waiting for first visits</p>
							<p class="muted">
								Once visitors open <span class="mono-id">#{info.id}</span>, their countries will
								appear here and light up on the map.
							</p>
						</div>
					{/if}
				</div>
			</div>
		</article>

		<!-- SECOND ROW: Visit Trends Area Chart + Platform Distribution Radar (Dribbble bottom 2 cards) -->
		<div class="bento-2">
			<article class="exec-card trends-card">
				<div class="card-head">
					<div class="card-title-group">
						<h2 class="card-title">Visit Trends</h2>
						<span
							class="info-dot"
							title="Time-series opens and blocked attempts at minute, hour, or daily granularity."
							aria-label="About Visit Trends"
						>
							i
						</span>
					</div>
					<nav class="inline-tabs" aria-label="Chart granularity">
						{#each CHART_RANGES as r}
							<button
								type="button"
								class="inline-tab"
								class:active={chartRange === r.id}
								aria-pressed={chartRange === r.id}
								on:click={() => selectChartRange(r.id)}
							>
								{r.label}
							</button>
						{/each}
					</nav>
				</div>

				<div class="trends-body">
					<div class="trends-kpi">
						<span class="kpi-eyebrow">Total Opens</span>
						<strong class="kpi-big">{analytics.total_successful_opens.toLocaleString()}</strong>
						<span class="kpi-pill">{allowedPct}% allowed</span>
						<p class="kpi-caption">
							{activeRangeMeta.caption}: <strong>{windowOpens}</strong> opens
							{#if windowBlocked > 0}
								· <strong>{windowBlocked}</strong> blocked
							{/if}
						</p>
						<div class="kpi-micro-grid">
							<div class="micro-item">
								<span>Blocked</span>
								<strong>{analytics.blocked_requests}</strong>
							</div>
							<div class="micro-item">
								<span>Bots</span>
								<strong>{analytics.rejected_bot_requests}</strong>
							</div>
							<div class="micro-item">
								<span>Direct</span>
								<strong>{analytics.direct_traffic}</strong>
							</div>
						</div>
					</div>

					<div class="trends-chart">
						<VisitsAreaChart slots={chartSlots} loading={chartLoading} />
					</div>
				</div>
			</article>

			<article class="exec-card radar-card">
				<div class="card-head">
					<div class="card-title-group">
						<h2 class="card-title">Platform Profile</h2>
						<span
							class="info-dot"
							title="Heuristic OS, browser, and device breakdown from standard headers. No invasive fingerprinting."
							aria-label="About Platform Profile"
						>
							i
						</span>
					</div>
					<nav class="inline-tabs" aria-label="Platform dimension">
						<button
							type="button"
							class="inline-tab"
							class:active={radarTab === 'os'}
							aria-pressed={radarTab === 'os'}
							on:click={() => (radarTab = 'os')}
						>
							OS
						</button>
						<button
							type="button"
							class="inline-tab"
							class:active={radarTab === 'browsers'}
							aria-pressed={radarTab === 'browsers'}
							on:click={() => (radarTab = 'browsers')}
						>
							Browsers
						</button>
						<button
							type="button"
							class="inline-tab"
							class:active={radarTab === 'devices'}
							aria-pressed={radarTab === 'devices'}
							on:click={() => (radarTab = 'devices')}
						>
							Devices
						</button>
					</nav>
				</div>

				<div class="radar-body">
					<RadarChart items={radarItems} />
				</div>
			</article>
		</div>

		<!-- THIRD ROW: Traffic Sources & Live Access Policies -->
		<div class="bento-2">
			<article class="exec-card">
				<div class="card-head">
					<div class="card-title-group">
						<h2 class="card-title">Referrers &amp; Attribution</h2>
					</div>
					<span class="muted-tag">{analytics.direct_traffic} direct</span>
				</div>

				<div class="source-list">
					{#each analytics.referrers as item}
						<div class="source-row">
							<span class="source-name">{item.label}</span>
							<strong class="mono-id">{item.count}</strong>
						</div>
					{/each}
					{#each analytics.attribution as item}
						<div class="source-row">
							<span class="source-name mono-id">{item.label}</span>
							<strong class="mono-id">{item.count}</strong>
						</div>
					{/each}
					{#if analytics.referrers.length === 0 && analytics.attribution.length === 0}
						<p class="muted">All recorded visits are direct or stripped of referrer headers.</p>
					{/if}
				</div>
			</article>

			<article class="exec-card">
				<div class="card-head">
					<div class="card-title-group">
						<h2 class="card-title">Access Policies</h2>
					</div>
					<button type="button" class="btn btn-primary btn-sm" disabled={saving} on:click={savePolicies}>
						{saving ? 'Saving...' : 'Save Changes'}
					</button>
				</div>

				<div class="policy-geo">
					<CountryMultiSelect
						label="Allow only these countries"
						selected={editGeoAllow}
						disabled={editGeoBlock.length > 0}
						disabledPlaceholder="Clear blocked countries to enable"
						onChange={(next) => (editGeoAllow = next)}
					/>
					<CountryMultiSelect
						label="Block these countries"
						selected={editGeoBlock}
						disabled={editGeoAllow.length > 0}
						disabledPlaceholder="Clear allowed countries to enable"
						onChange={(next) => (editGeoBlock = next)}
					/>
				</div>

				<div class="policy-switches">
					<label class="md-switch-row">
						<span class="md-switch-copy">
							<span class="md-switch-title">Block Tor exit nodes</span>
						</span>
						<span class="md-switch">
							<input type="checkbox" role="switch" bind:checked={editBlockTor} />
							<span class="md-switch-track"><span class="md-switch-thumb"></span></span>
						</span>
					</label>
					<label class="md-switch-row">
						<span class="md-switch-copy">
							<span class="md-switch-title">Block VPNs</span>
						</span>
						<span class="md-switch">
							<input type="checkbox" role="switch" bind:checked={editBlockVpn} />
							<span class="md-switch-track"><span class="md-switch-thumb"></span></span>
						</span>
					</label>
				</div>

				<div class="policy-os">
					{#each OS_PLATFORMS as os}
						<button
							type="button"
							class="md-chip"
							class:selected={editAllowedOs.includes(os.id)}
							aria-pressed={editAllowedOs.includes(os.id)}
							on:click={() => {
								editAllowedOs = editAllowedOs.includes(os.id)
									? editAllowedOs.length > 1
										? editAllowedOs.filter((x) => x !== os.id)
										: editAllowedOs
									: [...editAllowedOs, os.id];
							}}
						>
							{#if editAllowedOs.includes(os.id)}<MaterialIcons name="check" size={14} />{/if}
							<span>{os.label}</span>
						</button>
					{/each}
				</div>
			</article>
		</div>
	</section>
{/if}

<style>
	.state-card {
		max-width: 460px;
		width: 100%;
		padding: 1.85rem 1.75rem;
		text-align: center;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.85rem;
	}
	.state-card h1 {
		font-size: 1.22rem;
		font-weight: 600;
		letter-spacing: -0.02em;
		color: var(--md-on-surface);
	}
	.url-preview {
		word-break: break-all;
		font-size: 0.85rem;
		color: var(--accent-bright);
	}
	.row {
		display: flex;
		gap: 0.65rem;
		flex-wrap: wrap;
		align-items: center;
	}

	/* ==================== Dribbble-inspired Executive Bento Dashboard ==================== */

	.dash-wrap {
		width: 100%;
		max-width: 1120px;
		display: flex;
		flex-direction: column;
		gap: 1.25rem;
	}

	.dash-topbar {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 1rem;
		flex-wrap: wrap;
		padding: 0.25rem 0.2rem;
	}
	.dash-identity {
		display: flex;
		flex-direction: column;
		gap: 0.3rem;
	}
	.dash-title-row {
		display: flex;
		align-items: center;
		gap: 0.7rem;
		flex-wrap: wrap;
	}
	.dash-id {
		font-size: 1.35rem;
		font-weight: 600;
		letter-spacing: -0.02em;
		color: var(--md-on-surface);
	}
	.dash-sub {
		display: flex;
		align-items: center;
		gap: 0.45rem;
		flex-wrap: wrap;
		font-size: 0.84rem;
		color: var(--md-on-surface-variant);
	}
	.sub-sep {
		opacity: 0.4;
	}
	.status-pill {
		display: inline-flex;
		align-items: center;
		gap: 0.38rem;
		padding: 0.2rem 0.65rem;
		border-radius: 999px;
		font-size: 0.7rem;
		font-weight: 600;
		letter-spacing: 0.04em;
		background: var(--md-surface-container-high);
		border: 1px solid var(--md-outline-variant);
		color: var(--md-on-surface-variant);
	}
	.status-pill.active {
		background: var(--md-success-container);
		border-color: rgba(101, 191, 163, 0.35);
		color: var(--success);
	}
	.status-dot {
		width: 6px;
		height: 6px;
		border-radius: 50%;
		background: currentColor;
	}
	.dash-actions {
		display: flex;
		align-items: center;
		gap: 0.45rem;
		flex-wrap: wrap;
	}

	/* Crisp Executive Card */
	.exec-card {
		background: var(--md-surface-container);
		border: 1px solid var(--md-outline-variant);
		border-radius: 20px;
		padding: 1.45rem 1.65rem;
		box-shadow: var(--md-elevation-1);
		display: flex;
		flex-direction: column;
		gap: 1.15rem;
		min-width: 0;
		max-width: 100%;
		overflow: hidden;
	}
	@media (max-width: 640px) {
		.exec-card {
			padding: 1.1rem 1rem;
			border-radius: 16px;
		}
	}
	:global([data-theme='light']) .exec-card {
		background: var(--md-surface);
	}

	.card-head {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.75rem;
		flex-wrap: wrap;
	}
	.card-title-group {
		display: inline-flex;
		align-items: center;
		gap: 0.45rem;
	}
	.card-title {
		font-size: 1.02rem;
		font-weight: 600;
		letter-spacing: -0.015em;
		color: var(--md-primary-bright);
	}
	.info-dot {
		width: 17px;
		height: 17px;
		border-radius: 50%;
		border: 1.25px solid var(--md-outline);
		color: var(--md-on-surface-variant);
		font-size: 0.68rem;
		font-weight: 700;
		display: inline-grid;
		place-items: center;
		cursor: help;
		user-select: none;
	}

	/* Dribbble-style minimal inline text tabs */
	.inline-tabs {
		display: inline-flex;
		align-items: center;
		gap: 0.95rem;
		flex-wrap: wrap;
	}
	.inline-tab {
		border: none;
		background: transparent;
		min-height: var(--target-size);
		padding: 0 0.25rem;
		font-size: 0.82rem;
		font-weight: 500;
		color: var(--md-on-surface-variant);
		position: relative;
		transition: color 150ms var(--md-ease-emphasized);
	}
	.inline-tab:hover {
		color: var(--md-on-surface);
	}
	.inline-tab.active {
		color: var(--md-primary-bright);
		font-weight: 600;
	}
	.inline-tab.active::after {
		content: '';
		position: absolute;
		left: 0;
		right: 0;
		bottom: -2px;
		height: 2px;
		border-radius: 999px;
		background: var(--md-primary-bright);
	}

	/* Hero Map + Countries 60/40 */
	.hero-grid {
		display: grid;
		grid-template-columns: minmax(0, 1.55fr) minmax(260px, 1fr);
		gap: 1.75rem;
		align-items: center;
		min-width: 0;
	}
	.hero-map-col {
		min-width: 0;
		max-width: 100%;
		overflow: hidden;
	}
	@media (max-width: 860px) {
		.hero-grid {
			grid-template-columns: minmax(0, 1fr);
			gap: 1.1rem;
		}
	}
	.hero-list-col {
		display: flex;
		flex-direction: column;
		min-width: 0;
	}
	.country-row {
		width: 100%;
		text-align: left;
		border: none;
		border-bottom: 1px solid var(--md-outline-variant);
		background: transparent;
		padding: 0.72rem 0.55rem;
		border-radius: 10px;
		display: flex;
		flex-direction: column;
		gap: 0.35rem;
		transition: background-color 150ms var(--md-ease-emphasized);
	}
	.country-row:last-child {
		border-bottom: none;
	}
	.country-row:hover,
	.country-row.active {
		background: var(--md-state-hover);
	}
	.country-row-top {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.5rem;
	}
	.country-title {
		display: inline-flex;
		align-items: center;
		gap: 0.45rem;
		font-size: 0.85rem;
		font-weight: 600;
		color: var(--md-on-surface);
	}
	.c-flag {
		font-size: 0.95rem;
		line-height: 1;
	}
	.c-pct-pill {
		font-size: 0.72rem;
		font-weight: 600;
		color: var(--success);
		font-variant-numeric: tabular-nums;
	}
	.country-row-body {
		display: grid;
		grid-template-columns: 58px 54px minmax(80px, 1fr);
		align-items: center;
		gap: 0.75rem;
	}
	.c-stat {
		display: flex;
		flex-direction: column;
	}
	.c-stat-label {
		font-size: 0.69rem;
		color: var(--md-on-surface-variant);
	}
	.c-stat-val {
		font-size: 0.92rem;
		font-weight: 700;
		color: var(--md-on-surface);
		font-variant-numeric: tabular-nums;
	}
	.c-bar-wrap {
		display: flex;
		align-items: center;
	}
	.c-bar-track {
		width: 100%;
		height: 5px;
		border-radius: 999px;
		background: var(--md-surface-container-highest);
		overflow: hidden;
	}
	.c-bar-fill {
		height: 100%;
		border-radius: 999px;
		background: linear-gradient(90deg, var(--md-primary), var(--md-primary-bright));
		transition: width 260ms var(--md-ease-spring);
	}
	.empty-list {
		padding: 1.5rem 0.5rem;
		display: flex;
		flex-direction: column;
		gap: 0.4rem;
	}
	.empty-title {
		font-weight: 600;
		font-size: 0.95rem;
		color: var(--md-on-surface);
	}

	/* Bento 2-column rows */
	.bento-2 {
		display: grid;
		grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.85fr);
		gap: 1.25rem;
	}
	@media (max-width: 900px) {
		.bento-2 {
			grid-template-columns: minmax(0, 1fr);
		}
	}

	/* Trends Card */
	.trends-body {
		display: grid;
		grid-template-columns: minmax(140px, 0.38fr) minmax(0, 1fr);
		gap: 1.1rem;
		align-items: center;
		min-width: 0;
	}
	@media (max-width: 640px) {
		.trends-body {
			grid-template-columns: minmax(0, 1fr);
		}
	}
	.trends-kpi {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: 0.45rem;
	}
	.kpi-eyebrow {
		font-size: 0.82rem;
		font-weight: 600;
		color: var(--md-on-surface);
	}
	.kpi-big {
		font-size: 2.15rem;
		font-weight: 700;
		line-height: 1.05;
		letter-spacing: -0.03em;
		color: var(--md-on-surface);
		font-variant-numeric: tabular-nums;
	}
	.kpi-pill {
		display: inline-flex;
		align-items: center;
		padding: 0.18rem 0.55rem;
		border-radius: 999px;
		font-size: 0.74rem;
		font-weight: 600;
		color: var(--success);
		background: var(--md-success-container);
	}
	.kpi-caption {
		font-size: 0.77rem;
		color: var(--md-on-surface-variant);
		line-height: 1.4;
	}
	.kpi-caption strong {
		color: var(--md-on-surface);
	}
	.kpi-micro-grid {
		width: 100%;
		display: grid;
		grid-template-columns: repeat(3, 1fr);
		gap: 0.4rem;
		margin-top: 0.35rem;
		padding-top: 0.65rem;
		border-top: 1px solid var(--md-outline-variant);
	}
	.micro-item {
		display: flex;
		flex-direction: column;
		gap: 0.1rem;
	}
	.micro-item span {
		font-size: 0.68rem;
		color: var(--md-on-surface-variant);
	}
	.micro-item strong {
		font-size: 0.88rem;
		font-weight: 600;
		color: var(--md-on-surface);
		font-variant-numeric: tabular-nums;
	}

	/* Radar Card */
	.radar-body {
		flex: 1;
		min-width: 0;
		container-type: inline-size;
		display: flex;
		align-items: center;
	}

	/* Sources & Policies */
	.muted-tag {
		font-size: 0.78rem;
		color: var(--md-on-surface-variant);
		padding: 0.18rem 0.58rem;
		border-radius: 999px;
		background: var(--md-surface-container-low);
		border: 1px solid var(--md-outline-variant);
	}
	.source-list {
		display: flex;
		flex-direction: column;
	}
	.source-row {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.75rem;
		padding: 0.52rem 0;
		border-bottom: 1px solid var(--md-outline-variant);
		font-size: 0.86rem;
	}
	.source-row:last-child {
		border-bottom: none;
	}
	.source-name {
		color: var(--md-on-surface);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.policy-geo {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
		gap: 0.75rem;
	}
	.policy-switches {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
		gap: 0.65rem;
	}
	.policy-os {
		display: flex;
		gap: 0.45rem;
		flex-wrap: wrap;
	}
	.muted {
		color: var(--text-secondary);
		font-size: 0.86rem;
	}
</style>
