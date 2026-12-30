<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { apiRequest, ApiClientError } from '@lib/api';
	import { appPath } from '@lib/paths';
	import MaterialIcons from '@lib/components/MaterialIcons.svelte';
	import SnowflakeIcon from '@lib/components/SnowflakeIcon.svelte';

	type PanelView = 'loading' | 'not_found' | 'login' | 'console';
	type AbuseStatus = 'open' | 'reviewing' | 'actioned' | 'dismissed';
	type AbuseCategory = 'phishing' | 'malware' | 'scam' | 'spam' | 'illegal' | 'other';
	type ModerationAction =
		| 'block_link'
		| 'delete_link'
		| 'mark_reviewing'
		| 'dismiss_all'
		| 'reopen_all';

	interface MeResponse {
		authenticated: boolean;
		csrf_token: string;
	}

	interface LoginResponse {
		csrf_token: string;
		expires_in_secs: number;
	}

	interface DynamicPowSettings {
		create_link_pow_enabled: boolean;
		create_link_pow_difficulty: number;
		abuse_report_pow_enabled: boolean;
		abuse_report_pow_difficulty: number;
		resolve_link_pow_difficulty: number;
		anonymous_link_lifetime_days: number;
		registered_link_lifetime_days: number;
	}

	interface AbuseReportRecord {
		id: string;
		resource_id: string;
		resource_type: string;
		category: string;
		details: string;
		status: AbuseStatus;
		moderator_notes: string;
		created_at: string;
		updated_at: string;
		link_status: string | null;
		link_reputation_verdict: string | null;
	}

	interface AbuseResourceGroup {
		resource_id: string;
		resource_type: string;
		group_status: AbuseStatus;
		total_reports: number;
		open_reports: number;
		reviewing_reports: number;
		actioned_reports: number;
		dismissed_reports: number;
		unique_reporters: number;
		categories: string[];
		details_preview: string;
		details_truncated: boolean;
		latest_moderator_notes: string;
		first_report_at: string;
		last_report_at: string;
		link_status: string | null;
		link_reputation_verdict: string | null;
	}

	interface AbuseStatusCounts {
		open: number;
		reviewing: number;
		actioned: number;
		dismissed: number;
		total: number;
		total_raw_reports: number;
	}

	interface AbuseGroupListPage {
		groups: AbuseResourceGroup[];
		total: number;
		counts: AbuseStatusCounts;
	}

	interface ResourceReportsPage {
		reports: AbuseReportRecord[];
		total: number;
	}

	interface ResourceModerationResult {
		resource_id: string;
		resource_type: string;
		action: string;
		updated_reports: number;
		link_status: string | null;
	}

	interface ExpandedGroupState {
		open: boolean;
		loading: boolean;
		reports: AbuseReportRecord[];
		total: number;
		error: string;
	}

	interface SingleReportDraft {
		status: AbuseStatus;
		notes: string;
		dirty: boolean;
	}

	const MAX_NOTE_LEN = 500;
	const MAX_SEARCH_LEN = 64;
	const HASH_RE = /^[1-9A-HJ-NP-Za-km-z]{32}$/;
	const RESOURCE_ID_RE = /^[1-9A-HJ-NP-Za-km-z]{7}$/;

	const STATUS_OPTIONS: Array<{ value: 'all' | AbuseStatus; label: string }> = [
		{ value: 'open', label: 'Open' },
		{ value: 'reviewing', label: 'Reviewing' },
		{ value: 'actioned', label: 'Actioned' },
		{ value: 'dismissed', label: 'Dismissed' },
		{ value: 'all', label: 'All Statuses' }
	];

	const CATEGORY_OPTIONS: Array<{ value: 'all' | AbuseCategory; label: string }> = [
		{ value: 'all', label: 'All Categories' },
		{ value: 'phishing', label: 'Phishing' },
		{ value: 'malware', label: 'Malware' },
		{ value: 'scam', label: 'Scam / Fraud' },
		{ value: 'spam', label: 'Spam' },
		{ value: 'illegal', label: 'Illegal Content' },
		{ value: 'other', label: 'Other' }
	];

	let adminHash = '';
	let view: PanelView = 'loading';
	let csrfToken = '';

	// Login state
	let loginPassword = '';
	let loggingIn = false;
	let loginError = '';

	const MIN_LINK_LIFETIME_DAYS = 1;
	const MAX_LINK_LIFETIME_DAYS = 3650;

	// Dynamic runtime PoW & link lifetime settings (zero-restart live tuning)
	let powPanelOpen = false;
	let powLoaded = false;
	let powLoadError = '';
	let powSettings: DynamicPowSettings = {
		create_link_pow_enabled: true,
		create_link_pow_difficulty: 16,
		abuse_report_pow_enabled: true,
		abuse_report_pow_difficulty: 18,
		resolve_link_pow_difficulty: 16,
		anonymous_link_lifetime_days: 1,
		registered_link_lifetime_days: 31
	};
	let savingPow = false;

	// Filter state (mandatory strict filters)
	let filterStatus: 'all' | AbuseStatus = 'open';
	let filterCategory: 'all' | AbuseCategory = 'all';
	let filterResourceType: 'all' | 'link' | 'room' = 'all';
	let filterResourceId = '';
	let filterSearch = '';
	let pageLimit = 25;
	let pageOffset = 0;

	// Grouped queue data
	let loadingList = false;
	let listReqGen = 0;
	let groups: AbuseResourceGroup[] = [];
	let totalFiltered = 0;
	let counts: AbuseStatusCounts = {
		open: 0,
		reviewing: 0,
		actioned: 0,
		dismissed: 0,
		total: 0,
		total_raw_reports: 0
	};

	// Per-group moderator note drafts (preserved across refreshes when dirty)
	let groupNotes: Record<string, { text: string; dirty: boolean }> = {};
	// Expandable individual report lists per group key (`link:ahJ2bG3`)
	let expanded: Record<string, ExpandedGroupState> = {};
	// Individual report drafts inside expanded drawers
	let reportDrafts: Record<string, SingleReportDraft> = {};

	let busyKeys: Record<string, boolean> = {};
	let confirmAction: {
		key: string;
		kind: 'delete_link' | 'delete_all_reports' | 'delete_report';
	} | null = null;

	let bannerError = '';
	let bannerSuccess = '';

	function apiBase(): string {
		return `/api/v1/admin/${encodeURIComponent(adminHash)}`;
	}

	function groupKey(resourceType: string, resourceId: string): string {
		return `${resourceType}:${resourceId}`;
	}

	function powEstimateLabel(bits: number): string {
		if (bits <= 12) return '~5 ms';
		if (bits <= 14) return '~25 ms';
		if (bits <= 16) return '~100 ms';
		if (bits <= 18) return '~450 ms';
		if (bits <= 20) return '~1.8 s';
		return '~5+ s';
	}

	function formatTime(iso: string): string {
		const d = new Date(iso);
		if (Number.isNaN(d.getTime())) return iso;
		return d.toLocaleString(undefined, {
			year: 'numeric',
			month: 'short',
			day: '2-digit',
			hour: '2-digit',
			minute: '2-digit'
		});
	}

	function statusPillClass(status: string): string {
		if (status === 'open') return 'status-pill warning';
		if (status === 'reviewing') return 'status-pill accent';
		if (status === 'actioned') return 'status-pill active';
		return 'status-pill';
	}

	function formatLinkStatusLabel(status: string): string {
		if (status === 'blocked_malicious') return 'Blocked (Malicious)';
		if (status === 'active') return 'Active';
		if (status === 'paused') return 'Paused';
		if (status === 'expired') return 'Expired';
		return status;
	}

	function showSuccess(msg: string) {
		bannerSuccess = msg;
		setTimeout(() => {
			if (bannerSuccess === msg) bannerSuccess = '';
		}, 4500);
	}

	function resetConsoleState() {
		csrfToken = '';
		groups = [];
		totalFiltered = 0;
		counts = {
			open: 0,
			reviewing: 0,
			actioned: 0,
			dismissed: 0,
			total: 0,
			total_raw_reports: 0
		};
		groupNotes = {};
		expanded = {};
		reportDrafts = {};
		busyKeys = {};
		confirmAction = null;
		bannerError = '';
		bannerSuccess = '';
		powPanelOpen = false;
		powLoaded = false;
		powLoadError = '';
	}

	function syncGroupNotes(list: AbuseResourceGroup[]) {
		const next: Record<string, { text: string; dirty: boolean }> = { ...groupNotes };
		for (const g of list) {
			const k = groupKey(g.resource_type, g.resource_id);
			if (!next[k] || !next[k].dirty) {
				next[k] = { text: g.latest_moderator_notes ?? '', dirty: false };
			}
		}
		groupNotes = next;
	}

	function syncReportDrafts(list: AbuseReportRecord[]) {
		const next: Record<string, SingleReportDraft> = { ...reportDrafts };
		for (const r of list) {
			if (!next[r.id] || !next[r.id].dirty) {
				next[r.id] = {
					status: r.status,
					notes: r.moderator_notes ?? '',
					dirty: false
				};
			}
		}
		reportDrafts = next;
	}

	function setBusy(key: string, busy: boolean) {
		busyKeys = { ...busyKeys, [key]: busy };
	}

	onMount(async () => {
		adminHash = (page.params.admin_hash ?? '').trim();
		if (!HASH_RE.test(adminHash)) {
			view = 'not_found';
			return;
		}
		try {
			const me = await apiRequest<MeResponse>(`${apiBase()}/me`);
			csrfToken = me.csrf_token;
			view = 'console';
			await Promise.all([loadGroups(), loadPowSettings()]);
		} catch (err) {
			if (err instanceof ApiClientError && err.status === 401) {
				view = 'login';
			} else {
				view = 'not_found';
			}
		}
	});

	async function handleLogin() {
		loginError = '';
		if (!loginPassword) {
			loginError = 'Enter your administrator password.';
			return;
		}
		loggingIn = true;
		try {
			const res = await apiRequest<LoginResponse>(`${apiBase()}/login`, {
				method: 'POST',
				body: { password: loginPassword }
			});
			csrfToken = res.csrf_token;
			loginPassword = '';
			view = 'console';
			await Promise.all([loadGroups(), loadPowSettings()]);
		} catch (err) {
			if (err instanceof ApiClientError && err.status === 404) {
				view = 'not_found';
			} else {
				loginError = err instanceof ApiClientError ? err.message : 'Login failed.';
			}
		} finally {
			loggingIn = false;
		}
	}

	async function handleLogout() {
		let warn = '';
		try {
			const res = await apiRequest<{ logged_out: boolean; server_revoked?: boolean }>(
				`${apiBase()}/logout`,
				{
					method: 'POST',
					csrfToken
				}
			);
			if (res.server_revoked === false) {
				warn = 'Local cookie cleared, but server session revocation could not be confirmed.';
			}
		} catch (err) {
			// The cookie is HttpOnly: only the server can end the session.
			if (!(err instanceof ApiClientError && err.status === 401)) {
				bannerError = 'The server did not confirm the sign-out, so you may still be signed in. Please try again.';
				return;
			}
		}
		resetConsoleState();
		loginError = warn;
		view = 'login';
	}

	async function loadPowSettings() {
		powLoadError = '';
		try {
			powSettings = await apiRequest<DynamicPowSettings>(`${apiBase()}/settings/pow`);
			powLoaded = true;
		} catch (err) {
			powLoaded = false;
			powLoadError =
				err instanceof ApiClientError
					? err.message
					: 'Unable to load current PoW settings. Retry before saving.';
		}
	}

	async function savePowSettings() {
		if (!powLoaded) {
			bannerError = 'Load current runtime settings before saving.';
			return;
		}
		const anonDays = Number(powSettings.anonymous_link_lifetime_days);
		const regDays = Number(powSettings.registered_link_lifetime_days);
		if (
			!Number.isInteger(anonDays) ||
			anonDays < MIN_LINK_LIFETIME_DAYS ||
			anonDays > MAX_LINK_LIFETIME_DAYS ||
			!Number.isInteger(regDays) ||
			regDays < MIN_LINK_LIFETIME_DAYS ||
			regDays > MAX_LINK_LIFETIME_DAYS
		) {
			bannerError = `Link lifetime must be a whole number between ${MIN_LINK_LIFETIME_DAYS} and ${MAX_LINK_LIFETIME_DAYS} days.`;
			return;
		}
		bannerError = '';
		savingPow = true;
		try {
			powSettings = await apiRequest<DynamicPowSettings>(`${apiBase()}/settings/pow`, {
				method: 'PUT',
				csrfToken,
				body: {
					...powSettings,
					anonymous_link_lifetime_days: anonDays,
					registered_link_lifetime_days: regDays
				}
			});
			showSuccess('Live security & link lifetime settings applied immediately (no server restart required).');
		} catch (err) {
			if (err instanceof ApiClientError && err.status === 401) {
				resetConsoleState();
				view = 'login';
				loginError = 'Session expired. Please sign in again.';
			} else {
				bannerError =
					err instanceof ApiClientError ? err.message : 'Failed to update runtime settings.';
			}
		} finally {
			savingPow = false;
		}
	}

	async function loadGroups() {
		bannerError = '';
		const trimmedId = filterResourceId.trim().replace(/^#/, '');
		if (trimmedId && !RESOURCE_ID_RE.test(trimmedId)) {
			bannerError = 'Resource ID filter must be an exact 7-character Base58 ID.';
			return;
		}
		if (filterSearch.length > MAX_SEARCH_LEN) {
			bannerError = `Search query must be ${MAX_SEARCH_LEN} characters or fewer.`;
			return;
		}

		const params = new URLSearchParams();
		params.set('status', filterStatus);
		params.set('category', filterCategory);
		params.set('resource_type', filterResourceType);
		if (trimmedId) params.set('resource_id', trimmedId);
		if (filterSearch.trim()) params.set('q', filterSearch.trim());
		params.set('limit', String(pageLimit));
		params.set('offset', String(pageOffset));

		const reqId = ++listReqGen;
		loadingList = true;
		try {
			const data = await apiRequest<AbuseGroupListPage>(`${apiBase()}/abuse?${params.toString()}`);
			if (reqId !== listReqGen) return; // Ignore stale out-of-order responses
			groups = data.groups;
			totalFiltered = data.total;
			counts = data.counts;
			syncGroupNotes(data.groups);
			confirmAction = null;
		} catch (err) {
			if (reqId !== listReqGen) return;
			if (err instanceof ApiClientError && err.status === 401) {
				resetConsoleState();
				view = 'login';
				loginError = 'Session expired. Please sign in again.';
			} else if (err instanceof ApiClientError && err.status === 404) {
				view = 'not_found';
			} else {
				bannerError = err instanceof ApiClientError ? err.message : 'Failed to load abuse reports.';
			}
		} finally {
			if (reqId === listReqGen) {
				loadingList = false;
			}
		}
	}

	async function fetchExpandedReports(
		resourceType: string,
		resourceId: string,
		append = false
	) {
		const k = groupKey(resourceType, resourceId);
		const prev = expanded[k] ?? { open: true, loading: false, reports: [], total: 0, error: '' };
		const offset = append ? prev.reports.length : 0;

		expanded = {
			...expanded,
			[k]: { ...prev, open: true, loading: true, error: '' }
		};

		try {
			const page = await apiRequest<ResourceReportsPage>(
				`${apiBase()}/abuse/resources/${encodeURIComponent(resourceType)}/${encodeURIComponent(resourceId)}/reports?limit=20&offset=${offset}`
			);
			const merged = append ? [...prev.reports, ...page.reports] : page.reports;
			syncReportDrafts(merged);
			expanded = {
				...expanded,
				[k]: {
					open: true,
					loading: false,
					reports: merged,
					total: page.total,
					error: ''
				}
			};
		} catch (err) {
			if (err instanceof ApiClientError && err.status === 401) {
				resetConsoleState();
				view = 'login';
				loginError = 'Session expired. Please sign in again.';
				return;
			}
			expanded = {
				...expanded,
				[k]: {
					...prev,
					open: true,
					loading: false,
					error: err instanceof ApiClientError ? err.message : 'Failed to load full reports.'
				}
			};
		}
	}

	function toggleExpand(group: AbuseResourceGroup) {
		const k = groupKey(group.resource_type, group.resource_id);
		const cur = expanded[k];
		if (cur?.open) {
			expanded = { ...expanded, [k]: { ...cur, open: false } };
			return;
		}
		void fetchExpandedReports(group.resource_type, group.resource_id, false);
	}

	function applyFilters() {
		pageOffset = 0;
		void loadGroups();
	}

	function resetFilters() {
		filterStatus = 'open';
		filterCategory = 'all';
		filterResourceType = 'all';
		filterResourceId = '';
		filterSearch = '';
		pageOffset = 0;
		void loadGroups();
	}

	function quickFilterStatus(nextStatus: 'all' | AbuseStatus) {
		filterStatus = nextStatus;
		pageOffset = 0;
		void loadGroups();
	}

	async function moderateResource(group: AbuseResourceGroup, action: ModerationAction) {
		bannerError = '';
		const k = groupKey(group.resource_type, group.resource_id);
		const noteText = groupNotes[k]?.text ?? '';
		if (noteText.length > MAX_NOTE_LEN) {
			bannerError = `Moderator notes must be ${MAX_NOTE_LEN} characters or fewer.`;
			return;
		}

		setBusy(k, true);
		try {
			const res = await apiRequest<ResourceModerationResult>(
				`${apiBase()}/abuse/resources/${encodeURIComponent(group.resource_type)}/${encodeURIComponent(group.resource_id)}/moderate`,
				{
					method: 'POST',
					csrfToken,
					body: {
						action,
						moderator_notes: noteText
					}
				}
			);
			confirmAction = null;
			groupNotes = { ...groupNotes, [k]: { text: noteText, dirty: false } };
			const labelMap: Record<ModerationAction, string> = {
				block_link: `Blocked #${res.resource_id} and marked ${res.updated_reports} report(s) actioned.`,
				delete_link: `Deleted link #${res.resource_id} and marked ${res.updated_reports} report(s) actioned.`,
				mark_reviewing: `Marked ${res.updated_reports} report(s) for #${res.resource_id} as reviewing.`,
				dismiss_all: `Dismissed ${res.updated_reports} open report(s) for #${res.resource_id}.`,
				reopen_all: `Reopened ${res.updated_reports} report(s) for #${res.resource_id}.`
			};
			showSuccess(labelMap[action]);
			await loadGroups();
			if (expanded[k]?.open) {
				await fetchExpandedReports(group.resource_type, group.resource_id, false);
			}
		} catch (err) {
			if (err instanceof ApiClientError && err.status === 401) {
				resetConsoleState();
				view = 'login';
				loginError = 'Session expired. Please sign in again.';
			} else {
				bannerError = err instanceof ApiClientError ? err.message : 'Moderation action failed.';
			}
		} finally {
			setBusy(k, false);
		}
	}

	async function deleteAllResourceReports(group: AbuseResourceGroup) {
		bannerError = '';
		const k = groupKey(group.resource_type, group.resource_id);
		setBusy(k, true);
		try {
			const res = await apiRequest<{ deleted: boolean; deleted_count: number }>(
				`${apiBase()}/abuse/resources/${encodeURIComponent(group.resource_type)}/${encodeURIComponent(group.resource_id)}/reports`,
				{
					method: 'DELETE',
					csrfToken
				}
			);
			confirmAction = null;
			const nextExpanded = { ...expanded };
			delete nextExpanded[k];
			expanded = nextExpanded;
			showSuccess(`Deleted ${res.deleted_count} abuse report(s) for #${group.resource_id}.`);
			if (groups.length === 1 && pageOffset > 0) {
				pageOffset = Math.max(0, pageOffset - pageLimit);
			}
			await loadGroups();
		} catch (err) {
			if (err instanceof ApiClientError && err.status === 401) {
				resetConsoleState();
				view = 'login';
				loginError = 'Session expired. Please sign in again.';
			} else {
				bannerError =
					err instanceof ApiClientError ? err.message : 'Failed to delete resource reports.';
			}
		} finally {
			setBusy(k, false);
		}
	}

	async function saveSingleReport(group: AbuseResourceGroup, report: AbuseReportRecord) {
		bannerError = '';
		const draft = reportDrafts[report.id] ?? {
			status: report.status,
			notes: report.moderator_notes,
			dirty: false
		};
		if (draft.notes.length > MAX_NOTE_LEN) {
			bannerError = `Moderator notes must be ${MAX_NOTE_LEN} characters or fewer.`;
			return;
		}
		setBusy(report.id, true);
		try {
			await apiRequest<AbuseReportRecord>(`${apiBase()}/abuse/${encodeURIComponent(report.id)}`, {
				method: 'PATCH',
				csrfToken,
				body: {
					status: draft.status,
					moderator_notes: draft.notes
				}
			});
			reportDrafts = {
				...reportDrafts,
				[report.id]: { ...draft, dirty: false }
			};
			showSuccess(`Saved report #${report.id.slice(0, 8)}.`);
			await Promise.all([
				loadGroups(),
				fetchExpandedReports(group.resource_type, group.resource_id, false)
			]);
		} catch (err) {
			if (err instanceof ApiClientError && err.status === 401) {
				resetConsoleState();
				view = 'login';
				loginError = 'Session expired. Please sign in again.';
			} else {
				bannerError =
					err instanceof ApiClientError ? err.message : 'Failed to update abuse report.';
			}
		} finally {
			setBusy(report.id, false);
		}
	}

	async function deleteSingleReport(group: AbuseResourceGroup, report: AbuseReportRecord) {
		bannerError = '';
		setBusy(report.id, true);
		try {
			await apiRequest<{ deleted: boolean }>(
				`${apiBase()}/abuse/${encodeURIComponent(report.id)}`,
				{
					method: 'DELETE',
					csrfToken
				}
			);
			confirmAction = null;
			showSuccess(`Deleted report #${report.id.slice(0, 8)}.`);
			await loadGroups();
			const k = groupKey(group.resource_type, group.resource_id);
			if (expanded[k]?.open) {
				await fetchExpandedReports(group.resource_type, group.resource_id, false);
			}
		} catch (err) {
			if (err instanceof ApiClientError && err.status === 401) {
				resetConsoleState();
				view = 'login';
				loginError = 'Session expired. Please sign in again.';
			} else {
				bannerError =
					err instanceof ApiClientError ? err.message : 'Failed to delete abuse report.';
			}
		} finally {
			setBusy(report.id, false);
		}
	}

	function prevPage() {
		if (pageOffset <= 0) return;
		pageOffset = Math.max(0, pageOffset - pageLimit);
		void loadGroups();
	}

	function nextPage() {
		if (pageOffset + pageLimit >= totalFiltered) return;
		pageOffset += pageLimit;
		void loadGroups();
	}
</script>

<svelte:head>
	<title>{view === 'console' ? 'Abuse Moderation · iced.cloud' : 'iced.cloud'}</title>
	<meta name="robots" content="noindex, nofollow" />
</svelte:head>

{#if view === 'loading'}
	<section class="err-panel exec-card" aria-busy="true">
		<div class="icon">
			<SnowflakeIcon size={28} />
		</div>
		<p class="muted">Loading...</p>
	</section>
{:else if view === 'not_found'}
	<section class="err-panel exec-card">
		<span class="status-pill"><span class="status-dot"></span>HTTP 404</span>
		<div class="icon">
			<SnowflakeIcon size={32} />
		</div>
		<h1>Page not found</h1>
		<p class="muted">This page does not exist or has already melted away.</p>
		<a href={appPath('/')} class="btn btn-primary btn-sm">Return to iced.cloud</a>
	</section>
{:else if view === 'login'}
	<section class="page-shell page-shell-narrow">
		<header class="page-head">
			<div class="page-identity">
				<div class="page-title-row">
					<span class="status-pill accent"><span class="status-dot"></span>MODERATION</span>
					<h1 class="page-title">Admin Sign In</h1>
				</div>
				<p class="page-sub">
					<span>Protected abuse moderation console</span>
				</p>
			</div>
		</header>

		{#if loginError}<div class="alert alert-error" role="alert">{loginError}</div>{/if}

		<article class="exec-card panel-card">
			<form class="stack" on:submit|preventDefault={handleLogin}>
				<label>
					<span class="label">Administrator Password</span>
					<input
						type="password"
						class="field-input"
						bind:value={loginPassword}
						maxlength="128"
						autocomplete="current-password"
						required
					/>
				</label>

				<div class="actions-end">
					<button type="submit" class="btn btn-primary" disabled={loggingIn || !loginPassword}>
						<MaterialIcons name="lock" size={16} />
						<span>{loggingIn ? 'Verifying...' : 'Sign In'}</span>
					</button>
				</div>
			</form>
		</article>
	</section>
{:else}
	<section class="page-shell admin-shell">
		<header class="page-head">
			<div class="page-identity">
				<div class="page-title-row">
					<span class="status-pill accent"><span class="status-dot"></span>MODERATION</span>
					<h1 class="page-title">Abuse Reports Console</h1>
				</div>
				<p class="page-sub">
					<span>Grouped by URL / Room ({counts.total} resource{counts.total === 1 ? '' : 's'} · {counts.total_raw_reports} report{counts.total_raw_reports === 1 ? '' : 's'})</span>
					<span class="sub-sep">·</span>
					<span>Hard-sanitized plain text</span>
				</p>
			</div>
			<div class="page-actions">
				<button
					type="button"
					class="btn btn-sm"
					class:btn-primary={powPanelOpen}
					on:click={() => (powPanelOpen = !powPanelOpen)}
				>
					<MaterialIcons name="settings" size={15} />
					<span>PoW &amp; Lifetime</span>
				</button>
				<button type="button" class="btn btn-sm" on:click={() => loadGroups()} disabled={loadingList}>
					<MaterialIcons name="refresh" size={15} />
					<span>Refresh</span>
				</button>
				<button type="button" class="btn btn-sm btn-danger" on:click={handleLogout}>
					<MaterialIcons name="lock" size={15} />
					<span>Sign Out</span>
				</button>
			</div>
		</header>

		<!-- Live Zero-Restart Dynamic PoW & Link Lifetime Settings Panel -->
		{#if powPanelOpen}
			<article class="exec-card panel-card pow-card">
				<div class="card-head">
					<div>
						<h2 class="card-title">Live Runtime Security &amp; Link Lifetime Settings</h2>
						<p class="muted">Changes persist to PostgreSQL and apply immediately to new requests without restarting the server.</p>
					</div>
					<span class="status-pill active"><span class="status-dot"></span>LIVE · ZERO RESTART</span>
				</div>

				<div class="pow-grid">
					<div class="pow-item md-card-tonal">
						<label class="md-switch-row pow-switch">
							<span class="md-switch-copy">
								<span class="md-switch-title">Short Link Creation PoW</span>
								<span class="md-switch-sub">Protects <code>POST /api/v1/links</code></span>
							</span>
							<span class="md-switch">
								<input
									type="checkbox"
									role="switch"
									bind:checked={powSettings.create_link_pow_enabled}
								/>
								<span class="md-switch-track"><span class="md-switch-thumb"></span></span>
							</span>
						</label>
						<label class="slider-row">
							<span class="label-row">
								<span class="label">Difficulty</span>
								<strong class="mono-id">
									{powSettings.create_link_pow_difficulty} bits ({powEstimateLabel(
										powSettings.create_link_pow_difficulty
									)})
								</strong>
							</span>
							<input
								type="range"
								min="8"
								max="22"
								step="1"
								disabled={!powSettings.create_link_pow_enabled}
								bind:value={powSettings.create_link_pow_difficulty}
							/>
						</label>
					</div>

					<div class="pow-item md-card-tonal">
						<label class="md-switch-row pow-switch">
							<span class="md-switch-copy">
								<span class="md-switch-title">Abuse Report PoW</span>
								<span class="md-switch-sub">Protects <code>POST /api/v1/abuse/report</code></span>
							</span>
							<span class="md-switch">
								<input
									type="checkbox"
									role="switch"
									bind:checked={powSettings.abuse_report_pow_enabled}
								/>
								<span class="md-switch-track"><span class="md-switch-thumb"></span></span>
							</span>
						</label>
						<label class="slider-row">
							<span class="label-row">
								<span class="label">Difficulty</span>
								<strong class="mono-id">
									{powSettings.abuse_report_pow_difficulty} bits ({powEstimateLabel(
										powSettings.abuse_report_pow_difficulty
									)})
								</strong>
							</span>
							<input
								type="range"
								min="8"
								max="22"
								step="1"
								disabled={!powSettings.abuse_report_pow_enabled}
								bind:value={powSettings.abuse_report_pow_difficulty}
							/>
						</label>
					</div>

					<div class="pow-item md-card-tonal">
						<div class="pow-static-head">
							<span class="md-switch-title">Link Open / Resolve PoW</span>
							<span class="md-switch-sub">Base difficulty for <code>POST /api/v1/links/resolve</code></span>
						</div>
						<label class="slider-row">
							<span class="label-row">
								<span class="label">Base Difficulty</span>
								<strong class="mono-id">
									{powSettings.resolve_link_pow_difficulty} bits ({powEstimateLabel(
										powSettings.resolve_link_pow_difficulty
									)})
								</strong>
							</span>
							<input
								type="range"
								min="8"
								max="22"
								step="1"
								bind:value={powSettings.resolve_link_pow_difficulty}
							/>
						</label>
					</div>

					<div class="pow-item md-card-tonal">
						<div class="pow-static-head">
							<span class="md-switch-title">Short Link Lifetime (Days)</span>
							<span class="md-switch-sub">Maximum &amp; default expiration for newly created links (1–3650 days)</span>
						</div>
						<div class="lifetime-fields">
							<label class="lifetime-field">
								<span class="label">Default / Anonymous (days)</span>
								<input
									type="number"
									class="field-input"
									min={MIN_LINK_LIFETIME_DAYS}
									max={MAX_LINK_LIFETIME_DAYS}
									step="1"
									inputmode="numeric"
									bind:value={powSettings.anonymous_link_lifetime_days}
								/>
							</label>
							<label class="lifetime-field">
								<span class="label">Registered Accounts (days)</span>
								<input
									type="number"
									class="field-input"
									min={MIN_LINK_LIFETIME_DAYS}
									max={MAX_LINK_LIFETIME_DAYS}
									step="1"
									inputmode="numeric"
									bind:value={powSettings.registered_link_lifetime_days}
								/>
							</label>
						</div>
					</div>
				</div>

				{#if powLoadError}
					<div class="alert alert-error" role="alert">
						<span>{powLoadError}</span>
						<button type="button" class="btn btn-sm" on:click={loadPowSettings}>Retry</button>
					</div>
				{/if}

				<div class="actions-end">
					<button
						type="button"
						class="btn btn-primary btn-sm"
						disabled={savingPow || !powLoaded}
						on:click={savePowSettings}
					>
						<MaterialIcons name="check" size={15} />
						<span>{savingPow ? 'Applying...' : 'Save Live Settings'}</span>
					</button>
				</div>
			</article>
		{/if}

		<!-- Status summary filter pills (distinct resources) -->
		<div class="summary-bar" role="group" aria-label="Quick status filters">
			<button
				type="button"
				class="md-chip"
				class:selected={filterStatus === 'open'}
				on:click={() => quickFilterStatus('open')}
			>
				<span>Open</span>
				<strong class="mono-id">{counts.open}</strong>
			</button>
			<button
				type="button"
				class="md-chip"
				class:selected={filterStatus === 'reviewing'}
				on:click={() => quickFilterStatus('reviewing')}
			>
				<span>Reviewing</span>
				<strong class="mono-id">{counts.reviewing}</strong>
			</button>
			<button
				type="button"
				class="md-chip"
				class:selected={filterStatus === 'actioned'}
				on:click={() => quickFilterStatus('actioned')}
			>
				<span>Actioned</span>
				<strong class="mono-id">{counts.actioned}</strong>
			</button>
			<button
				type="button"
				class="md-chip"
				class:selected={filterStatus === 'dismissed'}
				on:click={() => quickFilterStatus('dismissed')}
			>
				<span>Dismissed</span>
				<strong class="mono-id">{counts.dismissed}</strong>
			</button>
			<button
				type="button"
				class="md-chip"
				class:selected={filterStatus === 'all'}
				on:click={() => quickFilterStatus('all')}
			>
				<span>All Resources</span>
				<strong class="mono-id">{counts.total}</strong>
			</button>
		</div>

		{#if bannerError}<div class="alert alert-error" role="alert">{bannerError}</div>{/if}
		{#if bannerSuccess}<div class="alert alert-success" role="status">{bannerSuccess}</div>{/if}

		<!-- Mandatory strict filter panel -->
		<article class="exec-card panel-card">
			<div class="card-head">
				<h2 class="card-title">Filter Resources</h2>
				<span class="muted-tag">
					<MaterialIcons name="tune" size={14} />
					<span>{totalFiltered} matching resource{totalFiltered === 1 ? '' : 's'}</span>
				</span>
			</div>

			<form class="filter-grid" on:submit|preventDefault={applyFilters}>
				<label>
					<span class="label">Status</span>
					<select class="field-input" bind:value={filterStatus} on:change={applyFilters}>
						{#each STATUS_OPTIONS as opt}
							<option value={opt.value}>{opt.label}</option>
						{/each}
					</select>
				</label>

				<label>
					<span class="label">Category</span>
					<select class="field-input" bind:value={filterCategory} on:change={applyFilters}>
						{#each CATEGORY_OPTIONS as opt}
							<option value={opt.value}>{opt.label}</option>
						{/each}
					</select>
				</label>

				<label>
					<span class="label">Resource Type</span>
					<select class="field-input" bind:value={filterResourceType} on:change={applyFilters}>
						<option value="all">All Types</option>
						<option value="link">Short Link</option>
						<option value="room">File Room</option>
					</select>
				</label>

				<label>
					<span class="label">Exact Resource ID (7 chars)</span>
					<input
						type="text"
						class="field-input mono-id"
						bind:value={filterResourceId}
						maxlength="7"
						placeholder="ahJ2bG3"
						autocomplete="off"
						spellcheck="false"
					/>
				</label>

				<label class="search-field">
					<span class="label">Search details / notes (max {MAX_SEARCH_LEN} chars)</span>
					<input
						type="text"
						class="field-input"
						bind:value={filterSearch}
						maxlength={MAX_SEARCH_LEN}
						placeholder="Plain-text substring..."
						autocomplete="off"
					/>
				</label>

				<label>
					<span class="label">Per Page</span>
					<select class="field-input" bind:value={pageLimit} on:change={applyFilters}>
						<option value={25}>25</option>
						<option value={50}>50</option>
						<option value={100}>100</option>
					</select>
				</label>

				<div class="filter-actions">
					<button type="submit" class="btn btn-primary btn-sm" disabled={loadingList}>
						Apply Filters
					</button>
					<button type="button" class="btn btn-sm" on:click={resetFilters} disabled={loadingList}>
						Reset
					</button>
				</div>
			</form>
		</article>

		<!-- Grouped Abuse Reports List (1 card per resource_id) -->
		{#if loadingList && groups.length === 0}
			<article class="exec-card panel-card empty-state">
				<p class="muted">Loading abuse queue...</p>
			</article>
		{:else if groups.length === 0}
			<article class="exec-card panel-card empty-state">
				<MaterialIcons name="shield" size={28} />
				<p class="muted">No reported resources match the current filter.</p>
			</article>
		{:else}
			<div class="report-list">
				{#each groups as group (groupKey(group.resource_type, group.resource_id))}
					{@const k = groupKey(group.resource_type, group.resource_id)}
					{@const isBusy = Boolean(busyKeys[k])}
					{@const noteEntry = groupNotes[k] ?? { text: group.latest_moderator_notes, dirty: false }}
					{@const exp = expanded[k]}
					{@const linkExists = group.resource_type === 'link' && Boolean(group.link_status)}
					{@const linkAlreadyBlocked = group.link_status === 'blocked_malicious'}

					<article class="exec-card report-card">
						<div class="report-top">
							<div class="report-meta">
								<span class={statusPillClass(group.group_status)}>
									<span class="status-dot"></span>{group.group_status}
								</span>
								<span class="muted-tag resource-tag">
									<MaterialIcons
										name={group.resource_type === 'room' ? 'folder' : 'link'}
										size={13}
									/>
									<code class="mono-id">
										/{group.resource_type === 'room' ? 'f' : 'l'}#{group.resource_id}
									</code>
								</span>
								<span class="count-pill">
									<strong>{group.total_reports}</strong>
									<span>{group.total_reports === 1 ? 'report' : 'reports'}</span>
									<span class="sub-sep">·</span>
									<span>{group.unique_reporters} unique</span>
								</span>
								{#each group.categories as cat}
									<span class="muted-tag cat-tag">{cat}</span>
								{/each}
								{#if group.link_status}
									<span class="muted-tag" class:danger-tag={linkAlreadyBlocked}>
										Link: {formatLinkStatusLabel(group.link_status)}
									</span>
								{:else if group.resource_type === 'link'}
									<span class="muted-tag">Link: deleted / expired</span>
								{/if}
								{#if group.link_reputation_verdict}
									<span class="muted-tag">Verdict: {group.link_reputation_verdict}</span>
								{/if}
							</div>
							<div class="report-dates">
								<span>Last: {formatTime(group.last_report_at)}</span>
								{#if group.total_reports > 1}
									<span class="sub-sep">·</span>
									<span>Open: {group.open_reports}/{group.total_reports}</span>
								{/if}
							</div>
						</div>

						<!-- Truncated details preview + Expand button -->
						<div class="details-box md-card-tonal">
							<div class="details-head">
								<span class="label">
									Latest Reporter Details (truncated plain-text preview)
								</span>
								<button
									type="button"
									class="expand-btn"
									on:click={() => toggleExpand(group)}
									aria-expanded={Boolean(exp?.open)}
								>
									<span>
										{#if exp?.open}
											Collapse ({group.total_reports})
										{:else if group.details_truncated}
											Expand full details &amp; all {group.total_reports} report{group.total_reports === 1
												? ''
												: 's'}
										{:else}
											View report details ({group.total_reports})
										{/if}
									</span>
								</button>
							</div>
							{#if group.details_preview}
								<p class="plain-text preview-text">
									{group.details_preview}{#if group.details_truncated}…{/if}
								</p>
							{:else}
								<p class="muted italic">No text details provided.</p>
							{/if}
						</div>

						<!-- Expanded drawer: full individual reports for this resource -->
						{#if exp?.open}
							<div class="expanded-drawer">
								<div class="drawer-head">
									<span class="label">
										All Individual Reports for <code class="mono-id">#{group.resource_id}</code>
										({exp.reports.length} of {exp.total})
									</span>
									{#if exp.loading}
										<span class="muted">Loading...</span>
									{/if}
								</div>

								{#if exp.error}
									<div class="alert alert-error" role="alert">{exp.error}</div>
								{:else if exp.reports.length === 0 && !exp.loading}
									<p class="muted">No reports remaining for this resource.</p>
								{:else}
									<div class="sub-report-list">
										{#each exp.reports as rep (rep.id)}
											{@const rDraft = reportDrafts[rep.id] ?? {
												status: rep.status,
												notes: rep.moderator_notes,
												dirty: false
											}}
											{@const rBusy = Boolean(busyKeys[rep.id])}
											<div class="sub-report md-card-tonal">
												<div class="sub-report-head">
													<div class="report-meta">
														<span class={statusPillClass(rep.status)}>
															<span class="status-dot"></span>{rep.status}
														</span>
														<span class="muted-tag cat-tag">{rep.category}</span>
														<span class="mono-id tiny-id" title={rep.id}>
															{rep.id.slice(0, 8)}
														</span>
													</div>
													<span class="muted">{formatTime(rep.created_at)}</span>
												</div>

												{#if rep.details}
													<p class="plain-text">{rep.details}</p>
												{:else}
													<p class="muted italic">No details provided.</p>
												{/if}

												<div class="sub-edit-row">
													<select
														class="field-input sub-status"
														value={rDraft.status}
														disabled={rBusy}
														on:change={(e) => {
															reportDrafts = {
																...reportDrafts,
																[rep.id]: {
																	...rDraft,
																	status: e.currentTarget.value as AbuseStatus,
																	dirty: true
																}
															};
														}}
													>
														<option value="open">Open</option>
														<option value="reviewing">Reviewing</option>
														<option value="actioned">Actioned</option>
														<option value="dismissed">Dismissed</option>
													</select>

													<input
														type="text"
														class="field-input"
														maxlength={MAX_NOTE_LEN}
														value={rDraft.notes}
														placeholder="Note for this report (max 500 chars)..."
														disabled={rBusy}
														on:input={(e) => {
															reportDrafts = {
																...reportDrafts,
																[rep.id]: {
																	...rDraft,
																	notes: e.currentTarget.value,
																	dirty: true
																}
															};
														}}
													/>

													<button
														type="button"
														class="btn btn-sm"
														disabled={rBusy}
														on:click={() => saveSingleReport(group, rep)}
													>
														Save
													</button>

													{#if confirmAction?.key === rep.id && confirmAction.kind === 'delete_report'}
														<button
															type="button"
															class="btn btn-danger btn-sm"
															disabled={rBusy}
															on:click={() => deleteSingleReport(group, rep)}
														>
															Confirm
														</button>
														<button
															type="button"
															class="btn btn-sm"
															disabled={rBusy}
															on:click={() => (confirmAction = null)}
														>
															Cancel
														</button>
													{:else}
														<button
															type="button"
															class="btn btn-sm md-btn-text"
															aria-label={`Delete report #${rep.id.slice(0, 8)}`}
															disabled={rBusy}
															on:click={() =>
																(confirmAction = { key: rep.id, kind: 'delete_report' })}
														>
															<MaterialIcons name="delete" size={14} />
														</button>
													{/if}
												</div>
											</div>
										{/each}
									</div>

									{#if exp.reports.length < exp.total}
										<div class="actions-end">
											<button
												type="button"
												class="btn btn-sm"
												disabled={exp.loading}
												on:click={() =>
													fetchExpandedReports(group.resource_type, group.resource_id, true)}
											>
												{exp.loading
													? 'Loading...'
													: `Load more (${exp.total - exp.reports.length} remaining)`}
											</button>
										</div>
									{/if}
								{/if}
							</div>
						{/if}

						<!-- Resource-level moderation note -->
						<label>
							<span class="label-row">
								<span class="label">Moderator Note for Resource (applied to bulk action, max {MAX_NOTE_LEN} chars)</span>
								<span class="char-count" class:near-limit={noteEntry.text.length > 440}>
									{noteEntry.text.length} / {MAX_NOTE_LEN}
								</span>
							</span>
							<input
								type="text"
								class="field-input"
								maxlength={MAX_NOTE_LEN}
								value={noteEntry.text}
								placeholder="Optional moderation decision note..."
								disabled={isBusy}
								on:input={(e) => {
									groupNotes = {
										...groupNotes,
										[k]: { text: e.currentTarget.value, dirty: true }
									};
								}}
							/>
						</label>

						<!-- Resource-level atomic actions -->
						<div class="report-actions">
							<div class="action-group">
								{#if linkExists && !linkAlreadyBlocked}
									<button
										type="button"
										class="btn btn-primary btn-sm"
										disabled={isBusy}
										on:click={() => moderateResource(group, 'block_link')}
									>
										<MaterialIcons name="shield" size={15} />
										<span>Block Link</span>
									</button>
								{/if}

								{#if linkExists}
									{#if confirmAction?.key === k && confirmAction.kind === 'delete_link'}
										<button
											type="button"
											class="btn btn-danger btn-sm"
											disabled={isBusy}
											on:click={() => moderateResource(group, 'delete_link')}
										>
											Confirm Delete Link
										</button>
										<button
											type="button"
											class="btn btn-sm"
											disabled={isBusy}
											on:click={() => (confirmAction = null)}
										>
											Cancel
										</button>
									{:else}
										<button
											type="button"
											class="btn btn-danger btn-sm"
											disabled={isBusy}
											on:click={() => (confirmAction = { key: k, kind: 'delete_link' })}
										>
											<MaterialIcons name="delete" size={15} />
											<span>Delete Link</span>
										</button>
									{/if}
								{/if}

								{#if group.open_reports > 0}
									<button
										type="button"
										class="btn btn-sm"
										disabled={isBusy}
										on:click={() => moderateResource(group, 'mark_reviewing')}
									>
										<span>Reviewing</span>
									</button>
								{/if}

								{#if group.open_reports > 0 || group.reviewing_reports > 0}
									<button
										type="button"
										class="btn btn-sm"
										disabled={isBusy}
										on:click={() => moderateResource(group, 'dismiss_all')}
									>
										<span>Dismiss All</span>
									</button>
								{:else}
									<button
										type="button"
										class="btn btn-sm"
										disabled={isBusy}
										on:click={() => moderateResource(group, 'reopen_all')}
									>
										<span>Reopen</span>
									</button>
								{/if}
							</div>

							<div class="action-group">
								{#if confirmAction?.key === k && confirmAction.kind === 'delete_all_reports'}
									<button
										type="button"
										class="btn btn-danger btn-sm"
										disabled={isBusy}
										on:click={() => deleteAllResourceReports(group)}
									>
										Confirm Delete All ({group.total_reports})
									</button>
									<button
										type="button"
										class="btn btn-sm"
										disabled={isBusy}
										on:click={() => (confirmAction = null)}
									>
										Cancel
									</button>
								{:else}
									<button
										type="button"
										class="btn btn-sm md-btn-text"
										disabled={isBusy}
										on:click={() =>
											(confirmAction = { key: k, kind: 'delete_all_reports' })}
									>
										<MaterialIcons name="delete" size={15} />
										<span>Delete All Reports</span>
									</button>
								{/if}
							</div>
						</div>
					</article>
				{/each}
			</div>

			{#if totalFiltered > pageLimit}
				<nav class="pager" aria-label="Pagination">
					<button
						type="button"
						class="btn btn-sm"
						disabled={pageOffset === 0 || loadingList}
						on:click={prevPage}
					>
						<MaterialIcons name="arrow_back" size={15} />
						<span>Previous</span>
					</button>
					<span class="muted">
						Showing {pageOffset + 1}–{Math.min(pageOffset + groups.length, totalFiltered)} of
						{totalFiltered} resources
					</span>
					<button
						type="button"
						class="btn btn-sm"
						disabled={pageOffset + pageLimit >= totalFiltered || loadingList}
						on:click={nextPage}
					>
						<span>Next</span>
						<MaterialIcons name="arrow_forward" size={15} />
					</button>
				</nav>
			{/if}
		{/if}
	</section>
{/if}

<style>
	.admin-shell {
		max-width: 1120px;
	}
	.err-panel {
		max-width: 420px;
		width: 100%;
		padding: 1.75rem;
		text-align: center;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.8rem;
	}
	.err-panel h1 {
		font-size: 1.2rem;
		font-weight: 600;
		letter-spacing: -0.02em;
	}
	.icon {
		color: var(--md-primary-bright);
	}
	.muted {
		color: var(--md-on-surface-variant);
		font-size: 0.82rem;
	}
	.italic {
		font-style: italic;
	}
	.panel-card {
		padding: 1.35rem 1.5rem;
		display: flex;
		flex-direction: column;
		gap: 1rem;
	}
	.pow-card {
		border-color: var(--md-outline);
	}
	.pow-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
		gap: 0.85rem;
	}
	.pow-item {
		padding: 0.9rem 1rem;
		display: flex;
		flex-direction: column;
		gap: 0.75rem;
	}
	.pow-switch {
		border: none;
		padding: 0;
		background: transparent;
	}
	.pow-static-head {
		display: flex;
		flex-direction: column;
		gap: 0.1rem;
	}
	.lifetime-fields {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: 0.65rem;
	}
	.lifetime-field {
		display: flex;
		flex-direction: column;
		gap: 0.25rem;
		min-width: 0;
	}
	.lifetime-field .label {
		margin-bottom: 0;
	}
	@media (max-width: 480px) {
		.lifetime-fields {
			grid-template-columns: minmax(0, 1fr);
		}
	}
	.slider-row {
		display: flex;
		flex-direction: column;
		gap: 0.35rem;
	}
	.slider-row input[type='range'] {
		width: 100%;
		accent-color: var(--md-primary);
	}
	.stack {
		display: flex;
		flex-direction: column;
		gap: 0.85rem;
	}
	.actions-end {
		display: flex;
		justify-content: flex-end;
	}
	.summary-bar {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}
	.filter-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
		gap: 0.75rem;
		align-items: end;
	}
	.search-field {
		grid-column: span 2;
	}
	@media (max-width: 720px) {
		.search-field {
			grid-column: span 1;
		}
	}
	.filter-actions {
		display: flex;
		gap: 0.5rem;
		flex-wrap: wrap;
		justify-content: flex-end;
		grid-column: 1 / -1;
	}
	.label {
		display: block;
		font-size: 0.76rem;
		color: var(--md-on-surface-variant);
		margin-bottom: 0.25rem;
	}
	.label-row {
		display: flex;
		justify-content: space-between;
		align-items: baseline;
		gap: 0.5rem;
		margin-bottom: 0.25rem;
	}
	.label-row .label {
		margin-bottom: 0;
	}
	.char-count {
		font-size: 0.72rem;
		color: var(--md-on-surface-variant);
		font-variant-numeric: tabular-nums;
	}
	.char-count.near-limit {
		color: var(--warning);
	}
	.empty-state {
		align-items: center;
		text-align: center;
		padding: 2.2rem 1.5rem;
		color: var(--md-on-surface-variant);
	}
	.report-list {
		display: flex;
		flex-direction: column;
		gap: 0.9rem;
	}
	.report-card {
		padding: 1.2rem 1.35rem;
		display: flex;
		flex-direction: column;
		gap: 0.85rem;
	}
	.report-top {
		display: flex;
		justify-content: space-between;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.6rem;
	}
	.report-meta {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.45rem;
	}
	.resource-tag {
		color: var(--md-primary-bright);
		font-weight: 600;
	}
	.count-pill {
		display: inline-flex;
		align-items: center;
		gap: 0.3rem;
		font-size: 0.75rem;
		padding: 0.18rem 0.62rem;
		border-radius: 999px;
		background: var(--md-primary-container);
		color: var(--md-on-primary-container);
		border: 1px solid rgba(121, 184, 215, 0.32);
	}
	.cat-tag {
		text-transform: uppercase;
		font-weight: 600;
		font-size: 0.7rem;
		letter-spacing: 0.04em;
	}
	.danger-tag {
		border-color: rgba(220, 114, 114, 0.45);
		color: var(--md-on-error-container);
		background: var(--md-error-container);
	}
	.report-dates {
		font-size: 0.76rem;
		color: var(--md-on-surface-variant);
		display: flex;
		align-items: center;
		gap: 0.35rem;
	}
	.tiny-id {
		opacity: 0.8;
		font-size: 0.75rem;
	}
	.details-box {
		padding: 0.75rem 0.95rem;
		display: flex;
		flex-direction: column;
		gap: 0.35rem;
	}
	.details-head {
		display: flex;
		justify-content: space-between;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.5rem;
	}
	.details-head .label {
		margin-bottom: 0;
	}
	.expand-btn {
		border: 1px solid var(--md-outline);
		background: var(--md-surface-container-high);
		color: var(--md-primary-bright);
		border-radius: 999px;
		padding: 0.22rem 0.75rem;
		font-size: 0.75rem;
		font-weight: 600;
		transition: background-color 150ms var(--md-ease-emphasized);
	}
	.expand-btn:hover {
		background: var(--md-primary-container);
	}
	.plain-text {
		font-size: 0.87rem;
		color: var(--md-on-surface);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		word-break: break-word;
	}
	.preview-text {
		color: var(--md-on-surface);
	}
	.expanded-drawer {
		display: flex;
		flex-direction: column;
		gap: 0.65rem;
		padding: 0.85rem;
		border-radius: 14px;
		border: 1px solid var(--md-outline);
		background: var(--md-surface);
	}
	.drawer-head {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.5rem;
	}
	.sub-report-list {
		display: flex;
		flex-direction: column;
		gap: 0.6rem;
	}
	.sub-report {
		padding: 0.75rem 0.9rem;
		display: flex;
		flex-direction: column;
		gap: 0.55rem;
	}
	.sub-report-head {
		display: flex;
		justify-content: space-between;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.45rem;
	}
	.sub-edit-row {
		display: grid;
		grid-template-columns: 140px 1fr auto auto;
		gap: 0.45rem;
		align-items: center;
	}
	@media (max-width: 720px) {
		.sub-edit-row {
			grid-template-columns: 1fr;
		}
	}
	.sub-status {
		min-height: 38px;
		padding-top: 0.35rem;
		padding-bottom: 0.35rem;
	}
	.report-actions {
		display: flex;
		justify-content: space-between;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.6rem;
		padding-top: 0.35rem;
		border-top: 1px solid var(--md-outline-variant);
	}
	.action-group {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.45rem;
	}
	.pager {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.75rem;
		flex-wrap: wrap;
	}
</style>
