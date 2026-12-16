// Playwright injects this function into the test sender only. Keep it self-contained.
// No raw stats, signaling messages, network addresses, user names or data payloads.
export function installPhoneMetrics() {
	let run;
	const time = () => performance.now();
	const round = n => Math.round(n * 100) / 100;
	const event = (r, pc, type, value) => {
		if (r === run && r.events.length < 512) {
			r.events.push({ ms: round(time() - r.start), pc, type, value });
		}
	};
	const observe = (r, key, duration) => {
		if (r !== run) return;
		const bucket = r.timings[key] ??= { count: 0, sumMs: 0, maxMs: 0, histogram: Array(12).fill(0) };
		bucket.count++;
		bucket.sumMs += duration;
		bucket.maxMs = Math.max(bucket.maxMs, duration);
		// Upper bounds in ms: 0.25, 0.5, 1, 2, ... 256, overflow.
		const index = duration <= 0.25 ? 0 : Math.min(11, Math.ceil(Math.log2(4 * duration)));
		bucket.histogram[index]++;
	};
	document.addEventListener('visibilitychange', () => {
		if (run) event(run, null, 'visibility', document.visibilityState);
	});
	if (PerformanceObserver.supportedEntryTypes.includes('longtask')) {
		new PerformanceObserver(list => {
			for (const item of list.getEntries()) {
				if (run && item.startTime >= run.start) observe(run, 'longTask', item.duration);
			}
		}).observe({ type: 'longtask' });
	}
	const operations = new Set(['sessions_seal_frames', 'session_seal_batch', 'session_seal_frame',
		'session_open_frame', 'session_derive_lane', 'session_seal_rekey_and_ratchet']);
	const workers = new WeakMap();
	const post = Worker.prototype.postMessage;
	Worker.prototype.postMessage = function (msg, ...args) {
		const r = run;
		if (!r || !operations.has(msg?.op)) return post.call(this, msg, ...args);
		let pending = workers.get(this);
		if (!pending) {
			pending = new Map();
			workers.set(this, pending);
			this.addEventListener('message', ({ data }) => {
				const job = pending.get(data?.id);
				if (!job) return;
				pending.delete(data.id);
				observe(job.run, job.op, time() - job.at);
			});
		}
		const start = time();
		const sent = post.call(this, msg, ...args);
		if (pending.size < 256) pending.set(msg.id, { run: r, op: msg.op, at: start });
		const count = msg.items?.reduce((n, item) => n + Number(item.frameType === 3), 0)
			?? Number(msg.frameType === 3);
		if (count && msg.op.includes('seal')) {
			r.frames += count;
			r.calls++;
			r.groups[count] = (r.groups[count] || 0) + 1;
		}
		return sent;
	};
	const read = Blob.prototype.arrayBuffer;
	Blob.prototype.arrayBuffer = function () {
		const r = run;
		const start = time();
		const job = read.call(this);
		if (r) job.then(() => observe(r, 'blobRead', time() - start), () => {});
		return job;
	};

	window.RTCPeerConnection = class extends window.RTCPeerConnection {
		createDataChannel(label, options) {
			const dc = super.createDataChannel(label, options);
			const r = run;
			const match = /^iced-pq-lane-([1-8])$/.exec(label);
			if (!r || (!match && label !== 'iced-pq-transfer')) return dc;
			const serial = r.connections.length;
			const state = { serial, lane: match ? Number(match[1]) : 0, epoch: 0, sent: 0, messages: 0 };
			r.connections.push({ pc: this, dc, state });
			const log = (type, value) => event(r, serial, type, value);
			log('created', { lane: state.lane, relayOnly: this.getConfiguration().iceTransportPolicy === 'relay' });
			for (const key of ['connectionState', 'iceConnectionState', 'iceGatheringState', 'signalingState']) {
				this.addEventListener(key.toLowerCase() + 'change', () => log(key, this[key]));
			}
			this.addEventListener('icecandidate', e => log('candidate', e.candidate?.type ?? 'end'));
			this.addEventListener('icecandidateerror', e => log('iceError', e.errorCode));
			for (const key of ['open', 'close', 'error']) dc.addEventListener(key, e => {
				log('channel', key);
				if (e.error && Number.isFinite(e.error.sctpCauseCode)) log('sctpCause', e.error.sctpCauseCode);
			});
			dc.addEventListener('message', ({ data }) => {
				if (!state.rxMessages) log('firstReceive', true);
				state.rxMessages = (state.rxMessages ?? 0) + 1;
				state.rxBytes = (state.rxBytes ?? 0) + (data.byteLength ?? data.size ?? 0);
				state.lastReceiveMs = round(time() - r.start);
			});
			const send = dc.send.bind(dc);
			dc.send = data => {
				const result = send(data);
				if (state.lane > 0 && (data.byteLength ?? 0) > 10000) {
					if (!state.firstBulkMs) state.firstBulkMs = round(time() - r.start);
					state.lastBulkMs = round(time() - r.start);
				}
				const now = time();
				if (!state.messages) log('firstSend', true);
				if (state.lastSendMs !== undefined) observe(r, 'sendGapL' + state.lane, now - r.start - state.lastSendMs);
				state.lastSendMs = now - r.start;
				state.messages++;
				state.sent += data.byteLength ?? data.size ?? 0;
				state.peakBuffered = Math.max(state.peakBuffered ?? 0, dc.bufferedAmount);
				return result;
			};
			return dc;
		}
	};

	function numeric(source, keys) {
		const result = {};
		for (const key of keys.split(' ')) if (Number.isFinite(source?.[key])) result[key] = source[key];
		return result;
	}
	async function stats(item, r) {
		const { pc, dc, state } = item;
		const snapshot = { ...state, queue: state.queue && { ...state.queue }, buffered: dc.bufferedAmount, ready: dc.readyState,
			ice: pc.iceConnectionState, connection: pc.connectionState, sctp: pc.sctp?.state };
		if (pc.connectionState === 'closed' || item.busy) return snapshot;
		item.busy = true;
		try {
			const reports = await pc.getStats();
			for (const report of reports.values()) {
				if (report.type === 'sctp-transport') {
					snapshot.sctpStats = numeric(report, 'smoothedRoundTripTime congestionWindow receiverWindow mtu unackData');
				}
				if (report.type !== 'transport') continue;
				snapshot.transport = numeric(report, 'bytesSent bytesReceived packetsSent packetsReceived selectedCandidatePairChanges');
				const pair = reports.get(report.selectedCandidatePairId);
				if (!pair) continue;
				if (item.pairId !== pair.id) {
					item.pairId = pair.id;
					snapshot.epoch = ++state.epoch;
					event(r, state.serial, 'selectedPair', state.epoch);
				}
				const local = reports.get(pair.localCandidateId);
				const remote = reports.get(pair.remoteCandidateId);
				snapshot.path = { local: local?.candidateType, remote: remote?.candidateType,
					protocol: local?.protocol, relay: local?.relayProtocol };
				snapshot.pair = numeric(pair, 'currentRoundTripTime totalRoundTripTime availableOutgoingBitrate bytesSent bytesReceived packetsSent packetsReceived requestsSent requestsReceived responsesSent responsesReceived packetsDiscardedOnSend bytesDiscardedOnSend');
			}
		} catch { snapshot.statsUnavailable = true; }
		finally { item.busy = false; }
		return snapshot;
	}
	// Poll read-only state. Changing the low-water threshold would interfere
	// with the real scheduler. Ignore pauses when the observer was suspended.
	function sampleQueues(r) {
		const now = time();
		for (const item of r.connections) {
			const { dc, state } = item;
			if (!state.lane || dc.readyState !== 'open' || !state.messages) continue;
			const bytes = dc.bufferedAmount;
			const q = state.queue ??= { samples: 0, nonempty: 0, blocked: 0, maxBytes: 0,
				longestFlatMs: 0, flatMs: 0, missedIntervals: 0 };
			q.samples++;
			q.maxBytes = Math.max(q.maxBytes, bytes);
			if (bytes > 0) q.nonempty++;
			if (bytes > dc.bufferedAmountLowThreshold) q.blocked++;
			const late = item.sampleAt !== undefined && now - item.sampleAt > 250;
			if (late) q.missedIntervals++;
			if (late || !bytes || bytes !== item.queueBytes || item.messages !== state.messages) {
				item.flatSince = now;
			}
			q.flatMs = round(now - item.flatSince);
			if (q.flatMs >= 1000 && !item.stalled) {
				event(r, state.serial, 'queueFlat', { ms: q.flatMs, bytes });
				item.stalled = true;
			} else if (item.stalled && q.flatMs === 0) {
				event(r, state.serial, 'queueChanged', { bytes, late });
				item.stalled = false;
			}
			q.longestFlatMs = Math.max(q.longestFlatMs, q.flatMs);
			item.queueBytes = bytes;
			item.messages = state.messages;
			item.sampleAt = now;
		}
	}
	window.beginPairRun = row => {
		if (run) throw Error('Previous pass still active');
		run = { start: time(), row, events: [], connections: [], timings: {}, calls: 0, frames: 0, groups: {} };
		run.seen = new Set(document.querySelectorAll('.peer-row'));
		const active = run;
		active.timer = setInterval(() => sampleQueues(active), 100);
	};
	// Only one manual approval is in flight. A new row approved by the
	// application during recovery can continue this run without a new click.
	window.followPairResume = () => {
		const r = run;
		const candidates = Array.from(document.querySelectorAll('.peer-row')).filter(row =>
			!r.seen.has(row) && row.querySelector('.badge')?.textContent.trim() === 'approved');
		if (candidates.length !== 1) return false;
		r.row = candidates[0];
		r.seen.add(r.row);
		event(r, null, 'resumeRow', true);
		return true;
	};
	window.readPairRun = async () => {
		const r = run;
		const ms = round(time() - r.start);
		const diag = r.row.querySelector('pre.diag-pre')?.textContent ?? '';
		const lines = diag.split('\n').filter(s => /^(route:|blk=|lanes:|scaler:|rateKiB|bytes:|ice:|stop=|cc=|done:)/.test(s));
		const stage = r.row.querySelector('.badge')?.textContent.trim();
		const status = ['approved', 'disconnected', 'rejected'].includes(stage) ? stage : 'other';
		const connections = await Promise.all(r.connections.map(c => stats(c, r)));
		return { ms, statsDurationMs: round(time() - r.start - ms), status, attached: r.row.isConnected, error: !!r.row.querySelector('.alert-error'),
			lines, connections, events: r.events.splice(0), timings: r.timings,
			calls: r.calls, frames: r.frames, groups: r.groups, heapBytes: performance.memory?.usedJSHeapSize };
	};
	window.endPairRun = () => {
		if (run) clearInterval(run.timer);
		run = undefined;
	};
}
