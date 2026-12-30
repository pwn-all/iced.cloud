export function routeMatches({ remote, wan, direct, streamed, hostPairs, peerPairs }) {
	if (remote && !direct) return true;
	if (streamed) return !!wan && !direct;
	return [hostPairs, peerPairs].every((pairs) => pairs.length > 0 && pairs.every(Boolean));
}
