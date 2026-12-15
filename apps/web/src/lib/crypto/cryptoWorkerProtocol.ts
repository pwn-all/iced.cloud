// A single session's seal operation, whether sent alone or alongside independent sessions.
export interface SealFrameRequest {
	sessionHandle: number;
	frameType: number;
	fileId: number;
	chunkIndex: string;
	flags: number;
	plaintext: ArrayBuffer;
}

export interface SealFrameResult {
	wireBuf: ArrayBuffer;
	txDataSeq: string;
	txControlSeq?: string;
}

export type SealFrameOutcome = SealFrameResult | { error: string };
