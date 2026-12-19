/** Test-only fake fetch. Not exported from the package entry point. */
export interface RecordedCall {
    url: string;
    method: string;
    headers: Record<string, string>;
    body: unknown;
    credentials: string | undefined;
}
export interface FakeResponseSpec {
    status?: number;
    body?: unknown;
    /** Raw text body (overrides `body`). */
    text?: string;
    headers?: Record<string, string>;
}
export interface FakeFetch {
    fetch: typeof fetch;
    calls: RecordedCall[];
    /** Queue the response for the next call (FIFO; last spec repeats). */
    respond: (spec: FakeResponseSpec) => void;
}
/** newFakeFetch records calls and plays back queued responses. */
export declare function newFakeFetch(initial?: FakeResponseSpec): FakeFetch;
