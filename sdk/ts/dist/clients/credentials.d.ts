import type { HttpCore } from '../http.js';
import type { CredentialStrategyResponse, CredentialSubmitRequest, CredentialSubmitResponse } from '../types/credentials.js';
/** Boot-credential submission (unseal secrets, PINs). */
export declare class CredentialsClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/credentials/submit */
    submit(req: CredentialSubmitRequest): Promise<CredentialSubmitResponse>;
    /** GET /api/v1/credentials/strategy */
    strategy(): Promise<CredentialStrategyResponse>;
}
