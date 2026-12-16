import type { HttpCore } from '../http.cjs';
import type { AlgorithmsResponse, HealthCheckResponse, HealthResponse } from '../types/health.cjs';
/** Health probes and public algorithm discovery (no auth required). */
export declare class HealthClient {
    private readonly http;
    constructor(http: HttpCore);
    /** GET /health */
    health(): Promise<HealthResponse>;
    /** GET /health/live */
    live(): Promise<HealthCheckResponse>;
    /** GET /health/ready */
    ready(): Promise<HealthCheckResponse>;
    /** GET /health/startup */
    startup(): Promise<HealthCheckResponse>;
    /** GET /api/v1/algorithms */
    algorithms(): Promise<AlgorithmsResponse>;
}
