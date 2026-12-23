import type { HttpCore } from '../http.cjs';
import type { AlgorithmsResponse, HealthCheckResponse, HealthResponse } from '../types/health.cjs';
/** Health probes and public algorithm discovery (no auth required). */
export declare const HealthClient: typeof import("./health.js", { with: { 'resolution-mode': 'import' } }).HealthClient;
export type HealthClient = import("./health.js", { with: { 'resolution-mode': 'import' } }).HealthClient;
