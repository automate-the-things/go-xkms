/** PIN management DTOs. Mirrors pkg/api/rest/handlers_barrier_pin.go. */
import type { RFC3339 } from './common.cjs';
export interface SetSOPINRequest {
    current_so_pin: string;
    new_so_pin: string;
}
export interface SetUserPINRequest {
    so_pin: string;
    new_user_pin: string;
}
export interface ChangeSOPINRequest {
    current_so_pin: string;
    new_so_pin: string;
}
export interface ChangeUserPINRequest {
    current_user_pin: string;
    new_user_pin: string;
}
/** Mirrors pkg/api/rest/handlers_barrier_pin.go VerifyPINRequest. */
export interface VerifyPINRequest {
    pin: string;
}
export interface ResetLockoutRequest {
    so_pin: string;
}
/** Mirrors pkg/api/rest/handlers_barrier_pin.go LockoutStatusResponse. */
export interface LockoutStatusResponse {
    failed_attempts: number;
    max_attempts: number;
    is_locked: boolean;
    lockout_until?: RFC3339;
    recovery_seconds: number;
}
