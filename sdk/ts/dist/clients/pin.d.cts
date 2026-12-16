import type { HttpCore } from '../http.cjs';
import type { SuccessResponse } from '../types/common.cjs';
import type { ChangeSOPINRequest, ChangeUserPINRequest, LockoutStatusResponse, ResetLockoutRequest, SetSOPINRequest, SetUserPINRequest, VerifyPINRequest } from '../types/pin.cjs';
/** SO / User PIN management. */
export declare const PinClient: typeof import("./pin.js", { with: { 'resolution-mode': 'import' } }).PinClient;
export type PinClient = import("./pin.js", { with: { 'resolution-mode': 'import' } }).PinClient;
