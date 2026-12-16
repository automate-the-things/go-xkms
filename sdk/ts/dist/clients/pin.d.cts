import type { HttpCore } from '../http.cjs';
import type { SuccessResponse } from '../types/common.cjs';
import type { ChangeSOPINRequest, ChangeUserPINRequest, LockoutStatusResponse, ResetLockoutRequest, SetSOPINRequest, SetUserPINRequest, VerifyPINRequest } from '../types/pin.cjs';
/** SO / User PIN management. */
export declare class PinClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/pin/so/set */
    setSO(req: SetSOPINRequest): Promise<SuccessResponse>;
    /** POST /api/v1/pin/user/set */
    setUser(req: SetUserPINRequest): Promise<SuccessResponse>;
    /** POST /api/v1/pin/so/change */
    changeSO(req: ChangeSOPINRequest): Promise<SuccessResponse>;
    /** POST /api/v1/pin/user/change */
    changeUser(req: ChangeUserPINRequest): Promise<SuccessResponse>;
    /** POST /api/v1/pin/so/verify */
    verifySO(req: VerifyPINRequest): Promise<SuccessResponse>;
    /** POST /api/v1/pin/user/verify */
    verifyUser(req: VerifyPINRequest): Promise<SuccessResponse>;
    /** GET /api/v1/pin/lockout */
    lockoutStatus(): Promise<LockoutStatusResponse>;
    /** POST /api/v1/pin/lockout/reset */
    resetLockout(req: ResetLockoutRequest): Promise<SuccessResponse>;
}
