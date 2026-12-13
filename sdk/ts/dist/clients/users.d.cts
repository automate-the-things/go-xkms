import type { HttpCore } from '../http.cjs';
import type { BindUserCertRequest, CreateUserRequest, ListUserCredentialsResponse, ListUsersResponse, UserInfo, UserStatusResponse } from '../types/users.cjs';
/** User management (backed by the embedded qrdb node). */
export declare class UsersClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/users/ */
    create(req: CreateUserRequest): Promise<UserInfo>;
    /** GET /api/v1/users/ */
    list(): Promise<ListUsersResponse>;
    /** GET /api/v1/users/{username} */
    get(username: string): Promise<UserInfo>;
    /** POST /api/v1/users/{username}/enable */
    enable(username: string): Promise<UserInfo>;
    /** POST /api/v1/users/{username}/disable */
    disable(username: string): Promise<UserInfo>;
    /** DELETE /api/v1/users/{username} */
    delete(username: string): Promise<UserStatusResponse>;
    /** POST /api/v1/users/{username}/cert-bindings */
    bindCert(username: string, req: BindUserCertRequest): Promise<UserStatusResponse>;
    /** GET /api/v1/users/{username}/credentials */
    credentials(username: string): Promise<ListUserCredentialsResponse>;
}
