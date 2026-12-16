import type { HttpCore } from '../http.cjs';
import type { BindUserCertRequest, CreateUserRequest, ListUserCredentialsResponse, ListUsersResponse, UserInfo, UserStatusResponse } from '../types/users.cjs';
/** User management (backed by the embedded qrdb node). */
export declare const UsersClient: typeof import("./users.js", { with: { 'resolution-mode': 'import' } }).UsersClient;
export type UsersClient = import("./users.js", { with: { 'resolution-mode': 'import' } }).UsersClient;
