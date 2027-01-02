import type { DBConnection } from '../connection/db.js';
import type { ReplaceInObjectDeep } from '../utils.js';

export interface AuthModes {
    OAuth1: 'OAUTH1';
    OAuth2: 'OAUTH2';
    OAuth2CC: 'OAUTH2_CC';
    Basic: 'BASIC';
    ApiKey: 'API_KEY';
    Custom: 'CUSTOM';
    App: 'APP';
    None: 'NONE';
    TBA: 'TBA';
    Jwt: 'JWT';
    Bill: 'BILL';
    TwoStep: 'TWO_STEP';
    Signature: 'SIGNATURE';
    MCP_OAUTH2: 'MCP_OAUTH2';
    MCP_OAUTH2_GENERIC: 'MCP_OAUTH2_GENERIC';
    InstallPlugin: 'INSTALL_PLUGIN';
    AwsSigV4: 'AWS_SIGV4';
    Otp: 'OTP';
}

export type AuthModeType = AuthModes[keyof AuthModes];

export type AuthOperationType = 'creation' | 'override' | 'refresh' | 'deletion' | 'unknown';

export interface OAuthAuthorizationMethod {
    BODY: 'body';
    HEADER: 'header';
}

export type OAuthAuthorizationMethodType = OAuthAuthorizationMethod[keyof OAuthAuthorizationMethod];

export type OAuthBodyFormatType = OAuthBodyFormat[keyof OAuthBodyFormat];

export interface OAuthBodyFormat {
    FORM: 'form';
    JSON: 'json';
    QUERY: 'query';
}

export interface ConnectionUpsertResponse {
    connection: DBConnection;
    operation: AuthOperationType;
}

export interface OAuth1RequestTokenResult {
    request_token: string;
    request_token_secret: string;
    parsed_query_string: any;
}

export interface CredentialsCommon<T = Record<string, any>> {
    type: AuthModeType;
    raw: T;
}

export interface OAuth1Token {
    oAuthToken: string;
    oAuthTokenSecret: string;
}

export interface BasicApiCredentials {
    type: AuthModes['Basic'];
    username: string;
    password: string;
}

export interface ApiKeyCredentials {
    type: AuthModes['ApiKey'];
    apiKey: string;
}

/**
 * Connection-level GitHub App credentials, used instead of the integration's.
 * Only usable when the `github-app-connection-credentials` flag is enabled.
 */
export interface GithubAppConfigOverride {
    private_key: string;
    webhook_secret: string;
}

export interface AppCredentials {
    type: AuthModes['App'];
    access_token: string;
    expires_at?: Date | undefined;
    raw: Record<string, any>;
    jwtToken?: string;
    config_override?: GithubAppConfigOverride | undefined;
}

export interface OAuth2Credentials extends CredentialsCommon {
    type: AuthModes['OAuth2'];
    access_token: string;

    refresh_token?: string | undefined;
    expires_at?: Date | undefined;

    config_override?:
        | {
              client_id?: string | undefined;
              client_secret?: string | undefined;
          }
        | undefined;
}

export interface CustomCredentials extends CredentialsCommon {
    type: AuthModes['Custom'];
}

export interface OAuth2ClientCredentials extends CredentialsCommon {
    type: AuthModes['OAuth2CC'];
    token: string;

    expires_at?: Date | undefined;

    client_id: string;
    client_secret: string;
    client_certificate?: string | undefined;
    client_private_key?: string | undefined;
}

export interface OAuth1Credentials extends CredentialsCommon {
    type: AuthModes['OAuth1'];
    oauth_token: string;
    oauth_token_secret: string;
}

export interface CredentialsRefresh<T = unknown> {
    providerConfigKey: string;
    connectionId: string;
    promise: Promise<T>;
}

export interface TbaCredentials {
    type: AuthModes['TBA'];
    token_id: string;
    token_secret: string;

    config_override?:
        | {
              client_id?: string | undefined;
              client_secret?: string | undefined;
          }
        | undefined;
}

export interface BillCredentials extends CredentialsCommon {
    type: AuthModes['Bill'];
    username: string;
    password: string;
    organization_id: string;
    dev_key: string;
    session_id?: string;
    user_id?: string;
    expires_at?: Date | undefined;
}

export interface JwtCredentials {
    type: AuthModes['Jwt'];
    [key: string]: any;
    token?: string;
    expires_at?: Date | undefined;
}

export interface TwoStepCredentials extends CredentialsCommon {
    type: AuthModes['TwoStep'];
    [key: string]: any;
    token?: string;
    refresh_token?: string;
    expires_at?: Date | undefined;
}

export interface SignatureCredentials {
    type: AuthModes['Signature'];
    username: string;
    password: string;
    token?: string;
    expires_at?: Date | undefined;
}

export interface InstallPluginCredentials {
    type: AuthModes['Basic']; // we will have this for now, open to others like API_KEY if its implemented
    [key: string]: any;
}

export interface AwsSigV4Credentials extends CredentialsCommon {
    type: AuthModes['AwsSigV4'];
    role_arn: string;
    region: string;
    service: string;
    access_key_id: string;
    secret_access_key: string;
    session_token: string;
    expires_at?: Date | undefined;
    external_id?: string | undefined;
}

export type OtpChannel = 'email' | 'sms';

export type OtpTransportMode = 'webhook' | 'poll' | 'webhook_and_poll' | 'stream';

export type OtpProviderId = 'imap' | 'jmap' | 'postal' | 'sms-gate';

export interface InboundOtpMessage {
    provider: OtpProviderId;
    channel: OtpChannel;
    messageId: string;
    recipient: string;
    sender?: string | undefined;
    subject?: string | undefined;
    body: string;
    receivedAt: string;
}

export type OtpChallengeStatus = 'pending' | 'received' | 'consumed' | 'expired' | 'failed';

export interface OtpChallengeRecord {
    challengeId: string;
    environmentId: number;
    providerConfigKey: string;
    connectionId: string;
    channel: OtpChannel;
    providerId: OtpProviderId;
    transportMode?: OtpTransportMode | undefined;
    recipient: string;
    senderFilter?: string | undefined;
    subjectPattern?: string | undefined;
    otpPattern?: string | undefined;
    requestedAtMs: number;
    expiresAtMs: number;
    status: OtpChallengeStatus;
    encryptedCode?: string | undefined;
    matchedMessageId?: string | undefined;
}

export interface OtpIntegrationSettings {
    channel: OtpChannel;
    providerId: OtpProviderId;
    transportMode: OtpTransportMode;
    timeoutMs: number;
    pollIntervalMs: number;
    clockSkewMs: number;
    otpPattern: string;
    senderFilter?: string | undefined;
    subjectPattern?: string | undefined;
    clientConfig: Record<string, string>;
}

export interface OtpCredentials extends CredentialsCommon {
    type: AuthModes['Otp'];
    channel: OtpChannel;
    recipient: string;
    token?: string | undefined;
    refresh_token?: string | undefined;
    _cookies?: string | undefined;
    cookie_jar?: string | undefined;
    login_params?: Record<string, string> | undefined;
    headers?: Record<string, string> | undefined;
    expires_at?: Date | undefined;
}

export interface CombinedOauth2AppCredentials extends CredentialsCommon {
    type: AuthModes['Custom'];
    app: AppCredentials;
    user: OAuth2Credentials | null;
}

export type UnauthCredentials = Record<string, never>;

export type RefreshTokenResponse = AuthorizationTokenResponse;

export interface AuthorizationTokenResponse extends Omit<OAuth2Credentials, 'type' | 'raw'> {
    expires_in?: number;
}

export type TestableCredentials = ApiKeyCredentials | BasicApiCredentials | TbaCredentials | JwtCredentials | SignatureCredentials;
export type RefreshableCredentials =
    | OAuth2Credentials
    | AppCredentials
    | OAuth2ClientCredentials
    | JwtCredentials
    | TwoStepCredentials
    | BillCredentials
    | SignatureCredentials
    | AwsSigV4Credentials
    | OtpCredentials;

export type AllAuthCredentials =
    | OAuth1Credentials
    | OAuth2Credentials
    | OAuth2ClientCredentials
    | BasicApiCredentials
    | ApiKeyCredentials
    | AppCredentials
    | UnauthCredentials
    | CustomCredentials
    | TbaCredentials
    | JwtCredentials
    | BillCredentials
    | TwoStepCredentials
    | CombinedOauth2AppCredentials
    | SignatureCredentials
    | InstallPluginCredentials
    | AwsSigV4Credentials
    | OtpCredentials;

export type ApiPublicAllAuthCredentials = ReplaceInObjectDeep<AllAuthCredentials, Date, string>;
