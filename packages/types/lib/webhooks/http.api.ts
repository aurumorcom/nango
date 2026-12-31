import type { ApiEndpoint, ApiError } from '../api.js';

export type PostPublicWebhook = ApiEndpoint<{
    Audit: { kind: 'no-audit'; reason: 'non-auditable' };
    Method: 'POST';
    Path: '/webhook/:environmentUuid/:providerConfigKey';
    Params: {
        environmentUuid: string;
        providerConfigKey: string;
    };
    Error:
        | ApiError<'unknown_environment'>
        | ApiError<'unknown_provider_config'>
        | ApiError<'unknown_plan'>
        | ApiError<'method_not_allowed'>
        | ApiError<'account_suspended'>;
    Success: any;
}>;

export type PostPublicOtpWebhook = ApiEndpoint<{
    Audit: { kind: 'no-audit'; reason: 'non-auditable' };
    Method: 'POST';
    Path: '/webhook/otp/:environmentUuid/:provider';
    Params: {
        environmentUuid: string;
        provider: string;
    };
    Error:
        | ApiError<'invalid_uri_params'>
        | ApiError<'unknown_environment'>
        | ApiError<'account_suspended'>
        | ApiError<'unknown_provider'>
        | ApiError<'webhook_missing_secret'>
        | ApiError<'webhook_invalid_signature'>
        | ApiError<'webhook_invalid_payload'>;
    Success: {
        received: number;
    };
}>;
