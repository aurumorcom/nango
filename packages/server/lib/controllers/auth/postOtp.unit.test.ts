import { EventEmitter } from 'node:events';

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { Err, Ok } from '@nangohq/utils';

import { postPublicOtpAuthorization } from './postOtp.js';

import type * as AuthUtilsModule from '../../utils/auth.js';
import type * as DatabaseModule from '@nangohq/database';
import type * as SharedModule from '@nangohq/shared';
import type { Request, Response } from 'express';

const {
    mockCreateLogContext,
    mockGenerateConnectionId,
    mockGetConnection,
    mockGetProviderConfig,
    mockGetProvider,
    mockGetOtpSettings,
    mockRequestOtpCode,
    mockWaitForOtpCode,
    mockVerifyOtpAndExchangeToken,
    mockCreateChallenge,
    mockCleanupChallenge,
    mockErrResFromNangoErr,
    mockReport,
    mockIsIntegrationAllowed,
    mockHmacCheck,
    mockValidateConnection,
    mockConnectionCreated,
    mockConnectionCreationFailed,
    mockUpsertAuthConnection,
    mockGetKVStore
} = vi.hoisted(() => ({
    mockCreateLogContext: vi.fn(),
    mockGenerateConnectionId: vi.fn(),
    mockGetConnection: vi.fn(),
    mockGetProviderConfig: vi.fn(),
    mockGetProvider: vi.fn(),
    mockGetOtpSettings: vi.fn(),
    mockRequestOtpCode: vi.fn(),
    mockWaitForOtpCode: vi.fn(),
    mockVerifyOtpAndExchangeToken: vi.fn(),
    mockCreateChallenge: vi.fn(),
    mockCleanupChallenge: vi.fn(),
    mockErrResFromNangoErr: vi.fn(),
    mockReport: vi.fn(),
    mockIsIntegrationAllowed: vi.fn(),
    mockHmacCheck: vi.fn(),
    mockValidateConnection: vi.fn(),
    mockConnectionCreated: vi.fn(),
    mockConnectionCreationFailed: vi.fn(),
    mockUpsertAuthConnection: vi.fn(),
    mockGetKVStore: vi.fn()
}));

vi.mock('@nangohq/database', async () => {
    const actual: typeof DatabaseModule = await vi.importActual('@nangohq/database');
    return {
        ...actual,
        default: { knex: { transaction: (run: (trx: unknown) => Promise<unknown>) => run({}) } }
    };
});

vi.mock('@nangohq/kvstore', () => ({
    getKVStore: mockGetKVStore
}));

vi.mock('@nangohq/logs', () => ({
    defaultOperationExpiration: { auth: () => new Date('2026-01-01T00:00:00.000Z') },
    endUserToMeta: vi.fn(() => null),
    logContextGetter: {
        create: mockCreateLogContext,
        get: vi.fn()
    }
}));

vi.mock('@nangohq/shared', async () => {
    const actual: typeof SharedModule = await vi.importActual('@nangohq/shared');

    class MockOtpChallengeStore {
        createChallenge = mockCreateChallenge;
        cleanupChallenge = mockCleanupChallenge;
    }

    return {
        ...actual,
        ErrorSourceEnum: { PLATFORM: 'platform' },
        LogActionEnum: { AUTH: 'auth' },
        otpClient: {
            ...actual.otpClient,
            getOtpSettings: mockGetOtpSettings,
            requestOtpCode: mockRequestOtpCode,
            waitForOtpCode: mockWaitForOtpCode,
            verifyOtpAndExchangeToken: mockVerifyOtpAndExchangeToken,
            OtpChallengeStore: MockOtpChallengeStore
        },
        configService: {
            getProviderConfig: mockGetProviderConfig
        },
        connectionService: {
            generateConnectionId: mockGenerateConnectionId,
            getConnection: mockGetConnection,
            getConnectionById: vi.fn(),
            upsertAuthConnection: mockUpsertAuthConnection,
            hardDelete: vi.fn()
        },
        errorManager: {
            errResFromNangoErr: mockErrResFromNangoErr,
            report: mockReport
        },
        getEncryptionManager: vi.fn(() => ({ shouldEncrypt: () => false })),
        getProvider: mockGetProvider,
        syncEndUserToConnection: vi.fn()
    };
});

vi.mock('../../utils/auth.js', async () => {
    const actual: typeof AuthUtilsModule = await vi.importActual('../../utils/auth.js');
    return {
        ...actual,
        isIntegrationAllowed: mockIsIntegrationAllowed,
        resolveConnectionConfig: vi.fn(() => ({})),
        resolveOutboundWebhookUrlOverride: vi.fn(() => null)
    };
});

vi.mock('../../utils/hmac.js', () => ({
    hmacCheck: mockHmacCheck
}));

vi.mock('../../hooks/connection/on/validate-connection.js', () => ({
    validateConnection: mockValidateConnection,
    handleValidateConnectionFailure: vi.fn()
}));

vi.mock('../../hooks/hooks.js', () => ({
    connectionCreated: mockConnectionCreated,
    connectionCreationFailed: mockConnectionCreationFailed,
    prepareConnectionCreatedWebhook: vi.fn(async () => undefined)
}));

function makeReqRes(body: Record<string, unknown>) {
    const req = {
        body,
        query: { public_key: '11111111-1111-4111-8111-111111111111', connection_id: 'conn-1' },
        params: { providerConfigKey: 'test-otp' },
        audit: {}
    } as unknown as Request;

    const send = vi.fn();
    const status = vi.fn().mockReturnValue({ send });
    const resEmitter = new EventEmitter();
    const res = Object.assign(resEmitter, {
        locals: {
            account: { id: 1, uuid: 'acc-uuid' },
            environment: { id: 10, uuid: 'env-uuid', name: 'prod' },
            authType: 'publicKey'
        },
        writableEnded: false,
        status,
        send
    }) as unknown as Response;

    return { req, res, status, send };
}

describe('postPublicOtpAuthorization', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mockCreateLogContext.mockResolvedValue({
            error: vi.fn(),
            info: vi.fn(),
            failed: vi.fn(),
            success: vi.fn(),
            enrichOperation: vi.fn()
        });
        mockGenerateConnectionId.mockReturnValue('gen-conn-1');
        mockHmacCheck.mockResolvedValue(true);
        mockIsIntegrationAllowed.mockResolvedValue(true);
        mockGetConnection.mockResolvedValue({ response: null });
        mockGetKVStore.mockResolvedValue({});
        mockGetProviderConfig.mockResolvedValue({ id: 1, unique_key: 'test-otp', provider: 'test-otp', custom: {} });
        mockGetProvider.mockReturnValue({ auth_mode: 'OTP', display_name: 'OTP', docs: '' });
        mockGetOtpSettings.mockReturnValue(
            Ok({
                channel: 'sms',
                providerId: 'sms-gate',
                transportMode: 'webhook_and_poll',
                timeoutMs: 60_000,
                pollIntervalMs: 3_000,
                clockSkewMs: 10_000,
                otpPattern: '\\b(\\d{4,8})\\b',
                clientConfig: {}
            })
        );
        mockCreateChallenge.mockResolvedValue(
            Ok({
                challengeId: 'ch-1',
                environmentId: 10,
                providerConfigKey: 'test-otp',
                connectionId: 'conn-1',
                channel: 'sms',
                providerId: 'sms-gate',
                recipient: '+14155550100',
                requestedAtMs: Date.now(),
                expiresAtMs: Date.now() + 60_000,
                status: 'pending'
            })
        );
        mockRequestOtpCode.mockResolvedValue(Ok(undefined));
        mockWaitForOtpCode.mockResolvedValue(Ok('123456'));
        mockVerifyOtpAndExchangeToken.mockResolvedValue(
            Ok({
                type: 'OTP',
                raw: {},
                channel: 'sms',
                recipient: '+14155550100',
                token: 'tok-abc'
            })
        );
        mockUpsertAuthConnection.mockResolvedValue([
            {
                operation: 'creation',
                connection: { id: 99, connection_id: 'conn-1', provider_config_key: 'test-otp' }
            }
        ]);
        mockValidateConnection.mockResolvedValue(Ok(undefined));
        mockCleanupChallenge.mockResolvedValue(undefined);
    });

    it('rejects invalid request body with 400', async () => {
        const { req, res, status, send } = makeReqRes({});
        await postPublicOtpAuthorization(req, res, vi.fn());
        expect(status).toHaveBeenCalledWith(400);
        expect(send).toHaveBeenCalledWith(expect.objectContaining({ error: expect.objectContaining({ code: 'invalid_body' }) }));
    });

    it('rejects provider with wrong auth_mode', async () => {
        mockGetProvider.mockReturnValue({ auth_mode: 'API_KEY' });
        const { req, res, status, send } = makeReqRes({ recipient: '+14155550100' });
        await postPublicOtpAuthorization(req, res, vi.fn());
        expect(status).toHaveBeenCalledWith(400);
        expect(send).toHaveBeenCalledWith({ error: { code: 'invalid_auth_mode' } });
    });

    it('rejects unsupported stream transport before creating challenge or requesting OTP', async () => {
        mockGetOtpSettings.mockReturnValueOnce(
            Ok({
                channel: 'email',
                providerId: 'imap',
                transportMode: 'stream',
                timeoutMs: 60_000,
                pollIntervalMs: 3_000,
                clockSkewMs: 10_000,
                otpPattern: '\\b(\\d{4,8})\\b',
                clientConfig: {}
            })
        );
        const { req, res } = makeReqRes({ recipient: 'alice@example.com' });
        await postPublicOtpAuthorization(req, res, vi.fn());
        expect(mockErrResFromNangoErr).toHaveBeenCalledWith(res, expect.objectContaining({ type: 'unsupported_otp_transport' }));
        expect(mockCreateChallenge).not.toHaveBeenCalled();
        expect(mockRequestOtpCode).not.toHaveBeenCalled();
        expect(mockCleanupChallenge).not.toHaveBeenCalled();
    });

    it('returns conflict error via errorManager and skips cleanup when no challenge created', async () => {
        const conflictErr = { type: 'otp_challenge_conflict', status: 409, message: 'conflict' };
        mockCreateChallenge.mockResolvedValue(Err(conflictErr));
        const { req, res } = makeReqRes({ recipient: '+14155550100' });
        await postPublicOtpAuthorization(req, res, vi.fn());
        expect(mockErrResFromNangoErr).toHaveBeenCalledWith(res, conflictErr);
        expect(mockCleanupChallenge).not.toHaveBeenCalled();
    });

    it('completes happy path, stores connection, and cleans up challenge', async () => {
        const { req, res, status, send } = makeReqRes({ recipient: '+14155550100' });
        await postPublicOtpAuthorization(req, res, vi.fn());
        expect(status).toHaveBeenCalledWith(200);
        expect(send).toHaveBeenCalledWith({ connectionId: 'conn-1', providerConfigKey: 'test-otp' });
        expect(mockUpsertAuthConnection).toHaveBeenCalledTimes(1);
        expect(mockConnectionCreated).toHaveBeenCalledTimes(1);
        expect(mockCleanupChallenge).toHaveBeenCalledTimes(1);
    });
});
