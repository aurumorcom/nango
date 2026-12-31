import crypto from 'node:crypto';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { postOtpWebhook } from './postOtpWebhook.js';

import type * as SharedModule from '@nangohq/shared';
import type { Request, Response } from 'express';

const { mockGetAccountContext, mockGetKVStore, mockIngestInboundOtpMessage } = vi.hoisted(() => ({
    mockGetAccountContext: vi.fn(),
    mockGetKVStore: vi.fn(),
    mockIngestInboundOtpMessage: vi.fn()
}));

vi.mock('@nangohq/kvstore', () => ({
    getKVStore: mockGetKVStore
}));

vi.mock('@nangohq/shared', async () => {
    const actual: typeof SharedModule = await vi.importActual('@nangohq/shared');
    return {
        ...actual,
        accountService: {
            getAccountContext: mockGetAccountContext
        },
        getEncryptionManager: vi.fn(() => ({ shouldEncrypt: () => false })),
        otpClient: {
            ...actual.otpClient,
            ingestInboundOtpMessage: mockIngestInboundOtpMessage
        }
    };
});

const ENV_UUID = '11111111-1111-4111-8111-111111111111';
const ENV_SUFFIX = ENV_UUID.replace(/-/g, '_').toUpperCase();
const SMS_GATE_SECRET_ENV = `NANGO_OTP_SMS_GATE_WEBHOOK_SECRET_${ENV_SUFFIX}`;
const POSTAL_SECRET_ENV = `NANGO_OTP_POSTAL_WEBHOOK_SECRET_${ENV_SUFFIX}`;
const SIGNING_KEY = 'super-secret-signing-key-1234';

function signSmsGate(rawBody: string, timestamp: string, secret = SIGNING_KEY): string {
    return crypto.createHmac('sha256', secret).update(`${rawBody}${timestamp}`, 'utf8').digest('hex');
}

function makeReqRes({
    environmentUuid = ENV_UUID,
    provider = 'sms-gate',
    body = {},
    rawBody = JSON.stringify(body),
    headers = {}
}: {
    environmentUuid?: string;
    provider?: string;
    body?: Record<string, unknown>;
    rawBody?: string;
    headers?: Record<string, string>;
}) {
    const req = {
        params: { environmentUuid, provider },
        body,
        rawBody,
        headers
    } as unknown as Request;

    const send = vi.fn();
    const status = vi.fn().mockReturnValue({ send });
    const res = { status, send } as unknown as Response;
    return { req, res, status, send };
}

describe('postOtpWebhook', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        process.env[SMS_GATE_SECRET_ENV] = SIGNING_KEY;
        process.env[POSTAL_SECRET_ENV] = SIGNING_KEY;
        mockGetAccountContext.mockResolvedValue({
            environment: { id: 42, uuid: ENV_UUID },
            account: { id: 1, suspended_at: null }
        });
        mockGetKVStore.mockResolvedValue({});
        mockIngestInboundOtpMessage.mockResolvedValue('stored');
    });

    afterEach(() => {
        delete process.env[SMS_GATE_SECRET_ENV];
        delete process.env[POSTAL_SECRET_ENV];
        delete process.env['NANGO_OTP_SMS_GATE_WEBHOOK_SECRET'];
        delete process.env['NANGO_OTP_POSTAL_WEBHOOK_SECRET'];
    });

    it('returns 404 for unknown or polling-only providers', async () => {
        for (const provider of ['imap', 'jmap', 'traccar', 'unknown']) {
            const { req, res, status } = makeReqRes({ provider });
            await postOtpWebhook(req, res, vi.fn());
            expect(status).toHaveBeenCalledWith(404);
        }
    });

    it('returns 404 for unknown environment and 403 for suspended account', async () => {
        mockGetAccountContext.mockResolvedValueOnce(null);
        const r1 = makeReqRes({});
        await postOtpWebhook(r1.req, r1.res, vi.fn());
        expect(r1.status).toHaveBeenCalledWith(404);

        mockGetAccountContext.mockResolvedValueOnce({
            environment: { id: 42, uuid: ENV_UUID },
            account: { id: 1, suspended_at: new Date() }
        });
        const r2 = makeReqRes({});
        await postOtpWebhook(r2.req, r2.res, vi.fn());
        expect(r2.status).toHaveBeenCalledWith(403);
    });

    it('returns 401 when env-specific signing secret is missing (even if global fallback is set), signature is invalid, or timestamp is stale', async () => {
        delete process.env[SMS_GATE_SECRET_ENV];
        process.env['NANGO_OTP_SMS_GATE_WEBHOOK_SECRET'] = SIGNING_KEY;
        const missing = makeReqRes({});
        await postOtpWebhook(missing.req, missing.res, vi.fn());
        expect(missing.status).toHaveBeenCalledWith(401);

        process.env[SMS_GATE_SECRET_ENV] = SIGNING_KEY;
        const nowTs = String(Math.floor(Date.now() / 1000));
        const badSig = makeReqRes({
            body: { event: 'system:ping' },
            headers: { 'x-timestamp': nowTs, 'x-signature': 'deadbeef' }
        });
        await postOtpWebhook(badSig.req, badSig.res, vi.fn());
        expect(badSig.status).toHaveBeenCalledWith(401);

        const staleTs = String(Math.floor(Date.now() / 1000) - 600);
        const staleBody = JSON.stringify({ event: 'system:ping' });
        const stale = makeReqRes({
            body: { event: 'system:ping' },
            rawBody: staleBody,
            headers: { 'x-timestamp': staleTs, 'x-signature': signSmsGate(staleBody, staleTs) }
        });
        await postOtpWebhook(stale.req, stale.res, vi.fn());
        expect(stale.status).toHaveBeenCalledWith(401);
    });

    it('verifies sms-gate rawBody+timestamp HMAC and ingests sms:received and sms:batch:received', async () => {
        const ts = String(Math.floor(Date.now() / 1000));
        const body = {
            event: 'sms:batch:received',
            payload: {
                messages: [
                    { messageId: 'm1', recipient: '+14155550100', message: 'Code 111111', receivedAt: new Date().toISOString() },
                    { messageId: 'm2', recipient: '+14155550100', message: 'Code 222222', receivedAt: new Date().toISOString() }
                ]
            }
        };
        const rawBody = JSON.stringify(body);
        const { req, res, status, send } = makeReqRes({
            body,
            rawBody,
            headers: {
                'x-timestamp': ts,
                'x-signature': signSmsGate(rawBody, ts)
            }
        });

        await postOtpWebhook(req, res, vi.fn());
        expect(status).toHaveBeenCalledWith(200);
        expect(send).toHaveBeenCalledWith({ received: 2 });
        expect(mockIngestInboundOtpMessage).toHaveBeenCalledTimes(2);
        expect(mockIngestInboundOtpMessage).toHaveBeenCalledWith(expect.objectContaining({ transport: 'webhook' }));
    });

    it('returns 200 with received: 0 for ignored sms-gate events like system:ping', async () => {
        const ts = String(Math.floor(Date.now() / 1000));
        const body = { event: 'system:ping' };
        const rawBody = JSON.stringify(body);
        const { req, res, status, send } = makeReqRes({
            body,
            rawBody,
            headers: {
                'x-timestamp': ts,
                'x-signature': signSmsGate(rawBody, ts)
            }
        });

        await postOtpWebhook(req, res, vi.fn());
        expect(status).toHaveBeenCalledWith(200);
        expect(send).toHaveBeenCalledWith({ received: 0 });
        expect(mockIngestInboundOtpMessage).not.toHaveBeenCalled();
    });

    it('verifies postal signature and ingests email payload', async () => {
        const body = {
            payload: {
                message: {
                    message_id: 'postal-1',
                    rcpt_to: 'alice@example.com',
                    mail_from: 'noreply@acme.test',
                    subject: 'Code',
                    plain_body: 'Your OTP is 654321',
                    timestamp: Math.floor(Date.now() / 1000)
                }
            }
        };
        const rawBody = JSON.stringify(body);
        const signature = crypto.createHmac('sha256', SIGNING_KEY).update(rawBody, 'utf8').digest('hex');

        const { req, res, status, send } = makeReqRes({
            provider: 'postal',
            body,
            rawBody,
            headers: { 'x-postal-signature': signature }
        });

        await postOtpWebhook(req, res, vi.fn());
        expect(status).toHaveBeenCalledWith(200);
        expect(send).toHaveBeenCalledWith({ received: 1 });
        expect(mockIngestInboundOtpMessage).toHaveBeenCalledTimes(1);
    });
});
