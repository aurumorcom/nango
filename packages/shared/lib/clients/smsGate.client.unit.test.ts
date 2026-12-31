import { afterEach, describe, expect, it, vi } from 'vitest';

import { axiosInstance as axios } from '@nangohq/utils';

import * as outboundPolicy from '../services/proxy/outbound-policy.js';
import { fetchSince, normalizeSmsGateInboxMessage, normalizeSmsGateWebhookEvent } from './smsGate.client.js';

describe('smsGate.client', () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    describe('normalizeSmsGateWebhookEvent', () => {
        it('normalizes sms:received with fallback recipient when recipient is null', () => {
            const messages = normalizeSmsGateWebhookEvent(
                {
                    event: 'sms:received',
                    payload: {
                        messageId: 'sms-1',
                        sender: '+14155550000',
                        recipient: null,
                        message: 'Code 445566',
                        receivedAt: '2026-01-01T12:00:00.000Z'
                    }
                },
                '+14155559999'
            );

            expect(messages).toEqual([
                {
                    provider: 'sms-gate',
                    channel: 'sms',
                    messageId: 'sms-1',
                    recipient: '+14155559999',
                    sender: '+14155550000',
                    body: 'Code 445566',
                    receivedAt: '2026-01-01T12:00:00.000Z'
                }
            ]);
        });

        it('normalizes sms:batch:received and ignores non-inbound events', () => {
            const batch = normalizeSmsGateWebhookEvent({
                event: 'sms:batch:received',
                payload: {
                    messages: [
                        { messageId: 'b1', recipient: '+14155559999', message: '111111', receivedAt: '2026-01-01T12:00:00.000Z' },
                        { messageId: 'b2', recipient: '+14155559999', message: '222222', receivedAt: '2026-01-01T12:00:01.000Z' }
                    ]
                }
            });
            expect(batch).toHaveLength(2);
            expect(batch.map((m) => m.messageId)).toEqual(['b1', 'b2']);

            expect(normalizeSmsGateWebhookEvent({ event: 'system:ping', payload: {} })).toEqual([]);
            expect(normalizeSmsGateWebhookEvent({ event: 'message:sent', payload: {} })).toEqual([]);
        });
    });

    describe('normalizeSmsGateInboxMessage', () => {
        it('maps IncomingMessage contentPreview and createdAt', () => {
            const msg = normalizeSmsGateInboxMessage({
                id: 'in-1',
                type: 'SMS',
                sender: '+14155550001',
                recipient: '+14155559999',
                contentPreview: 'Your code is 778899',
                isEncrypted: false,
                createdAt: '2026-01-01T12:05:00.000Z'
            });
            expect(msg).toEqual({
                provider: 'sms-gate',
                channel: 'sms',
                messageId: 'in-1',
                recipient: '+14155559999',
                sender: '+14155550001',
                body: 'Your code is 778899',
                receivedAt: '2026-01-01T12:05:00.000Z'
            });
        });
    });

    describe('fetchSince', () => {
        it('queries GET /inbox with expected params and rejects encrypted messages', async () => {
            vi.spyOn(outboundPolicy, 'assertSafeOAuthUrl').mockImplementation(async (rawUrl) => new URL(rawUrl));
            vi.spyOn(outboundPolicy, 'getOAuthAxiosRequestConfig').mockReturnValue({});

            const since = new Date('2026-01-01T12:00:00.000Z');
            const getSpy = vi.spyOn(axios, 'get').mockResolvedValueOnce({
                data: [
                    {
                        id: 'in-2',
                        type: 'SMS',
                        sender: '+14155550002',
                        recipient: '+14155559999',
                        contentPreview: 'OTP: 332211',
                        isEncrypted: false,
                        createdAt: '2026-01-01T12:01:00.000Z'
                    }
                ]
            });

            const res = await fetchSince({
                recipient: '+14155559999',
                since,
                config: {
                    gatewayBaseUrl: 'https://api.sms-gate.app/3rdparty/v1/',
                    gatewayUsername: 'u',
                    gatewayPassword: 'p',
                    deviceId: 'dev-123'
                }
            });

            expect(res.isOk()).toBe(true);
            if (res.isOk()) {
                expect(res.value.messages).toHaveLength(1);
                expect(res.value.messages[0]?.body).toBe('OTP: 332211');
            }
            expect(getSpy).toHaveBeenCalledWith(
                'https://api.sms-gate.app/3rdparty/v1/inbox',
                expect.objectContaining({
                    params: {
                        type: 'SMS',
                        from: since.toISOString(),
                        limit: 50,
                        offset: 0,
                        deviceId: 'dev-123'
                    }
                })
            );

            vi.spyOn(axios, 'get').mockResolvedValueOnce({
                data: [
                    { id: 'enc-1', isEncrypted: true, contentPreview: 'ciphertext' },
                    {
                        id: 'in-3',
                        type: 'SMS',
                        sender: '+14155550002',
                        recipient: '+14155559999',
                        contentPreview: 'Readable OTP: 998811',
                        isEncrypted: false,
                        createdAt: '2026-01-01T12:02:00.000Z'
                    }
                ]
            });
            const encRes = await fetchSince({
                recipient: '+14155559999',
                since,
                config: {
                    gatewayBaseUrl: 'https://api.sms-gate.app/3rdparty/v1',
                    gatewayJwt: 'jwt-tok'
                }
            });
            expect(encRes.isOk()).toBe(true);
            if (encRes.isOk()) {
                expect(encRes.value.messages).toHaveLength(1);
                expect(encRes.value.messages[0]?.messageId).toBe('in-3');
                expect(encRes.value.messages[0]?.body).toBe('Readable OTP: 998811');
            }
        });
    });
});
