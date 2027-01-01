import { afterEach, describe, expect, it, vi } from 'vitest';

import { axiosInstance as axios } from '@nangohq/utils';

import * as outboundPolicy from '../services/proxy/outbound-policy.js';
import { fetchSince } from './jmap.client.js';

const baseConfig = {
    jmapSessionUrl: 'https://mail.example.com/.well-known/jmap',
    jmapBearerToken: 'jmap-token'
};

describe('jmap.client fetchSince', () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it('discovers session, sends chained Email/query + Email/get, and maps results', async () => {
        vi.spyOn(outboundPolicy, 'assertSafeOAuthUrl').mockImplementation(async (rawUrl) => new URL(rawUrl));
        vi.spyOn(outboundPolicy, 'getOAuthAxiosRequestConfig').mockReturnValue({});

        vi.spyOn(axios, 'get').mockResolvedValue({
            data: {
                apiUrl: 'https://mail.example.com/jmap/api',
                capabilities: {
                    'urn:ietf:params:jmap:core': {},
                    'urn:ietf:params:jmap:mail': {}
                },
                primaryAccounts: {
                    'urn:ietf:params:jmap:mail': 'acc-1'
                }
            }
        });

        const postSpy = vi.spyOn(axios, 'post').mockResolvedValue({
            data: {
                methodResponses: [
                    ['Email/query', { queryState: 'qs-2', ids: ['em-1'] }, 'q1'],
                    [
                        'Email/get',
                        {
                            list: [
                                {
                                    id: 'em-1',
                                    from: [{ email: 'noreply@acme.test' }],
                                    to: [{ email: 'alice@example.com' }],
                                    subject: 'Login code',
                                    receivedAt: '2026-01-01T12:00:00.000Z',
                                    textBody: [{ partId: 'p1' }],
                                    bodyValues: { p1: { value: 'Your OTP is 998877' } }
                                }
                            ]
                        },
                        'g1'
                    ]
                ]
            }
        });

        const res = await fetchSince({
            recipient: 'alice@example.com',
            since: new Date('2026-01-01T11:59:00.000Z'),
            config: baseConfig
        });

        expect(res.isOk()).toBe(true);
        if (res.isOk()) {
            expect(res.value.nextCursor).toBe('qs-2');
            expect(res.value.messages).toHaveLength(1);
            expect(res.value.messages[0]).toMatchObject({
                provider: 'jmap',
                channel: 'email',
                messageId: 'em-1',
                recipient: 'alice@example.com',
                sender: 'noreply@acme.test',
                subject: 'Login code',
                body: 'Your OTP is 998877'
            });
        }
        expect(postSpy).toHaveBeenCalledTimes(1);
    });

    it('fails when mail capability is missing from session', async () => {
        vi.spyOn(outboundPolicy, 'assertSafeOAuthUrl').mockImplementation(async (rawUrl) => new URL(rawUrl));
        vi.spyOn(outboundPolicy, 'getOAuthAxiosRequestConfig').mockReturnValue({});
        vi.spyOn(axios, 'get').mockResolvedValue({
            data: {
                apiUrl: 'https://mail.example.com/jmap/api',
                capabilities: { 'urn:ietf:params:jmap:core': {} }
            }
        });

        const res = await fetchSince({
            recipient: 'alice@example.com',
            since: new Date(),
            config: baseConfig
        });

        expect(res.isErr()).toBe(true);
        if (res.isErr()) {
            expect(res.error.type).toBe('otp_client_error');
        }
    });

    it('returns otp_client_error on HTTP 401/403/429', async () => {
        vi.spyOn(outboundPolicy, 'assertSafeOAuthUrl').mockImplementation(async (rawUrl) => new URL(rawUrl));
        vi.spyOn(outboundPolicy, 'getOAuthAxiosRequestConfig').mockReturnValue({});
        vi.spyOn(axios, 'get').mockRejectedValue({ response: { status: 429 } });

        const res = await fetchSince({
            recipient: 'alice@example.com',
            since: new Date(),
            config: baseConfig
        });

        expect(res.isErr()).toBe(true);
        if (res.isErr()) {
            expect(res.error.type).toBe('otp_client_error');
        }
    });
});
