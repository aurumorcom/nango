import crypto from 'node:crypto';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { InMemoryKVStore } from '@nangohq/kvstore';
import { axiosInstance as axios, Err, Ok } from '@nangohq/utils';

import * as outboundPolicy from '../services/proxy/outbound-policy.js';
import { NangoError } from '../utils/error.js';
import {
    executeOtpLogin,
    extractOtpCode,
    getOtpSettings,
    ingestInboundOtpMessage,
    matchesChallengeFilters,
    normalizeRecipient,
    OtpChallengeStore,
    refreshOtpCredentials,
    requestOtpCode,
    runOtpPollingLoop,
    verifyOtpAndExchangeToken,
    waitForOtpCode
} from './otp.js';

import type { Config as ProviderConfig } from '../models/Provider.js';
import type { OtpEncryptor } from './otp.js';
import type { InboundOtpMessage, OtpChallengeRecord, ProviderOtp } from '@nangohq/types';

function makeEncryptor(): OtpEncryptor {
    const key = crypto.randomBytes(32);
    return {
        shouldEncrypt: () => true,
        encryptSync: (value: string) => {
            const iv = crypto.randomBytes(12);
            const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
            const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
            const tag = cipher.getAuthTag();
            return [encrypted.toString('base64'), iv.toString('base64'), tag.toString('base64')];
        },
        decryptSync: (encrypted: string, iv: string, tag: string) => {
            const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
            decipher.setAuthTag(Buffer.from(tag, 'base64'));
            return Buffer.concat([decipher.update(Buffer.from(encrypted, 'base64')), decipher.final()]).toString('utf8');
        }
    };
}

const baseProvider: ProviderOtp = {
    display_name: 'Test OTP',
    auth_mode: 'OTP',
    docs: 'https://example.com',
    otp: {
        verify_otp_url: 'https://auth.example.com/verify',
        refresh_url: 'https://auth.example.com/refresh',
        token_response: {
            token: 'access_token',
            refresh_token: 'refresh_token',
            token_expiration: 'expires_in',
            token_expiration_strategy: 'expireIn'
        }
    }
};

function makeConfig(custom: Record<string, string>): ProviderConfig {
    return {
        id: 1,
        unique_key: 'test-otp',
        provider: 'test-otp',
        environment_id: 1,
        custom
    } as unknown as ProviderConfig;
}

describe('otp auth helpers', () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    describe('getOtpSettings', () => {
        it('returns missing_otp_provider when otpProvider is absent', () => {
            const res = getOtpSettings(makeConfig({}), baseProvider);
            expect(res.isErr()).toBe(true);
            if (res.isErr()) {
                expect(res.error.type).toBe('missing_otp_provider');
            }
        });

        it('rejects unsupported provider/transport combinations', () => {
            const res = getOtpSettings(makeConfig({ otpProvider: 'postal', otpTransport: 'poll' }), baseProvider);
            expect(res.isErr()).toBe(true);
            if (res.isErr()) {
                expect(res.error.type).toBe('unsupported_otp_transport');
            }
        });

        it('rejects invalid regex patterns', () => {
            const res = getOtpSettings(makeConfig({ otpProvider: 'imap', otpPattern: '[unclosed' }), baseProvider);
            expect(res.isErr()).toBe(true);
            if (res.isErr()) {
                expect(res.error.type).toBe('invalid_otp_config');
            }
        });

        it('clamps timeout and poll interval', () => {
            const res = getOtpSettings(
                makeConfig({
                    otpProvider: 'sms-gate',
                    otpTimeoutMs: '999999',
                    otpPollIntervalMs: '100'
                }),
                baseProvider
            );
            expect(res.isOk()).toBe(true);
            if (res.isOk()) {
                expect(res.value.timeoutMs).toBe(180_000);
                expect(res.value.pollIntervalMs).toBe(1_000);
                expect(res.value.channel).toBe('sms');
                expect(res.value.transportMode).toBe('webhook_and_poll');
            }
        });
    });

    describe('normalizeRecipient', () => {
        it('normalizes email addresses to trimmed lowercase', () => {
            const res = normalizeRecipient('email', '  Alice@Example.COM ');
            expect(res.isOk()).toBe(true);
            if (res.isOk()) {
                expect(res.value).toBe('alice@example.com');
            }
        });

        it('normalizes SMS numbers to E.164 digits', () => {
            const res = normalizeRecipient('sms', '+1 (415) 555-0199');
            expect(res.isOk()).toBe(true);
            if (res.isOk()) {
                expect(res.value).toBe('+14155550199');
            }
        });

        it('rejects invalid email and SMS recipients', () => {
            expect(normalizeRecipient('email', 'not-an-email').isErr()).toBe(true);
            expect(normalizeRecipient('sms', '123').isErr()).toBe(true);
        });
    });

    describe('matchesChallengeFilters & extractOtpCode', () => {
        const challenge: OtpChallengeRecord = {
            challengeId: 'ch-1',
            environmentId: 10,
            providerConfigKey: 'test-otp',
            connectionId: 'conn-1',
            channel: 'email',
            providerId: 'imap',
            recipient: 'alice@example.com',
            senderFilter: 'no-reply@acme.test',
            subjectPattern: 'verification',
            requestedAtMs: 1_700_000_000_000,
            expiresAtMs: 1_700_000_060_000,
            status: 'pending'
        };

        it('accepts messages within clock skew matching sender and subject', () => {
            const msg: InboundOtpMessage = {
                provider: 'imap',
                channel: 'email',
                messageId: 'm1',
                recipient: 'ALICE@example.com',
                sender: 'no-reply@acme.test',
                subject: 'Your verification code',
                body: 'Your code is 482910',
                receivedAt: new Date(1_700_000_000_000 - 5_000).toISOString()
            };
            expect(matchesChallengeFilters(msg, challenge, 10_000)).toBe(true);
        });

        it('rejects stale messages outside clock skew', () => {
            const msg: InboundOtpMessage = {
                provider: 'imap',
                channel: 'email',
                messageId: 'm2',
                recipient: 'alice@example.com',
                sender: 'no-reply@acme.test',
                subject: 'Your verification code',
                body: 'Your code is 482910',
                receivedAt: new Date(1_700_000_000_000 - 15_000).toISOString()
            };
            expect(matchesChallengeFilters(msg, challenge, 10_000)).toBe(false);
        });

        it('extracts default 4-8 digit codes and custom capture groups', () => {
            expect(extractOtpCode('Code: 123456 expires soon')).toBe('123456');
            expect(extractOtpCode('Token=AB-9876', 'Token=([A-Z0-9-]+)')).toBe('AB-9876');
            expect(extractOtpCode('No digits here')).toBeNull();
        });
    });

    describe('OtpChallengeStore & ingestInboundOtpMessage', () => {
        it('enforces single active challenge conflict, encrypts at rest, and consumes once', async () => {
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv, makeEncryptor());

            const first = await store.createChallenge({
                environmentId: 1,
                providerConfigKey: 'test-otp',
                connectionId: 'c1',
                channel: 'sms',
                providerId: 'sms-gate',
                recipient: '+1 415 555 0100',
                timeoutMs: 60_000
            });
            expect(first.isOk()).toBe(true);
            if (first.isErr()) return;

            const conflict = await store.createChallenge({
                environmentId: 1,
                providerConfigKey: 'test-otp',
                connectionId: 'c2',
                channel: 'sms',
                providerId: 'sms-gate',
                recipient: '+14155550100',
                timeoutMs: 60_000
            });
            expect(conflict.isErr()).toBe(true);
            if (conflict.isErr()) {
                expect(conflict.error.type).toBe('otp_challenge_conflict');
            }

            const baseMsg: InboundOtpMessage = {
                provider: 'sms-gate',
                channel: 'sms',
                messageId: 'msg-1',
                recipient: '+14155550100',
                body: 'Use 739104 to sign in',
                receivedAt: new Date().toISOString()
            };

            expect(await ingestInboundOtpMessage({ store, environmentId: 1, message: baseMsg })).toBe('stored');

            // Raw stored value must not contain plaintext OTP code
            const rawStored = await kv.get(`otp:challenge:1:${first.value.challengeId}`);
            expect(rawStored).not.toContain('739104');

            // A resolved challenge ignores duplicate deliveries without replacing the stored code.
            expect(await ingestInboundOtpMessage({ store, environmentId: 1, message: baseMsg })).toBe('already_resolved');

            // Second distinct message on already-received challenge returns already_resolved
            expect(
                await ingestInboundOtpMessage({
                    store,
                    environmentId: 1,
                    message: { ...baseMsg, messageId: 'msg-2', body: 'Use 111222' }
                })
            ).toBe('already_resolved');

            // Consume once
            expect(await store.consumeOtp(1, first.value.challengeId)).toBe('739104');
            expect(await store.consumeOtp(1, first.value.challengeId)).toBeNull();
        });

        it('returns no_pending_challenge, filtered_out, and no_otp_found outcomes', async () => {
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv);
            const nowMs = Date.now();

            expect(
                await ingestInboundOtpMessage({
                    store,
                    environmentId: 2,
                    message: {
                        provider: 'sms-gate',
                        channel: 'sms',
                        messageId: 'none-1',
                        recipient: '+14155550111',
                        body: '123456',
                        receivedAt: new Date(nowMs).toISOString()
                    }
                })
            ).toBe('no_pending_challenge');

            await store.createChallenge({
                environmentId: 2,
                providerConfigKey: 'test-otp',
                connectionId: 'c1',
                channel: 'sms',
                providerId: 'sms-gate',
                recipient: '+14155550111',
                timeoutMs: 60_000,
                nowMs
            });

            expect(
                await ingestInboundOtpMessage({
                    store,
                    environmentId: 2,
                    message: {
                        provider: 'sms-gate',
                        channel: 'sms',
                        messageId: 'old-1',
                        recipient: '+14155550111',
                        body: '123456',
                        receivedAt: new Date(nowMs - 60_000).toISOString()
                    }
                })
            ).toBe('filtered_out');

            expect(
                await ingestInboundOtpMessage({
                    store,
                    environmentId: 2,
                    message: {
                        provider: 'sms-gate',
                        channel: 'sms',
                        messageId: 'nocode-1',
                        recipient: '+14155550111',
                        body: 'Welcome!',
                        receivedAt: new Date(nowMs).toISOString()
                    }
                })
            ).toBe('no_otp_found');
        });
    });

    describe('runOtpPollingLoop', () => {
        it('short-circuits immediately when webhook already stored the code', async () => {
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv);
            const ch = await store.createChallenge({
                environmentId: 3,
                providerConfigKey: 'test-otp',
                connectionId: 'c1',
                channel: 'sms',
                providerId: 'sms-gate',
                recipient: '+14155550122',
                timeoutMs: 5_000
            });
            if (ch.isErr()) throw ch.error;

            await store.recordReceivedOtp(3, ch.value.challengeId, '554433', 'wh-1');

            const fetchMessages = vi.fn().mockResolvedValue(Ok({ messages: [] }));
            const res = await runOtpPollingLoop({
                store,
                challenge: ch.value,
                settings: {
                    channel: 'sms',
                    providerId: 'sms-gate',
                    transportMode: 'webhook_and_poll',
                    timeoutMs: 5_000,
                    pollIntervalMs: 1_000,
                    clockSkewMs: 10_000,
                    otpPattern: '\\b(\\d{4,8})\\b',
                    clientConfig: {}
                },
                fetchMessages
            });

            expect(res.isOk()).toBe(true);
            if (res.isOk()) {
                expect(res.value).toBe('554433');
            }
            expect(fetchMessages).not.toHaveBeenCalled();
        });

        it('retries transient errors and returns otp_timeout on deadline', async () => {
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv);
            const ch = await store.createChallenge({
                environmentId: 4,
                providerConfigKey: 'test-otp',
                connectionId: 'c1',
                channel: 'sms',
                providerId: 'sms-gate',
                recipient: '+14155550133',
                timeoutMs: 150
            });
            if (ch.isErr()) throw ch.error;

            const fetchMessages = vi.fn().mockResolvedValue(Err(new NangoError('otp_client_error')));
            const res = await runOtpPollingLoop({
                store,
                challenge: ch.value,
                settings: {
                    channel: 'sms',
                    providerId: 'sms-gate',
                    transportMode: 'poll',
                    timeoutMs: 150,
                    pollIntervalMs: 50,
                    clockSkewMs: 10_000,
                    otpPattern: '\\b(\\d{4,8})\\b',
                    clientConfig: {}
                },
                fetchMessages
            });

            expect(res.isErr()).toBe(true);
            if (res.isErr()) {
                expect(res.error.type).toBe('otp_timeout');
            }
        });

        it('enforces provider and transport matching and preserves newer pending keys on cleanup', async () => {
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv);
            const first = await store.createChallenge({
                environmentId: 5,
                providerConfigKey: 'test-otp',
                connectionId: 'c1',
                channel: 'sms',
                providerId: 'sms-gate',
                transportMode: 'poll',
                recipient: '+14155550144',
                timeoutMs: 60_000
            });
            if (first.isErr()) throw first.error;

            // Webhook delivery rejected for poll-only challenge
            expect(
                await ingestInboundOtpMessage({
                    store,
                    environmentId: 5,
                    transport: 'webhook',
                    message: {
                        provider: 'sms-gate',
                        channel: 'sms',
                        messageId: 'wh-blocked',
                        recipient: '+14155550144',
                        body: 'Code 123456',
                        receivedAt: new Date().toISOString()
                    }
                })
            ).toBe('filtered_out');

            // Mismatched provider rejected
            expect(
                await ingestInboundOtpMessage({
                    store,
                    environmentId: 5,
                    transport: 'poll',
                    message: {
                        provider: 'imap',
                        channel: 'sms',
                        messageId: 'wrong-prov',
                        recipient: '+14155550144',
                        body: 'Code 123456',
                        receivedAt: new Date().toISOString()
                    }
                })
            ).toBe('filtered_out');

            // Simulate consumeOtp releasing pending key and a second challenge taking it
            await store.recordReceivedOtp(5, first.value.challengeId, '654321', 'poll-ok');
            expect(await store.consumeOtp(5, first.value.challengeId)).toBe('654321');
            const second = await store.createChallenge({
                environmentId: 5,
                providerConfigKey: 'test-otp',
                connectionId: 'c2',
                channel: 'sms',
                providerId: 'sms-gate',
                transportMode: 'poll',
                recipient: '+14155550144',
                timeoutMs: 60_000
            });
            if (second.isErr()) throw second.error;

            // Cleaning up first challenge must not delete second challenge's pending key
            await store.cleanupChallenge(first.value);
            const active = await store.getPendingChallenge(5, 'sms', '+14155550144');
            expect(active?.challengeId).toBe(second.value.challengeId);
        });

        it('rejects stream transport and aborts hanging fetches at deadline', async () => {
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv);
            const ch = await store.createChallenge({
                environmentId: 6,
                providerConfigKey: 'test-otp',
                connectionId: 'c1',
                channel: 'email',
                providerId: 'imap',
                transportMode: 'stream',
                recipient: 'alice@example.com',
                timeoutMs: 100
            });
            if (ch.isErr()) throw ch.error;

            const streamRes = await waitForOtpCode({
                store,
                challenge: ch.value,
                settings: {
                    channel: 'email',
                    providerId: 'imap',
                    transportMode: 'stream',
                    timeoutMs: 100,
                    pollIntervalMs: 50,
                    clockSkewMs: 10_000,
                    otpPattern: '\\b(\\d{4,8})\\b',
                    clientConfig: {}
                }
            });
            expect(streamRes.isErr()).toBe(true);
            if (streamRes.isErr()) {
                expect(streamRes.error.type).toBe('unsupported_otp_transport');
            }

            let aborted = false;
            const hangingFetch = vi.fn().mockImplementation(({ signal }: { signal?: AbortSignal }) => {
                signal?.addEventListener('abort', () => {
                    aborted = true;
                });
                return new Promise(() => {
                    // intentionally never settles
                });
            });

            const pollRes = await runOtpPollingLoop({
                store,
                challenge: { ...ch.value, transportMode: 'poll', expiresAtMs: Date.now() + 80 },
                settings: {
                    channel: 'email',
                    providerId: 'imap',
                    transportMode: 'poll',
                    timeoutMs: 80,
                    pollIntervalMs: 50,
                    clockSkewMs: 10_000,
                    otpPattern: '\\b(\\d{4,8})\\b',
                    clientConfig: {}
                },
                fetchMessages: hangingFetch
            });
            expect(pollRes.isErr()).toBe(true);
            if (pollRes.isErr()) {
                expect(pollRes.error.type).toBe('otp_timeout');
            }
            expect(aborted).toBe(true);
        });

        it('returns OTP resolved by an earlier onBatch delivery even if a later batch fails', async () => {
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv);
            const ch = await store.createChallenge({
                environmentId: 7,
                providerConfigKey: 'test-otp',
                connectionId: 'c1',
                channel: 'email',
                providerId: 'imap',
                transportMode: 'poll',
                recipient: 'alice@example.com',
                timeoutMs: 5_000
            });
            if (ch.isErr()) throw ch.error;

            const fetchMessages = vi.fn().mockImplementation(
                async ({
                    onBatch
                }: {
                    onBatch?: (batch: { messages: InboundOtpMessage[]; nextCursor?: string | undefined }) => Promise<boolean> | boolean;
                }) => {
                    await onBatch?.({
                        nextCursor: '42:50',
                        messages: [
                            {
                                provider: 'imap',
                                channel: 'email',
                                messageId: 'batch-1-otp',
                                recipient: 'alice@example.com',
                                body: 'Your code is 908172',
                                receivedAt: new Date().toISOString()
                            }
                        ]
                    });
                    // Simulate later batch failing after batch 1 already delivered a valid OTP
                    return Err(new NangoError('otp_client_error'));
                }
            );

            const res = await runOtpPollingLoop({
                store,
                challenge: ch.value,
                settings: {
                    channel: 'email',
                    providerId: 'imap',
                    transportMode: 'poll',
                    timeoutMs: 5_000,
                    pollIntervalMs: 1_000,
                    clockSkewMs: 10_000,
                    otpPattern: '\\b(\\d{4,8})\\b',
                    clientConfig: {}
                },
                fetchMessages
            });

            expect(res.isOk()).toBe(true);
            if (res.isOk()) {
                expect(res.value).toBe('908172');
            }
            expect(fetchMessages).toHaveBeenCalledTimes(1);
        });

        it('skips consumeOtp lookups for empty batches and preserves cursor when batch ingestion throws', async () => {
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv);
            const ch = await store.createChallenge({
                environmentId: 8,
                providerConfigKey: 'test-otp',
                connectionId: 'c1',
                channel: 'email',
                providerId: 'imap',
                transportMode: 'poll',
                recipient: 'alice@example.com',
                timeoutMs: 5_000
            });
            if (ch.isErr()) throw ch.error;

            const consumeSpy = vi.spyOn(store, 'consumeOtp');
            const getPendingSpy = vi.spyOn(store, 'getPendingChallenge').mockRejectedValueOnce(new Error('transient kv error'));
            const seenCursors: Array<string | undefined> = [];

            let attempt = 0;
            const fetchMessages = vi.fn().mockImplementation(
                async ({
                    cursor,
                    onBatch
                }: {
                    cursor?: string | undefined;
                    onBatch?: (batch: { messages: InboundOtpMessage[]; nextCursor?: string | undefined }) => Promise<boolean> | boolean;
                }) => {
                    seenCursors.push(cursor);
                    attempt += 1;

                    // Empty batch must not trigger consumeOtp inside onBatch
                    await onBatch?.({ nextCursor: '42:10', messages: [] });
                    if (attempt === 1) {
                        // First non-empty batch throws during ingestion; cursor must NOT advance to 42:50
                        try {
                            await onBatch?.({
                                nextCursor: '42:50',
                                messages: [
                                    {
                                        provider: 'imap',
                                        channel: 'email',
                                        messageId: 'retry-me',
                                        recipient: 'alice@example.com',
                                        body: 'Code 334455',
                                        receivedAt: new Date().toISOString()
                                    }
                                ]
                            });
                        } catch {
                            return Err(new NangoError('otp_client_error'));
                        }
                    }

                    await onBatch?.({
                        nextCursor: '42:50',
                        messages: [
                            {
                                provider: 'imap',
                                channel: 'email',
                                messageId: 'retry-me',
                                recipient: 'alice@example.com',
                                body: 'Code 334455',
                                receivedAt: new Date().toISOString()
                            }
                        ]
                    });
                    return Ok({ messages: [], nextCursor: '42:50' });
                }
            );

            const res = await runOtpPollingLoop({
                store,
                challenge: ch.value,
                settings: {
                    channel: 'email',
                    providerId: 'imap',
                    transportMode: 'poll',
                    timeoutMs: 5_000,
                    pollIntervalMs: 10,
                    clockSkewMs: 10_000,
                    otpPattern: '\\b(\\d{4,8})\\b',
                    clientConfig: {}
                },
                fetchMessages
            });

            // Both the rejected first lookup and the successful retry count toward getPendingChallenge
            expect(getPendingSpy).toHaveBeenCalledTimes(2);
            // Retry kept cursor from the last completed empty batch ('42:10'), not the failed batch ('42:50')
            expect(seenCursors).toEqual([undefined, '42:10']);
            expect(res.isOk()).toBe(true);
            if (res.isOk()) {
                expect(res.value).toBe('334455');
            }
            // consumeOtp runs only at poll-loop boundaries (never inside onBatch):
            // 1) start of attempt 1, 2) lateCode check after fetch error, 3) start of attempt 2, 4) after retry resolves
            expect(consumeSpy).toHaveBeenCalledTimes(4);
        });
    });

    describe('verifyOtpAndExchangeToken & refreshOtpCredentials', () => {
        it('stores session cookies scoped to an API path even when verification and proxy base paths differ', async () => {
            vi.spyOn(outboundPolicy, 'assertSafeOAuthUrl').mockImplementation(async (rawUrl) => new URL(rawUrl));
            vi.spyOn(outboundPolicy, 'getOAuthAxiosRequestConfig').mockReturnValue({});
            vi.spyOn(axios, 'post').mockResolvedValue({ data: {}, headers: { 'set-cookie': 'session=active; Path=/api; Secure; Max-Age=600' } });
            const provider: ProviderOtp = {
                ...baseProvider,
                proxy: { base_url: 'https://example.com' },
                otp: { verify_otp_url: 'https://example.com/auth/verify', token_response_headers: ['set-cookie'] }
            };
            const result = await verifyOtpAndExchangeToken({
                provider,
                settings: {
                    channel: 'email',
                    providerId: 'imap',
                    transportMode: 'poll',
                    timeoutMs: 5_000,
                    pollIntervalMs: 1_000,
                    clockSkewMs: 10_000,
                    otpPattern: '\\b(\\d{6})\\b',
                    clientConfig: {}
                },
                recipient: 'alice@example.com',
                code: '123456'
            });
            const credentials = result.unwrap();
            expect(credentials.cookie_jar).toBeDefined();
            expect(credentials._cookies).toBeUndefined();
            expect(credentials.expires_at?.getTime()).toBeGreaterThan(Date.now() + 590_000);
        });
        it('exchanges OTP code for credentials and refreshes with refresh_token', async () => {
            vi.spyOn(outboundPolicy, 'assertSafeOAuthUrl').mockImplementation(async (rawUrl) => new URL(rawUrl));
            vi.spyOn(outboundPolicy, 'getOAuthAxiosRequestConfig').mockReturnValue({});
            const postSpy = vi
                .spyOn(axios, 'post')
                .mockResolvedValueOnce({
                    data: { access_token: 'tok-1', refresh_token: 'ref-1', expires_in: 3600 },
                    headers: { 'set-cookie': 'unrelated=1; Max-Age=1' }
                })
                .mockResolvedValueOnce({
                    data: { access_token: 'tok-2', expires_in: 3600 }
                });

            const verifyRes = await verifyOtpAndExchangeToken({
                provider: baseProvider,
                settings: {
                    channel: 'email',
                    providerId: 'imap',
                    transportMode: 'poll',
                    timeoutMs: 60_000,
                    pollIntervalMs: 3_000,
                    clockSkewMs: 10_000,
                    otpPattern: '\\b(\\d{4,8})\\b',
                    clientConfig: {}
                },
                recipient: 'alice@example.com',
                code: '123456'
            });

            expect(verifyRes.isOk()).toBe(true);
            if (verifyRes.isErr()) return;
            expect(verifyRes.value.token).toBe('tok-1');
            expect(verifyRes.value.refresh_token).toBe('ref-1');
            expect(verifyRes.value.expires_at).toBeInstanceOf(Date);
            expect(verifyRes.value.expires_at!.getTime()).toBeGreaterThan(Date.now() + 3_500_000);

            const refreshRes = await refreshOtpCredentials({
                provider: baseProvider,
                credentials: verifyRes.value
            });

            expect(refreshRes.isOk()).toBe(true);
            if (refreshRes.isOk()) {
                expect(refreshRes.value.token).toBe('tok-2');
                expect(refreshRes.value.refresh_token).toBe('ref-1');
            }
            expect(postSpy).toHaveBeenCalledTimes(2);
            expect(postSpy.mock.calls[0]?.[2]).not.toHaveProperty('maxRedirects');
            expect(postSpy.mock.calls[1]?.[2]).not.toHaveProperty('maxRedirects');
        });

        it('supports config-driven cookie + header extraction, request cookie forwarding, and headless auto_relogin', async () => {
            vi.spyOn(outboundPolicy, 'assertSafeOAuthUrl').mockImplementation(async (rawUrl) => new URL(rawUrl));
            vi.spyOn(outboundPolicy, 'getOAuthAxiosRequestConfig').mockReturnValue({});

            const cookieProvider: ProviderOtp = {
                display_name: 'Valmo',
                auth_mode: 'OTP',
                docs: 'https://example.com',
                otp: {
                    default_channel: 'sms',
                    default_transport: 'poll',
                    auto_relogin: true,
                    relogin_params: ['tenant'],
                    token_response_headers: ['set-cookie', 'x-csrf-token'],
                    session_ttl_seconds: 1800,
                    request_otp_url: 'https://valmo.example.com/otp/request',
                    verify_otp_url: 'https://valmo.example.com/otp/verify'
                }
            };

            const postSpy = vi
                .spyOn(axios, 'post')
                .mockResolvedValueOnce({
                    data: { ok: true },
                    headers: { 'set-cookie': ['csrf=req1; HttpOnly; Path=/', 'session=pre; Path=/'] }
                })
                .mockResolvedValueOnce({
                    data: { ok: true },
                    headers: {
                        'set-cookie': ['session=final==; Max-Age=600; HttpOnly; Path=/'],
                        'x-csrf-token': 'hdr-csrf-1'
                    }
                });

            const reqSettings = {
                channel: 'sms' as const,
                providerId: 'sms-gate' as const,
                transportMode: 'poll' as const,
                timeoutMs: 5_000,
                pollIntervalMs: 1_000,
                clockSkewMs: 10_000,
                otpPattern: '\\b(\\d{4,8})\\b',
                clientConfig: { otpProvider: 'sms-gate' }
            };

            const reqRes = await requestOtpCode({ provider: cookieProvider, settings: reqSettings, recipient: '+14155550100' });
            expect(reqRes.isOk()).toBe(true);
            if (reqRes.isErr()) return;
            expect(reqRes.value.cookies).toBe('csrf=req1; session=pre');

            const verifyRes = await verifyOtpAndExchangeToken({
                provider: cookieProvider,
                settings: reqSettings,
                recipient: '+14155550100',
                code: '123456',
                cookieJar: reqRes.value.cookieJar
            });
            expect(verifyRes.isOk()).toBe(true);
            if (verifyRes.isErr()) return;
            expect(verifyRes.value.token).toBeUndefined();
            expect(verifyRes.value._cookies).toBe('csrf=req1; session=final==');
            expect(verifyRes.value.headers).toEqual({ 'x-csrf-token': 'hdr-csrf-1' });
            expect(verifyRes.value.expires_at).toBeInstanceOf(Date);
            expect(postSpy).toHaveBeenNthCalledWith(
                2,
                'https://valmo.example.com/otp/verify',
                expect.anything(),
                expect.objectContaining({
                    headers: expect.objectContaining({ cookie: 'csrf=req1; session=pre' })
                })
            );

            // Rejects stream transport before creating challenge or sending OTP
            const kv = new InMemoryKVStore();
            const store = new OtpChallengeStore(kv);
            const streamRes = await executeOtpLogin({
                provider: cookieProvider,
                providerConfig: makeConfig({ otpProvider: 'imap', otpTransport: 'stream' }),
                environmentId: 9,
                connectionId: 'conn-stream',
                recipient: 'alice@example.com',
                channelOverride: 'email',
                challengeStore: store
            });
            expect(streamRes.isErr()).toBe(true);
            if (streamRes.isErr()) {
                expect(streamRes.error.type).toBe('unsupported_otp_transport');
            }

            // Headless auto_relogin delegates to executeOtpLogin and cleans up challenge
            postSpy
                .mockResolvedValueOnce({
                    data: { ok: true },
                    headers: { 'set-cookie': ['csrf=fresh; HttpOnly'] }
                })
                .mockResolvedValueOnce({
                    data: { ok: true },
                    headers: { 'set-cookie': ['session=rotated; HttpOnly'] }
                });

            const reloginRes = await refreshOtpCredentials({
                provider: cookieProvider,
                credentials: { ...verifyRes.value, _cookies: 'stale=old', login_params: { tenant: 'tenant-1' } },
                providerConfig: makeConfig({ otpProvider: 'sms-gate', otpTransport: 'poll', otpTimeoutMs: '5000' }),
                environmentId: 10,
                connectionId: 'conn-valmo',
                challengeStore: store,
                fetchMessages: async () =>
                    Ok({
                        messages: [
                            {
                                provider: 'sms-gate',
                                channel: 'sms',
                                messageId: 'relogin-otp-1',
                                recipient: '+14155550100',
                                body: 'Your Valmo OTP is 445566',
                                receivedAt: new Date().toISOString()
                            }
                        ]
                    })
            });

            expect(reloginRes.isOk()).toBe(true);
            if (reloginRes.isOk()) {
                // Must NOT carry stale=old from expired credentials
                expect(reloginRes.value._cookies).toBe('csrf=fresh; session=rotated');
                // Falls back to session_ttl_seconds (1800s) when Set-Cookie has no Max-Age/Expires
                expect(reloginRes.value.expires_at).toBeInstanceOf(Date);
            }
            expect(await store.getPendingChallenge(10, 'sms', '+14155550100')).toBeNull();
            expect(postSpy).toHaveBeenNthCalledWith(3, expect.any(String), expect.objectContaining({ tenant: 'tenant-1' }), expect.anything());
            expect(postSpy).toHaveBeenNthCalledWith(4, expect.any(String), expect.objectContaining({ tenant: 'tenant-1' }), expect.anything());
            postSpy.mockResolvedValueOnce({ data: { ok: false }, headers: {} });
            const rejected = await verifyOtpAndExchangeToken({
                provider: cookieProvider,
                settings: reqSettings,
                recipient: '+14155550100',
                code: '123456',
                cookieJar: reqRes.value.cookieJar
            });
            expect(rejected.isErr()).toBe(true);

            postSpy.mockResolvedValueOnce({ data: {}, headers: { 'set-cookie': 'session=renewed; Path=/; Secure' } });
            const renewed = await refreshOtpCredentials({
                provider: { ...cookieProvider, otp: { ...cookieProvider.otp!, refresh_url: 'https://valmo.example.com/otp/refresh' } },
                credentials: { ...verifyRes.value, refresh_token: 'refresh-token' }
            });
            expect(renewed.isOk()).toBe(true);
            expect(postSpy).toHaveBeenLastCalledWith(
                'https://valmo.example.com/otp/refresh',
                expect.anything(),
                expect.objectContaining({ headers: expect.objectContaining({ cookie: 'csrf=req1; session=final==' }) })
            );
        });
    });
});
