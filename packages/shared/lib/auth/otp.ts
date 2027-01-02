import crypto from 'node:crypto';

import { axiosInstance as axios, Err, getLogger, Ok } from '@nangohq/utils';

import * as imapClient from '../clients/imap.client.js';
import * as jmapClient from '../clients/jmap.client.js';
import * as smsGateClient from '../clients/smsGate.client.js';
import { envs } from '../env.js';
import { assertSafeOAuthUrl, getOAuthAxiosRequestConfig } from '../services/proxy/outbound-policy.js';
import { NangoError } from '../utils/error.js';
import { applyResponseCookies, extractResponseHeaderValues, getActiveCookies, getScopedCookieHeader, restoreCookieJar } from '../utils/http.js';

import type { Config as ProviderConfig } from '../models/Provider.js';
import type { EncryptionManager } from '../utils/encryption.manager.js';
import type { KVStore } from '@nangohq/kvstore';
import type {
    InboundOtpMessage,
    OtpChallengeRecord,
    OtpChannel,
    OtpCredentials,
    OtpIntegrationSettings,
    OtpProviderId,
    OtpTransportMode,
    ProviderOtp
} from '@nangohq/types';
import type { Result } from '@nangohq/utils';

const logger = getLogger('otp-auth');

const MAX_TIMEOUT_MS = 180_000;
const MIN_POLL_INTERVAL_MS = 1_000;
const DEFAULT_CLOCK_SKEW_MS = envs.NANGO_OTP_CLOCK_SKEW_MS;
const DEFAULT_OTP_PATTERN = '\\b(\\d{4,8})\\b';
const MAX_REGEX_LENGTH = 256;
const DEDUP_TTL_MS = 5 * 60 * 1_000;
const WEBHOOK_POLL_CHECK_MS = 250;
const MAX_POLL_BACKOFF_MS = 15_000;

const EMAIL_PROVIDERS = new Set<OtpProviderId>(['imap', 'jmap', 'postal']);
const SMS_PROVIDERS = new Set<OtpProviderId>(['sms-gate']);

const PROVIDER_TRANSPORTS: Record<OtpProviderId, Set<OtpTransportMode>> = {
    imap: new Set(['poll', 'stream']),
    jmap: new Set(['poll', 'stream']),
    postal: new Set(['webhook']),
    'sms-gate': new Set(['webhook', 'poll', 'webhook_and_poll'])
};

export type IngestOtpOutcome = 'stored' | 'duplicate' | 'no_pending_challenge' | 'filtered_out' | 'no_otp_found' | 'already_resolved';

export interface OtpEncryptor {
    shouldEncrypt(): boolean;
    encryptSync(value: string): [string, string, string];
    decryptSync(encrypted: string, iv: string, tag: string): string;
}

interface EncryptedOtpPayload {
    v: 1;
    c: string;
    iv: string;
    tag: string;
}

function validateRegex(pattern: string, label: string): Result<RegExp, NangoError> {
    if (pattern.length > MAX_REGEX_LENGTH) {
        return Err(new NangoError('invalid_otp_config', { message: `${label} exceeds maximum length of ${MAX_REGEX_LENGTH}` }));
    }
    try {
        return Ok(new RegExp(pattern, 'i'));
    } catch {
        return Err(new NangoError('invalid_otp_config', { message: `${label} is not a valid regular expression` }));
    }
}

export function isOtpProviderId(value: string): value is OtpProviderId {
    return value === 'imap' || value === 'jmap' || value === 'postal' || value === 'sms-gate';
}

function isOtpChannel(value: string): value is OtpChannel {
    return value === 'email' || value === 'sms';
}

function isOtpTransportMode(value: string): value is OtpTransportMode {
    return value === 'webhook' || value === 'poll' || value === 'webhook_and_poll' || value === 'stream';
}

/**
 * Parses and validates OTP integration settings from flat `config.custom` keys and provider defaults.
 */
export function getOtpSettings(config: ProviderConfig, provider: ProviderOtp, channelOverride?: OtpChannel): Result<OtpIntegrationSettings, NangoError> {
    const custom = config.custom ?? {};
    const otpConfig = provider.otp;

    const rawProvider = custom['otpProvider']?.trim();
    if (!rawProvider) {
        return Err(new NangoError('missing_otp_provider'));
    }
    if (!isOtpProviderId(rawProvider)) {
        return Err(new NangoError('invalid_otp_config', { message: `Unsupported OTP provider '${rawProvider}'` }));
    }
    const providerId: OtpProviderId = rawProvider;

    const rawChannel = channelOverride ?? custom['otpChannel']?.trim() ?? otpConfig?.default_channel ?? (SMS_PROVIDERS.has(providerId) ? 'sms' : 'email');
    if (!isOtpChannel(rawChannel)) {
        return Err(new NangoError('invalid_otp_config', { message: `Invalid OTP channel '${rawChannel}'` }));
    }
    const channel: OtpChannel = rawChannel;

    if (channel === 'email' && !EMAIL_PROVIDERS.has(providerId)) {
        return Err(new NangoError('invalid_otp_config', { message: `Provider '${providerId}' does not support email OTP` }));
    }
    if (channel === 'sms' && !SMS_PROVIDERS.has(providerId)) {
        return Err(new NangoError('invalid_otp_config', { message: `Provider '${providerId}' does not support SMS OTP` }));
    }

    const defaultTransportForProvider: OtpTransportMode = providerId === 'postal' ? 'webhook' : providerId === 'sms-gate' ? 'webhook_and_poll' : 'poll';
    const rawTransport = custom['otpTransport']?.trim() ?? otpConfig?.default_transport ?? defaultTransportForProvider;
    if (!isOtpTransportMode(rawTransport)) {
        return Err(new NangoError('unsupported_otp_transport', { message: `Invalid OTP transport '${rawTransport}'` }));
    }
    const transportMode: OtpTransportMode = rawTransport;

    if (!PROVIDER_TRANSPORTS[providerId].has(transportMode)) {
        return Err(new NangoError('unsupported_otp_transport', { message: `Provider '${providerId}' does not support transport '${transportMode}'` }));
    }

    const defaultTimeout = envs.NANGO_OTP_DEFAULT_TIMEOUT_MS;
    const defaultPollInterval = envs.NANGO_OTP_DEFAULT_POLL_INTERVAL_MS;
    const defaultClockSkew = envs.NANGO_OTP_CLOCK_SKEW_MS;

    const rawTimeout = custom['otpTimeoutMs'] ? Number(custom['otpTimeoutMs']) : otpConfig?.timeout_ms ?? defaultTimeout;
    const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout > 0 ? Math.min(rawTimeout, MAX_TIMEOUT_MS) : Math.min(defaultTimeout, MAX_TIMEOUT_MS);

    const rawPollInterval = custom['otpPollIntervalMs'] ? Number(custom['otpPollIntervalMs']) : otpConfig?.poll_interval_ms ?? defaultPollInterval;
    const pollIntervalMs =
        Number.isFinite(rawPollInterval) && rawPollInterval > 0
            ? Math.max(rawPollInterval, MIN_POLL_INTERVAL_MS)
            : Math.max(defaultPollInterval, MIN_POLL_INTERVAL_MS);

    const rawClockSkew = custom['otpClockSkewMs'] ? Number(custom['otpClockSkewMs']) : defaultClockSkew;
    const clockSkewMs = Number.isFinite(rawClockSkew) && rawClockSkew >= 0 ? rawClockSkew : defaultClockSkew;

    const otpPattern = custom['otpPattern']?.trim() || otpConfig?.otp_pattern?.trim() || DEFAULT_OTP_PATTERN;
    const otpPatternCheck = validateRegex(otpPattern, 'otpPattern');
    if (otpPatternCheck.isErr()) {
        return Err(otpPatternCheck.error);
    }

    const senderFilter = custom['otpSenderFilter']?.trim() || otpConfig?.sender_filter?.trim() || undefined;
    const subjectPattern = custom['otpSubjectPattern']?.trim() || otpConfig?.subject_pattern?.trim() || undefined;
    if (subjectPattern) {
        const subjectCheck = validateRegex(subjectPattern, 'otpSubjectPattern');
        if (subjectCheck.isErr()) {
            return Err(subjectCheck.error);
        }
    }

    return Ok({
        channel,
        providerId,
        transportMode,
        timeoutMs,
        pollIntervalMs,
        clockSkewMs,
        otpPattern,
        senderFilter,
        subjectPattern,
        clientConfig: { ...custom }
    });
}

/**
 * Normalizes an email address (trim + lowercase) or phone number (E.164 digits with leading '+').
 */
export function normalizeRecipient(channel: OtpChannel, raw: string): Result<string, NangoError> {
    const trimmed = raw.trim();
    if (!trimmed) {
        return Err(new NangoError('invalid_otp_recipient'));
    }

    if (channel === 'email') {
        const normalized = trimmed.toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) {
            return Err(new NangoError('invalid_otp_recipient', { message: 'Invalid email recipient' }));
        }
        return Ok(normalized);
    }

    const digits = trimmed.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15) {
        return Err(new NangoError('invalid_otp_recipient', { message: 'Invalid SMS phone number recipient' }));
    }
    return Ok(`+${digits}`);
}

/**
 * Checks whether an inbound message matches a pending OTP challenge's channel, recipient,
 * timestamp window, sender filter, and subject pattern.
 */
export function matchesChallengeFilters(message: InboundOtpMessage, challenge: OtpChallengeRecord, clockSkewMs = DEFAULT_CLOCK_SKEW_MS): boolean {
    if (message.channel !== challenge.channel) {
        return false;
    }

    const normalizedMsgRecipient = normalizeRecipient(challenge.channel, message.recipient);
    if (normalizedMsgRecipient.isErr() || normalizedMsgRecipient.value !== challenge.recipient) {
        return false;
    }

    const receivedAtMs = Date.parse(message.receivedAt);
    if (Number.isNaN(receivedAtMs) || receivedAtMs < challenge.requestedAtMs - clockSkewMs) {
        return false;
    }

    if (challenge.senderFilter) {
        const sender = (message.sender ?? '').toLowerCase();
        if (!sender.includes(challenge.senderFilter.toLowerCase())) {
            return false;
        }
    }

    if (challenge.subjectPattern) {
        const subjectRegex = validateRegex(challenge.subjectPattern, 'subjectPattern');
        if (subjectRegex.isErr()) {
            return false;
        }
        if (!subjectRegex.value.test(message.subject ?? '')) {
            return false;
        }
    }

    return true;
}

/**
 * Extracts an OTP code from a message body using capture group 1 when present, or the full match.
 */
export function extractOtpCode(body: string, pattern = DEFAULT_OTP_PATTERN): string | null {
    if (!body) {
        return null;
    }
    const regexResult = validateRegex(pattern, 'otpPattern');
    if (regexResult.isErr()) {
        return null;
    }
    const match = regexResult.value.exec(body);
    if (!match) {
        return null;
    }
    const code = (match[1] ?? match[0])?.trim();
    return code || null;
}

function challengeKey(environmentId: number, challengeId: string): string {
    return `otp:challenge:${environmentId}:${challengeId}`;
}

function pendingKey(environmentId: number, channel: OtpChannel, recipient: string): string {
    return `otp:pending:${environmentId}:${channel}:${recipient}`;
}

function dedupKey(environmentId: number, provider: OtpProviderId, messageId: string): string {
    return `otp:dedup:${environmentId}:${provider}:${messageId}`;
}

/**
 * Short-lived KV-backed store for OTP challenges and cross-transport message deduplication.
 */
export class OtpChallengeStore {
    private readonly kv: KVStore;
    private readonly encryptor?: OtpEncryptor | EncryptionManager | undefined;

    constructor(kv: KVStore, encryptor?: OtpEncryptor | EncryptionManager) {
        this.kv = kv;
        this.encryptor = encryptor;
    }

    public async createChallenge(args: {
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
        timeoutMs: number;
        nowMs?: number | undefined;
    }): Promise<Result<OtpChallengeRecord, NangoError>> {
        const normalizedRecipient = normalizeRecipient(args.channel, args.recipient);
        if (normalizedRecipient.isErr()) {
            return Err(normalizedRecipient.error);
        }

        const nowMs = args.nowMs ?? Date.now();
        const challengeId = crypto.randomUUID();
        const record: OtpChallengeRecord = {
            challengeId,
            environmentId: args.environmentId,
            providerConfigKey: args.providerConfigKey,
            connectionId: args.connectionId,
            channel: args.channel,
            providerId: args.providerId,
            transportMode: args.transportMode,
            recipient: normalizedRecipient.value,
            senderFilter: args.senderFilter,
            subjectPattern: args.subjectPattern,
            otpPattern: args.otpPattern,
            requestedAtMs: nowMs,
            expiresAtMs: nowMs + args.timeoutMs,
            status: 'pending'
        };

        const pKey = pendingKey(args.environmentId, args.channel, normalizedRecipient.value);
        const cKey = challengeKey(args.environmentId, challengeId);
        const created = await this.kv.setNxWithCompanion({
            mainKey: pKey,
            companionKey: cKey,
            value: challengeId,
            companionValue: JSON.stringify(record),
            ttlMs: args.timeoutMs
        });

        if (!created) {
            return Err(new NangoError('otp_challenge_conflict'));
        }

        return Ok(record);
    }

    public async getPendingChallenge(environmentId: number, channel: OtpChannel, recipient: string): Promise<OtpChallengeRecord | null> {
        const normalized = normalizeRecipient(channel, recipient);
        if (normalized.isErr()) {
            return null;
        }
        const challengeId = await this.kv.get(pendingKey(environmentId, channel, normalized.value));
        if (!challengeId) {
            return null;
        }
        return this.getChallengeById(environmentId, challengeId);
    }

    public async getChallengeById(environmentId: number, challengeId: string): Promise<OtpChallengeRecord | null> {
        const raw = await this.kv.get(challengeKey(environmentId, challengeId));
        if (!raw) {
            return null;
        }
        try {
            return JSON.parse(raw) as OtpChallengeRecord;
        } catch {
            return null;
        }
    }

    public async markMessageSeen(environmentId: number, provider: OtpProviderId, messageId: string, ttlMs = DEDUP_TTL_MS): Promise<boolean> {
        const key = dedupKey(environmentId, provider, messageId);
        const existing = await this.kv.get(key);
        if (existing !== null) {
            return false;
        }
        await this.kv.set(key, '1', { canOverride: false, ttlMs });
        return true;
    }

    public async recordReceivedOtp(environmentId: number, challengeId: string, code: string, messageId: string): Promise<boolean> {
        const cKey = challengeKey(environmentId, challengeId);
        const raw = await this.kv.get(cKey);
        if (!raw) {
            return false;
        }

        let current: OtpChallengeRecord;
        try {
            current = JSON.parse(raw) as OtpChallengeRecord;
        } catch {
            return false;
        }

        if (current.status !== 'pending') {
            return false;
        }

        const remainingTtlMs = Math.max(1_000, current.expiresAtMs - Date.now());
        const encryptedCode = this.encryptCode(code);
        const updated: OtpChallengeRecord = {
            ...current,
            status: 'received',
            encryptedCode,
            matchedMessageId: messageId
        };

        return this.kv.setIfValueEquals(cKey, raw, JSON.stringify(updated), remainingTtlMs);
    }

    public async consumeOtp(environmentId: number, challengeId: string): Promise<string | null> {
        const cKey = challengeKey(environmentId, challengeId);
        const raw = await this.kv.get(cKey);
        if (!raw) {
            return null;
        }

        let current: OtpChallengeRecord;
        try {
            current = JSON.parse(raw) as OtpChallengeRecord;
        } catch {
            return null;
        }

        if (current.status !== 'received' || !current.encryptedCode) {
            return null;
        }

        const remainingTtlMs = Math.max(1_000, current.expiresAtMs - Date.now());
        const consumed: OtpChallengeRecord = {
            ...current,
            status: 'consumed',
            encryptedCode: undefined
        };

        const transitioned = await this.kv.setIfValueEquals(cKey, raw, JSON.stringify(consumed), remainingTtlMs);
        if (!transitioned) {
            return null;
        }

        await this.kv.deleteIfValueEquals(pendingKey(environmentId, current.channel, current.recipient), challengeId);
        return this.decryptCode(current.encryptedCode);
    }

    public async cleanupChallenge(challenge: Pick<OtpChallengeRecord, 'environmentId' | 'challengeId' | 'channel' | 'recipient'>): Promise<void> {
        await Promise.all([
            this.kv.delete(challengeKey(challenge.environmentId, challenge.challengeId)),
            this.kv.deleteIfValueEquals(pendingKey(challenge.environmentId, challenge.channel, challenge.recipient), challenge.challengeId)
        ]);
    }

    private encryptCode(code: string): string {
        if (this.encryptor?.shouldEncrypt()) {
            const [ciphertext, iv, tag] = this.encryptor.encryptSync(code);
            const payload: EncryptedOtpPayload = { v: 1, c: ciphertext, iv, tag };
            return JSON.stringify(payload);
        }
        return code;
    }

    private decryptCode(stored: string): string | null {
        if (this.encryptor?.shouldEncrypt()) {
            try {
                const payload = JSON.parse(stored) as EncryptedOtpPayload;
                if (payload?.v === 1 && payload.c && payload.iv && payload.tag) {
                    return this.encryptor.decryptSync(payload.c, payload.iv, payload.tag);
                }
            } catch {
                return null;
            }
            return null;
        }
        return stored;
    }
}

function isTransportAllowed(challengeMode: OtpTransportMode | undefined, deliveryTransport: 'webhook' | 'poll' | 'stream' | undefined): boolean {
    if (!challengeMode || !deliveryTransport) {
        return true;
    }
    if (deliveryTransport === 'webhook') {
        return challengeMode === 'webhook' || challengeMode === 'webhook_and_poll';
    }
    if (deliveryTransport === 'poll') {
        return challengeMode === 'poll' || challengeMode === 'webhook_and_poll';
    }
    return challengeMode === 'stream';
}

/**
 * Shared ingestion pipeline for both push webhooks and polling clients.
 */
export async function ingestInboundOtpMessage({
    store,
    environmentId,
    message,
    clockSkewMs = DEFAULT_CLOCK_SKEW_MS,
    transport
}: {
    store: OtpChallengeStore;
    environmentId: number;
    message: InboundOtpMessage;
    clockSkewMs?: number;
    transport?: 'webhook' | 'poll' | 'stream' | undefined;
}): Promise<IngestOtpOutcome> {
    const challenge = await store.getPendingChallenge(environmentId, message.channel, message.recipient);
    if (!challenge) {
        return 'no_pending_challenge';
    }

    if (challenge.status !== 'pending') {
        return 'already_resolved';
    }

    if (message.provider !== challenge.providerId || !isTransportAllowed(challenge.transportMode, transport)) {
        return 'filtered_out';
    }

    const isFirstSeen = await store.markMessageSeen(environmentId, message.provider, message.messageId);
    if (!isFirstSeen) {
        return 'duplicate';
    }

    if (!matchesChallengeFilters(message, challenge, clockSkewMs)) {
        return 'filtered_out';
    }

    const code = extractOtpCode(message.body, challenge.otpPattern);
    if (!code) {
        return 'no_otp_found';
    }

    const stored = await store.recordReceivedOtp(environmentId, challenge.challengeId, code, message.messageId);
    return stored ? 'stored' : 'already_resolved';
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
        if (signal?.aborted) {
            resolve();
            return;
        }
        const timer = setTimeout(() => {
            signal?.removeEventListener('abort', onAbort);
            resolve();
        }, ms);
        const onAbort = () => {
            clearTimeout(timer);
            resolve();
        };
        signal?.addEventListener('abort', onAbort, { once: true });
    });
}

async function fetchMessagesForProvider({
    providerId,
    recipient,
    since,
    cursor,
    config,
    signal,
    onBatch
}: {
    providerId: OtpProviderId;
    recipient: string;
    since: Date;
    cursor?: string | undefined;
    config: Record<string, string>;
    signal?: AbortSignal | undefined;
    onBatch?: ((batch: { messages: InboundOtpMessage[]; nextCursor?: string | undefined }) => Promise<boolean> | boolean) | undefined;
}): Promise<Result<{ messages: InboundOtpMessage[]; nextCursor?: string | undefined }, NangoError>> {
    switch (providerId) {
        case 'imap':
            return imapClient.fetchSince({ recipient, since, cursor, config, signal, onBatch });
        case 'jmap':
            return jmapClient.fetchSince({ recipient, since, cursor, config, signal });
        case 'sms-gate':
            return smsGateClient.fetchSince({ recipient, since, cursor, config, signal });
        case 'postal':
            return Err(new NangoError('unsupported_otp_transport', { message: 'Postal only supports webhook transport' }));
    }
}

export type FetchMessagesFn = typeof fetchMessagesForProvider;

/**
 * Polls the configured inbound provider until an OTP code arrives (via webhook or poll),
 * the signal aborts, or the challenge timeout expires.
 */
export async function runOtpPollingLoop({
    store,
    challenge,
    settings,
    signal,
    fetchMessages = fetchMessagesForProvider
}: {
    store: OtpChallengeStore;
    challenge: OtpChallengeRecord;
    settings: OtpIntegrationSettings;
    signal?: AbortSignal | undefined;
    fetchMessages?: FetchMessagesFn | undefined;
}): Promise<Result<string, NangoError>> {
    const deadlineMs = challenge.expiresAtMs;
    const since = new Date(challenge.requestedAtMs - settings.clockSkewMs);
    let cursor: string | undefined;
    let consecutiveFailures = 0;

    // Ingestion is decoupled from consumption so callbacks never consume an OTP
    // after the polling timeout has won Promise.race.
    const ingestBatchMessages = async (batchMessages: InboundOtpMessage[], attemptSignal?: AbortSignal): Promise<boolean> => {
        if (batchMessages.length === 0) {
            return false;
        }
        let resolved = false;
        for (const message of batchMessages) {
            if (Date.now() >= deadlineMs || signal?.aborted || attemptSignal?.aborted) {
                break;
            }
            const outcome = await ingestInboundOtpMessage({
                store,
                environmentId: challenge.environmentId,
                message,
                clockSkewMs: settings.clockSkewMs,
                transport: 'poll'
            });
            if (outcome === 'stored' || outcome === 'already_resolved') {
                resolved = true;
                break;
            }
        }
        return resolved;
    };

    while (Date.now() < deadlineMs && !signal?.aborted) {
        const existingCode = await store.consumeOtp(challenge.environmentId, challenge.challengeId);
        if (existingCode) {
            return Ok(existingCode);
        }

        const remainingBeforeFetchMs = deadlineMs - Date.now();
        if (remainingBeforeFetchMs <= 0) {
            break;
        }

        const attemptController = new AbortController();
        const onCallerAbort = () => attemptController.abort();
        signal?.addEventListener('abort', onCallerAbort, { once: true });

        let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
        let fetchResult: Awaited<ReturnType<FetchMessagesFn>> | null = null;
        let attemptClosed = false;
        let resolvedInBatch = false;

        const onBatch = async (batch: { messages: InboundOtpMessage[]; nextCursor?: string | undefined }): Promise<boolean> => {
            if (attemptClosed || Date.now() >= deadlineMs || attemptController.signal.aborted) {
                return true;
            }
            const resolved = await ingestBatchMessages(batch.messages, attemptController.signal);
            // Advance the cursor only after the batch finishes ingesting cleanly.
            if (!attemptClosed && !attemptController.signal.aborted && batch.nextCursor) {
                cursor = batch.nextCursor;
            }
            if (resolved) {
                resolvedInBatch = true;
                return true;
            }
            return attemptClosed || Date.now() >= deadlineMs || attemptController.signal.aborted;
        };

        try {
            const timeoutPromise = new Promise<null>((resolve) => {
                deadlineTimer = setTimeout(() => {
                    attemptClosed = true;
                    attemptController.abort();
                    resolve(null);
                }, remainingBeforeFetchMs);
            });

            fetchResult = await Promise.race([
                fetchMessages({
                    providerId: settings.providerId,
                    recipient: challenge.recipient,
                    since,
                    cursor,
                    config: settings.clientConfig,
                    signal: attemptController.signal,
                    onBatch
                }),
                timeoutPromise
            ]);
        } finally {
            attemptClosed = true;
            if (deadlineTimer) {
                clearTimeout(deadlineTimer);
            }
            signal?.removeEventListener('abort', onCallerAbort);
        }

        // Consume in the polling loop (single owner) if an earlier completed batch resolved
        // the challenge, even if a subsequent batch failed or hit the deadline.
        if (resolvedInBatch) {
            const batchCode = await store.consumeOtp(challenge.environmentId, challenge.challengeId);
            if (batchCode) {
                return Ok(batchCode);
            }
        }

        if (signal?.aborted || fetchResult === null || Date.now() >= deadlineMs) {
            break;
        }

        if (fetchResult.isErr()) {
            const lateCode = await store.consumeOtp(challenge.environmentId, challenge.challengeId);
            if (lateCode) {
                return Ok(lateCode);
            }
            consecutiveFailures += 1;
            const jitter = Math.floor(Math.random() * 250);
            const delayMs = Math.min(MAX_POLL_BACKOFF_MS, settings.pollIntervalMs * 2 ** Math.min(consecutiveFailures, 4) + jitter);
            const remainingMs = deadlineMs - Date.now();
            if (remainingMs <= 0) {
                break;
            }
            logger.warning('OTP poll attempt failed; retrying with backoff', {
                providerId: settings.providerId,
                errorType: fetchResult.error.type,
                consecutiveFailures
            });
            await sleep(Math.min(delayMs, remainingMs), signal);
            continue;
        }

        consecutiveFailures = 0;
        if (fetchResult.value.messages.length > 0) {
            await ingestBatchMessages(fetchResult.value.messages);
        }
        cursor = fetchResult.value.nextCursor ?? cursor;

        const afterTickCode = await store.consumeOtp(challenge.environmentId, challenge.challengeId);
        if (afterTickCode) {
            return Ok(afterTickCode);
        }

        const remainingMs = deadlineMs - Date.now();
        if (remainingMs <= 0) {
            break;
        }
        await sleep(Math.min(settings.pollIntervalMs, remainingMs), signal);
    }

    return Err(new NangoError('otp_timeout'));
}

/**
 * Waits for an OTP code using the configured transport mode (`webhook`, `poll`, `webhook_and_poll`, or `stream`).
 */
export async function waitForOtpCode({
    store,
    challenge,
    settings,
    signal,
    fetchMessages
}: {
    store: OtpChallengeStore;
    challenge: OtpChallengeRecord;
    settings: OtpIntegrationSettings;
    signal?: AbortSignal | undefined;
    fetchMessages?: FetchMessagesFn | undefined;
}): Promise<Result<string, NangoError>> {
    if (settings.transportMode === 'stream') {
        return Err(new NangoError('unsupported_otp_transport', { message: 'OTP stream transport is not implemented' }));
    }

    if (settings.transportMode === 'webhook') {
        while (Date.now() < challenge.expiresAtMs && !signal?.aborted) {
            const code = await store.consumeOtp(challenge.environmentId, challenge.challengeId);
            if (code) {
                return Ok(code);
            }
            const remainingMs = challenge.expiresAtMs - Date.now();
            if (remainingMs <= 0) {
                break;
            }
            await sleep(Math.min(WEBHOOK_POLL_CHECK_MS, remainingMs), signal);
        }
        return Err(new NangoError('otp_timeout'));
    }

    return runOtpPollingLoop({ store, challenge, settings, signal, fetchMessages });
}

function encodeRequestBody(body: Record<string, unknown>, format: 'json' | 'form'): { data: string | Record<string, unknown>; contentType: string } {
    if (format === 'form') {
        const params = new URLSearchParams();
        for (const [key, value] of Object.entries(body)) {
            if (value !== undefined && value !== null) {
                params.append(key, String(value));
            }
        }
        return { data: params.toString(), contentType: 'application/x-www-form-urlencoded' };
    }
    return { data: body, contentType: 'application/json' };
}

function getByPath(obj: unknown, path?: string): unknown {
    if (!obj || typeof obj !== 'object' || !path) {
        return undefined;
    }
    return path.split('.').reduce<unknown>((acc, key) => {
        if (acc && typeof acc === 'object' && key in (acc as Record<string, unknown>)) {
            return (acc as Record<string, unknown>)[key];
        }
        return undefined;
    }, obj);
}

/**
 * Optionally triggers the target provider's OTP delivery endpoint (`provider.otp.request_otp_url`).
 * When `token_response_headers` includes `set-cookie`, captures session/CSRF cookies for the verify step.
 */
export async function requestOtpCode({
    provider,
    settings,
    recipient,
    extraParams
}: {
    provider: ProviderOtp;
    settings: OtpIntegrationSettings;
    recipient: string;
    extraParams?: Record<string, string> | undefined;
}): Promise<Result<{ cookies?: string | undefined; cookieJar?: string | undefined }, NangoError>> {
    const requestUrl = provider.otp?.request_otp_url;
    if (!requestUrl) {
        return Ok({});
    }

    try {
        await assertSafeOAuthUrl(requestUrl);
        const bodyFormat = provider.otp?.body_format ?? 'json';
        const payload: Record<string, unknown> = {
            ...provider.otp?.request_otp_params,
            ...extraParams,
            recipient,
            channel: settings.channel
        };
        const { data, contentType } = encodeRequestBody(payload, bodyFormat);
        const wantsCookies = capturesCookies(provider);
        const response = await axios.post(requestUrl, data, {
            headers: {
                'content-type': contentType,
                ...provider.otp?.request_otp_headers
            },
            ...getOAuthAxiosRequestConfig(),
            ...(wantsCookies ? { maxRedirects: 0 } : {})
        });

        if (wantsCookies && response.headers) {
            const jar = restoreCookieJar();
            applyResponseCookies(jar, response.headers, requestUrl);
            return Ok({ cookies: jar.getCookieStringSync(requestUrl) || undefined, cookieJar: JSON.stringify(jar.serializeSync()) });
        }

        return Ok({});
    } catch (err) {
        logger.error('Failed to request OTP code from target provider', { errorType: err instanceof Error ? err.name : 'unknown' });
        return Err(new NangoError('otp_request_failed'));
    }
}

function capturesCookies(provider: ProviderOtp): boolean {
    return provider.otp?.token_response_headers?.some((header) => header.toLowerCase() === 'set-cookie') ?? false;
}

function hasHeaderCaseInsensitive(headers: Record<string, string> | undefined, targetName: string): boolean {
    if (!headers) {
        return false;
    }
    const lowerTarget = targetName.toLowerCase();
    return Object.keys(headers).some((key) => key.toLowerCase() === lowerTarget);
}

/**
 * Config-driven parser for OTP verify/refresh responses.
 * Extracts body tokens, `Set-Cookie` pairs (merged with `initialCookies` under `_cookies`),
 * and any other configured `token_response_headers`.
 * Succeeds if at least one configured artifact (`token`, `_cookies`, or captured header) is present.
 */
function parseOtpVerifyResponse({
    data,
    headers,
    provider,
    channel,
    recipient,
    cookieJar,
    responseUrl
}: {
    data: unknown;
    headers?: Record<string, any> | undefined;
    provider: ProviderOtp;
    channel: OtpChannel;
    recipient: string;
    cookieJar?: string | undefined;
    responseUrl: string;
}): Result<OtpCredentials, NangoError> {
    const mapping = provider.otp?.token_response;
    const responseHeadersConfig = provider.otp?.token_response_headers;

    const shouldReadBodyDefaults = Boolean(mapping) || !responseHeadersConfig?.length;
    const rawToken = mapping ? getByPath(data, mapping.token) : shouldReadBodyDefaults ? (getByPath(data, 'access_token') ?? getByPath(data, 'token')) : undefined;
    const token = typeof rawToken === 'string' && rawToken ? rawToken : undefined;

    const rawRefreshToken = mapping?.refresh_token
        ? getByPath(data, mapping.refresh_token)
        : shouldReadBodyDefaults
          ? getByPath(data, 'refresh_token')
          : undefined;
    const refreshToken = typeof rawRefreshToken === 'string' && rawRefreshToken ? rawRefreshToken : undefined;

    const wantsCookies = capturesCookies(provider);
    const jar = restoreCookieJar(wantsCookies ? cookieJar : undefined);
    const issuedCookies = wantsCookies && applyResponseCookies(jar, headers, responseUrl);
    const activeCookies = wantsCookies ? getActiveCookies(jar) : [];
    // The flattened representation is for compatibility only. Proxy requests select cookies from the jar using the actual URL.
    const mergedCookies = wantsCookies ? jar.getCookieStringSync(responseUrl) : undefined;
    const capturedHeaders: Record<string, string> = {};

    if (responseHeadersConfig?.length && headers) {
        const extracted = extractResponseHeaderValues(headers, responseHeadersConfig);

        for (const headerName of responseHeadersConfig) {
            if (headerName.toLowerCase() === 'set-cookie') {
                continue;
            }
            const value = extracted[headerName];
            if (value !== undefined) {
                capturedHeaders[headerName] = value;
            }
        }
    }

    const hasCapturedHeaders = Object.keys(capturedHeaders).length > 0;
    if (!token && !issuedCookies && !hasCapturedHeaders) {
        return Err(new NangoError('otp_verify_failed', { message: 'OTP verification response did not contain any configured credentials' }));
    }

    // Expiry priority: 1) body token_expiration, 2) earliest future Set-Cookie expiry, 3) session_ttl_seconds fallback
    let expiresAt: Date | undefined;
    const rawExpiry = mapping?.token_expiration
        ? getByPath(data, mapping.token_expiration)
        : shouldReadBodyDefaults
          ? (getByPath(data, 'expires_in') ?? getByPath(data, 'expires_at'))
          : undefined;

    if (rawExpiry !== undefined && rawExpiry !== null) {
        if (mapping?.token_expiration_strategy === 'expireIn' || (typeof rawExpiry === 'number' && !mapping?.token_expiration_strategy)) {
            const seconds = Number(rawExpiry);
            if (Number.isFinite(seconds) && seconds > 0) {
                expiresAt = new Date(Date.now() + seconds * 1_000);
            }
        } else {
            const parsed = new Date(String(rawExpiry));
            if (!Number.isNaN(parsed.getTime())) {
                expiresAt = parsed;
            }
        }
    }

    if (activeCookies.length > 0) {
        const expiry = Math.min(...activeCookies.map((cookie) => cookie.expiryTime() ?? Infinity));
        if (Number.isFinite(expiry) && (!expiresAt || expiry < expiresAt.getTime())) {
            expiresAt = new Date(expiry);
        }
    }

    if (!expiresAt) {
        const fallbackTtl = provider.otp?.session_ttl_seconds;
        if (typeof fallbackTtl === 'number' && Number.isFinite(fallbackTtl) && fallbackTtl > 0) {
            expiresAt = new Date(Date.now() + fallbackTtl * 1_000);
        }
    }

    const credentials: OtpCredentials = {
        type: 'OTP',
        raw: (data && typeof data === 'object' ? (data as Record<string, unknown>) : {}) as Record<string, any>,
        channel,
        recipient,
        ...(token ? { token } : {}),
        ...(refreshToken ? { refresh_token: refreshToken } : {}),
        ...(mergedCookies ? { _cookies: mergedCookies } : {}),
        ...(activeCookies.length > 0 ? { cookie_jar: JSON.stringify(jar.serializeSync()) } : {}),
        ...(hasCapturedHeaders ? { headers: capturedHeaders } : {}),
        expires_at: expiresAt
    };

    return Ok(credentials);
}

/**
 * Verifies the received OTP code against `provider.otp.verify_otp_url` and exchanges it for `OtpCredentials`.
 */
export async function verifyOtpAndExchangeToken({
    provider,
    settings,
    recipient,
    code,
    extraParams,
    cookieJar
}: {
    provider: ProviderOtp;
    settings: OtpIntegrationSettings;
    recipient: string;
    code: string;
    extraParams?: Record<string, string> | undefined;
    cookieJar?: string | undefined;
}): Promise<Result<OtpCredentials, NangoError>> {
    const verifyUrl = provider.otp?.verify_otp_url;
    if (!verifyUrl) {
        return Err(new NangoError('invalid_otp_config', { message: 'OTP provider missing verify_otp_url' }));
    }

    try {
        await assertSafeOAuthUrl(verifyUrl);
        const bodyFormat = provider.otp?.body_format ?? 'json';
        const payload: Record<string, unknown> = {
            ...provider.otp?.verify_otp_params,
            ...extraParams,
            recipient,
            channel: settings.channel,
            code
        };
        const { data, contentType } = encodeRequestBody(payload, bodyFormat);
        const customHeaders = provider.otp?.verify_otp_headers;
        const initialCookies = cookieJar ? getScopedCookieHeader(cookieJar, verifyUrl) : undefined;
        const headers: Record<string, string> = {
            'content-type': contentType,
            ...customHeaders,
            ...(initialCookies && !hasHeaderCaseInsensitive(customHeaders, 'cookie') ? { cookie: initialCookies } : {})
        };
        const response = await axios.post(verifyUrl, data, {
            headers,
            ...getOAuthAxiosRequestConfig(),
            ...(capturesCookies(provider) || cookieJar ? { maxRedirects: 0 } : {})
        });
        return parseOtpVerifyResponse({
            data: response.data,
            headers: response.headers as Record<string, any>,
            provider,
            channel: settings.channel,
            recipient,
            cookieJar,
            responseUrl: verifyUrl
        });
    } catch (err) {
        logger.error('Failed to verify OTP code', { errorType: err instanceof Error ? err.name : 'unknown' });
        return Err(new NangoError('otp_verify_failed'));
    }
}

/**
 * Single composable OTP login step owning the full challenge lifecycle:
 * `getOtpSettings` -> `stream` guard -> `createChallenge` -> `requestOtpCode` -> `waitForOtpCode` -> `verifyOtpAndExchangeToken` -> `cleanupChallenge`.
 * Reused by both initial authentication (`postOtp.ts`) and headless `auto_relogin` (`refreshOtpCredentials`).
 */
export async function executeOtpLogin({
    provider,
    providerConfig,
    environmentId,
    connectionId,
    recipient,
    channelOverride,
    extraParams,
    challengeStore,
    signal,
    fetchMessages
}: {
    provider: ProviderOtp;
    providerConfig: ProviderConfig;
    environmentId: number;
    connectionId: string;
    recipient: string;
    channelOverride?: OtpChannel | undefined;
    extraParams?: Record<string, string> | undefined;
    challengeStore: OtpChallengeStore;
    signal?: AbortSignal | undefined;
    fetchMessages?: FetchMessagesFn | undefined;
}): Promise<Result<OtpCredentials, NangoError>> {
    const settingsResult = getOtpSettings(providerConfig, provider, channelOverride);
    if (settingsResult.isErr()) {
        return Err(settingsResult.error);
    }
    const settings = settingsResult.value;

    if (settings.transportMode === 'stream') {
        return Err(new NangoError('unsupported_otp_transport', { message: 'OTP stream transport is not implemented' }));
    }

    const challengeResult = await challengeStore.createChallenge({
        environmentId,
        providerConfigKey: providerConfig.unique_key,
        connectionId,
        channel: settings.channel,
        providerId: settings.providerId,
        transportMode: settings.transportMode,
        recipient,
        senderFilter: settings.senderFilter,
        subjectPattern: settings.subjectPattern,
        otpPattern: settings.otpPattern,
        timeoutMs: settings.timeoutMs
    });
    if (challengeResult.isErr()) {
        return Err(challengeResult.error);
    }
    const challenge = challengeResult.value;

    try {
        const requestResult = await requestOtpCode({
            provider,
            settings,
            recipient: challenge.recipient,
            extraParams
        });
        if (requestResult.isErr()) {
            return Err(requestResult.error);
        }

        const otpResult = await waitForOtpCode({
            store: challengeStore,
            challenge,
            settings,
            signal,
            fetchMessages
        });
        if (otpResult.isErr()) {
            return Err(otpResult.error);
        }

        const verified = await verifyOtpAndExchangeToken({
            provider,
            settings,
            recipient: challenge.recipient,
            code: otpResult.value,
            extraParams,
            cookieJar: requestResult.value.cookieJar
        });
        if (verified.isErr()) {
            return verified;
        }
        const loginParams = Object.fromEntries(
            (provider.otp?.relogin_params ?? [])
                .filter((key) => !['code', 'otp', 'recipient', 'channel'].includes(key.toLowerCase()) && Object.hasOwn(extraParams ?? {}, key))
                .map((key) => [key, extraParams?.[key] ?? ''])
        );
        return Ok({ ...verified.value, ...(Object.keys(loginParams).length ? { login_params: loginParams } : {}) });
    } finally {
        await challengeStore.cleanupChallenge(challenge);
    }
}

/**
 * Refreshes OTP credentials using `provider.otp.refresh_url` + `credentials.refresh_token`,
 * or runs headless `executeOtpLogin` when `provider.otp.auto_relogin` is enabled.
 */
export async function refreshOtpCredentials({
    provider,
    credentials,
    providerConfig,
    environmentId,
    connectionId,
    challengeStore,
    signal,
    fetchMessages
}: {
    provider: ProviderOtp;
    credentials: OtpCredentials;
    providerConfig?: ProviderConfig | undefined;
    environmentId?: number | undefined;
    connectionId?: string | undefined;
    challengeStore?: OtpChallengeStore | undefined;
    signal?: AbortSignal | undefined;
    fetchMessages?: FetchMessagesFn | undefined;
}): Promise<Result<OtpCredentials, NangoError>> {
    const refreshUrl = provider.otp?.refresh_url;
    if (refreshUrl && credentials.refresh_token) {
        try {
            await assertSafeOAuthUrl(refreshUrl);
            const bodyFormat = provider.otp?.body_format ?? 'json';
            const payload: Record<string, unknown> = {
                ...provider.otp?.refresh_token_params,
                refresh_token: credentials.refresh_token
            };
            const { data, contentType } = encodeRequestBody(payload, bodyFormat);
            const refreshCookies = credentials.cookie_jar ? getScopedCookieHeader(credentials.cookie_jar, refreshUrl) : undefined;
            const response = await axios.post(refreshUrl, data, {
                headers: {
                    'content-type': contentType,
                    ...provider.otp?.refresh_token_headers,
                    ...(refreshCookies && !hasHeaderCaseInsensitive(provider.otp?.refresh_token_headers, 'cookie') ? { cookie: refreshCookies } : {})
                },
                ...getOAuthAxiosRequestConfig(),
                ...(capturesCookies(provider) || credentials.cookie_jar ? { maxRedirects: 0 } : {})
            });
            const parsed = parseOtpVerifyResponse({
                data: response.data,
                headers: response.headers as Record<string, any>,
                provider,
                channel: credentials.channel,
                recipient: credentials.recipient,
                cookieJar: credentials.cookie_jar,
                responseUrl: refreshUrl
            });
            if (parsed.isErr()) {
                return parsed;
            }
            return Ok({
                ...parsed.value,
                refresh_token: parsed.value.refresh_token ?? credentials.refresh_token,
                login_params: credentials.login_params
            });
        } catch (err) {
            logger.error('Failed to refresh OTP credentials', { errorType: err instanceof Error ? err.name : 'unknown' });
            return Err(new NangoError('refresh_token_external_error'));
        }
    }

    if (provider.otp?.auto_relogin === true) {
        if (!providerConfig || environmentId === undefined || !connectionId || !challengeStore) {
            return Err(new NangoError('invalid_otp_config', { message: 'OTP auto re-login requires integration config and challenge store' }));
        }
        return executeOtpLogin({
            provider,
            providerConfig,
            environmentId,
            connectionId,
            recipient: credentials.recipient,
            channelOverride: credentials.channel,
            extraParams: credentials.login_params,
            challengeStore,
            signal,
            fetchMessages
        });
    }

    return Err(new NangoError('refresh_token_external_error', { message: 'OTP connection cannot be refreshed; re-authentication is required' }));
}
