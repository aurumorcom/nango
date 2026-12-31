import { axiosInstance as axios, Err, Ok, stringifyError } from '@nangohq/utils';

import { assertSafeOAuthUrl, getOAuthAxiosRequestConfig } from '../services/proxy/outbound-policy.js';
import { NangoError } from '../utils/error.js';

import type { InboundOtpMessage } from '@nangohq/types';
import type { Result } from '@nangohq/utils';

export interface SmsGateFetchSinceArgs {
    recipient: string;
    since: Date;
    cursor?: string | undefined;
    config: Record<string, string>;
    signal?: AbortSignal | undefined;
}

export interface SmsGateFetchSinceResult {
    messages: InboundOtpMessage[];
    nextCursor?: string | undefined;
}

interface SmsGateReceivedPayload {
    messageId?: string;
    sender?: string;
    recipient?: string | null;
    phoneNumber?: string;
    simNumber?: number | null;
    message?: string;
    receivedAt?: string;
}

interface SmsGateWebhookEvent {
    event?: string;
    deviceId?: string;
    payload?: SmsGateReceivedPayload & {
        messages?: SmsGateReceivedPayload[];
    };
}

interface SmsGateIncomingMessage {
    id?: string;
    type?: string;
    sender?: string;
    recipient?: string | null;
    simNumber?: number | null;
    contentPreview?: string;
    isEncrypted?: boolean;
    createdAt?: string;
}

function buildSmsGateAuthHeader(config: Record<string, string>): string | null {
    const jwt = config['gatewayJwt']?.trim();
    if (jwt) {
        return `Bearer ${jwt}`;
    }
    const username = config['gatewayUsername']?.trim();
    const password = config['gatewayPassword'];
    if (username && password) {
        return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
    }
    return null;
}

function normalizeReceivedPayload(item: SmsGateReceivedPayload, fallbackRecipient: string): InboundOtpMessage | null {
    if (!item || typeof item.messageId !== 'string' || !item.messageId.trim()) {
        return null;
    }
    if (typeof item.message !== 'string') {
        return null;
    }
    const recipient = (typeof item.recipient === 'string' && item.recipient.trim()) || fallbackRecipient;
    if (!recipient) {
        return null;
    }
    return {
        provider: 'sms-gate',
        channel: 'sms',
        messageId: item.messageId.trim(),
        recipient,
        sender: typeof item.sender === 'string' ? item.sender : typeof item.phoneNumber === 'string' ? item.phoneNumber : undefined,
        body: item.message,
        receivedAt: typeof item.receivedAt === 'string' && item.receivedAt ? item.receivedAt : new Date().toISOString()
    };
}

/**
 * Normalizes a capcom6/android-sms-gateway webhook delivery (`sms:received` or `sms:batch:received`)
 * into `InboundOtpMessage[]`. Non-inbound events (e.g. `system:ping`, `message:sent`) return `[]`.
 *
 * Note: In `SmsReceivedPayload`, `recipient` may be null. Pass `fallbackRecipient` when known
 * (for example, the bound device/SIM recipient configured on the challenge or integration).
 */
export function normalizeSmsGateWebhookEvent(raw: unknown, fallbackRecipient = ''): InboundOtpMessage[] {
    if (!raw || typeof raw !== 'object') {
        return [];
    }
    const event = raw as SmsGateWebhookEvent;
    if (event.event === 'sms:received' && event.payload) {
        const normalized = normalizeReceivedPayload(event.payload, fallbackRecipient);
        return normalized ? [normalized] : [];
    }
    if (event.event === 'sms:batch:received' && Array.isArray(event.payload?.messages)) {
        const messages: InboundOtpMessage[] = [];
        for (const item of event.payload.messages) {
            const normalized = normalizeReceivedPayload(item, fallbackRecipient);
            if (normalized) {
                messages.push(normalized);
            }
        }
        return messages;
    }
    return [];
}

/**
 * Normalizes a single `smsgateway.IncomingMessage` returned from `GET /inbox`.
 * Returns `null` for malformed records. Encrypted messages are detected separately in `fetchSince`.
 */
export function normalizeSmsGateInboxMessage(raw: unknown, fallbackRecipient = ''): InboundOtpMessage | null {
    if (!raw || typeof raw !== 'object') {
        return null;
    }
    const item = raw as SmsGateIncomingMessage;
    if (typeof item.id !== 'string' || !item.id.trim()) {
        return null;
    }
    if (typeof item.contentPreview !== 'string') {
        return null;
    }
    const recipient = (typeof item.recipient === 'string' && item.recipient.trim()) || fallbackRecipient;
    if (!recipient) {
        return null;
    }
    return {
        provider: 'sms-gate',
        channel: 'sms',
        messageId: item.id.trim(),
        recipient,
        sender: typeof item.sender === 'string' ? item.sender : undefined,
        body: item.contentPreview,
        receivedAt: typeof item.createdAt === 'string' && item.createdAt ? item.createdAt : new Date().toISOString()
    };
}

/**
 * Polls `GET /inbox` on capcom6/android-sms-gateway (Local Server or Cloud/Private Server).
 */
export async function fetchSince({ recipient, since, cursor, config, signal }: SmsGateFetchSinceArgs): Promise<Result<SmsGateFetchSinceResult, NangoError>> {
    const rawBaseUrl = config['gatewayBaseUrl']?.trim();
    if (!rawBaseUrl) {
        return Err(new NangoError('invalid_otp_config', { message: 'SMS Gate requires gatewayBaseUrl' }));
    }

    const authHeader = buildSmsGateAuthHeader(config);
    if (!authHeader) {
        return Err(new NangoError('invalid_otp_config', { message: 'SMS Gate requires gatewayJwt or gatewayUsername/gatewayPassword' }));
    }

    if (signal?.aborted) {
        return Ok({ messages: [], nextCursor: cursor });
    }

    const baseUrl = rawBaseUrl.replace(/\/+$/, '');
    const inboxUrl = `${baseUrl}/inbox`;

    const params: Record<string, string | number> = {
        type: 'SMS',
        from: since.toISOString(),
        limit: 50,
        offset: 0
    };
    const deviceId = config['deviceId']?.trim();
    if (deviceId) {
        params['deviceId'] = deviceId;
    }

    try {
        await assertSafeOAuthUrl(inboxUrl);
        const resp = await axios.get<unknown[]>(inboxUrl, {
            params,
            headers: {
                authorization: authHeader,
                accept: 'application/json'
            },
            ...(signal ? { signal } : {}),
            ...getOAuthAxiosRequestConfig()
        });

        const rawItems = Array.isArray(resp.data) ? resp.data : [];
        const messages: InboundOtpMessage[] = [];

        for (const rawItem of rawItems) {
            if (rawItem && typeof rawItem === 'object' && (rawItem as SmsGateIncomingMessage).isEncrypted === true) {
                return Err(new NangoError('otp_client_error', { message: 'SMS Gate returned an encrypted message; decryption is not supported' }));
            }
            const normalized = normalizeSmsGateInboxMessage(rawItem, recipient);
            if (normalized) {
                messages.push(normalized);
            }
        }

        return Ok({ messages, nextCursor: new Date().toISOString() });
    } catch (err) {
        if (signal?.aborted) {
            return Ok({ messages: [], nextCursor: cursor });
        }
        return Err(new NangoError('otp_client_error', { message: `SMS Gate inbox fetch failed: ${stringifyError(err)}` }));
    }
}
