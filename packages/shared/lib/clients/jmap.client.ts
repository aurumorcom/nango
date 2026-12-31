import { axiosInstance as axios, Err, Ok, stringifyError } from '@nangohq/utils';

import { assertSafeOAuthUrl, getOAuthAxiosRequestConfig } from '../services/proxy/outbound-policy.js';
import { NangoError } from '../utils/error.js';

import type { InboundOtpMessage } from '@nangohq/types';
import type { Result } from '@nangohq/utils';

export interface JmapFetchSinceArgs {
    recipient: string;
    since: Date;
    cursor?: string | undefined;
    config: Record<string, string>;
    signal?: AbortSignal | undefined;
}

export interface JmapFetchSinceResult {
    messages: InboundOtpMessage[];
    nextCursor?: string | undefined;
}

const JMAP_CORE_CAPABILITY = 'urn:ietf:params:jmap:core';
const JMAP_MAIL_CAPABILITY = 'urn:ietf:params:jmap:mail';

interface JmapSession {
    apiUrl: string;
    eventSourceUrl?: string;
    capabilities?: Record<string, unknown>;
    primaryAccounts?: Record<string, string>;
}

interface JmapEmailAddress {
    name?: string;
    email?: string;
}

interface JmapBodyPart {
    partId?: string;
}

interface JmapEmail {
    id: string;
    messageId?: string[];
    from?: JmapEmailAddress[];
    to?: JmapEmailAddress[];
    subject?: string;
    receivedAt?: string;
    textBody?: JmapBodyPart[];
    htmlBody?: JmapBodyPart[];
    bodyValues?: Record<string, { value?: string }>;
}

function stripHtmlTags(html: string): string {
    return html
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function buildAuthHeader(config: Record<string, string>): string | null {
    const bearer = config['jmapBearerToken']?.trim();
    if (bearer) {
        return `Bearer ${bearer}`;
    }
    const username = config['jmapUsername']?.trim();
    const password = config['jmapPassword'];
    if (username && password) {
        return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
    }
    return null;
}

function extractJmapBody(email: JmapEmail): string {
    const bodyValues = email.bodyValues ?? {};
    const textParts = email.textBody ?? [];
    for (const part of textParts) {
        if (part.partId && bodyValues[part.partId]?.value) {
            return bodyValues[part.partId]!.value!;
        }
    }
    const htmlParts = email.htmlBody ?? [];
    for (const part of htmlParts) {
        if (part.partId && bodyValues[part.partId]?.value) {
            return stripHtmlTags(bodyValues[part.partId]!.value!);
        }
    }
    return '';
}

function mapHttpStatusError(err: unknown): NangoError {
    const status = (err as { response?: { status?: number } })?.response?.status;
    if (status === 401 || status === 403 || status === 429) {
        return new NangoError('otp_client_error', { message: `JMAP request rejected with HTTP ${status}` });
    }
    return new NangoError('otp_client_error', { message: `JMAP request failed: ${stringifyError(err)}` });
}

/**
 * Fetches inbound email messages via JMAP (RFC 8620 / RFC 8621, Stalwart-compatible).
 * Uses session discovery followed by a single-roundtrip chained `Email/query` -> `Email/get` call.
 */
export async function fetchSince({ recipient, since, cursor, config, signal }: JmapFetchSinceArgs): Promise<Result<JmapFetchSinceResult, NangoError>> {
    const sessionUrl = config['jmapSessionUrl']?.trim();
    if (!sessionUrl) {
        return Err(new NangoError('invalid_otp_config', { message: 'JMAP requires jmapSessionUrl' }));
    }

    const authHeader = buildAuthHeader(config);
    if (!authHeader) {
        return Err(new NangoError('invalid_otp_config', { message: 'JMAP requires jmapBearerToken or jmapUsername/jmapPassword' }));
    }

    if (signal?.aborted) {
        return Ok({ messages: [], nextCursor: cursor });
    }

    const headers: Record<string, string> = {
        authorization: authHeader,
        accept: 'application/json'
    };

    try {
        await assertSafeOAuthUrl(sessionUrl);
        const sessionResp = await axios.get<JmapSession>(sessionUrl, {
            headers,
            ...(signal ? { signal } : {}),
            ...getOAuthAxiosRequestConfig()
        });

        const session = sessionResp.data;
        if (!session?.apiUrl) {
            return Err(new NangoError('otp_client_error', { message: 'JMAP session response missing apiUrl' }));
        }

        if (session.capabilities && !(JMAP_MAIL_CAPABILITY in session.capabilities)) {
            return Err(new NangoError('otp_client_error', { message: `JMAP session missing required capability ${JMAP_MAIL_CAPABILITY}` }));
        }

        const accountId = config['jmapAccountId']?.trim() || session.primaryAccounts?.[JMAP_MAIL_CAPABILITY];
        if (!accountId) {
            return Err(new NangoError('otp_client_error', { message: 'JMAP session missing primary mail accountId' }));
        }

        await assertSafeOAuthUrl(session.apiUrl);
        const rpcResp = await axios.post<{
            methodResponses?: Array<[string, Record<string, unknown>, string]>;
        }>(
            session.apiUrl,
            {
                using: [JMAP_CORE_CAPABILITY, JMAP_MAIL_CAPABILITY],
                methodCalls: [
                    [
                        'Email/query',
                        {
                            accountId,
                            filter: {
                                after: since.toISOString(),
                                to: recipient
                            },
                            sort: [{ property: 'receivedAt', isAscending: false }],
                            limit: 20
                        },
                        'q1'
                    ],
                    [
                        'Email/get',
                        {
                            accountId,
                            '#ids': {
                                resultOf: 'q1',
                                name: 'Email/query',
                                path: '/ids'
                            },
                            properties: ['id', 'messageId', 'from', 'to', 'subject', 'receivedAt', 'textBody', 'htmlBody', 'bodyValues'],
                            fetchTextBodyValues: true,
                            fetchHTMLBodyValues: true
                        },
                        'g1'
                    ]
                ]
            },
            {
                headers: {
                    ...headers,
                    'content-type': 'application/json'
                },
                ...(signal ? { signal } : {}),
                ...getOAuthAxiosRequestConfig()
            }
        );

        const responses = rpcResp.data?.methodResponses ?? [];
        const queryEntry = responses.find((entry) => entry[2] === 'q1');
        const getEntry = responses.find((entry) => entry[2] === 'g1');

        if (!queryEntry || queryEntry[0] === 'error') {
            return Err(new NangoError('otp_client_error', { message: 'JMAP Email/query failed' }));
        }

        const queryPayload = queryEntry[1];
        const queryState = typeof queryPayload['queryState'] === 'string' ? queryPayload['queryState'] : undefined;
        const queryIds = Array.isArray(queryPayload['ids']) ? queryPayload['ids'] : [];

        if (cursor && queryState && cursor === queryState && queryIds.length === 0) {
            return Ok({ messages: [], nextCursor: queryState });
        }

        if (!getEntry || getEntry[0] === 'error') {
            return Err(new NangoError('otp_client_error', { message: 'JMAP Email/get failed' }));
        }

        const rawList = Array.isArray(getEntry[1]['list']) ? (getEntry[1]['list'] as JmapEmail[]) : [];
        const messages: InboundOtpMessage[] = rawList.map((email) => ({
            provider: 'jmap',
            channel: 'email',
            messageId: email.id,
            recipient: email.to?.[0]?.email?.trim() || recipient,
            sender: email.from?.[0]?.email?.trim(),
            subject: email.subject,
            body: extractJmapBody(email),
            receivedAt: email.receivedAt || new Date().toISOString()
        }));

        return Ok({ messages, nextCursor: queryState ?? cursor });
    } catch (err) {
        if (signal?.aborted) {
            return Ok({ messages: [], nextCursor: cursor });
        }
        return Err(mapHttpStatusError(err));
    }
}
