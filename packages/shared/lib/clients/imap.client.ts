import { ImapFlow } from 'imapflow';

import { Err, Ok, stringifyError } from '@nangohq/utils';

import { NangoError } from '../utils/error.js';

import type { InboundOtpMessage } from '@nangohq/types';
import type { Result } from '@nangohq/utils';

export interface ImapFetchSinceArgs {
    recipient: string;
    since: Date;
    cursor?: string | undefined;
    config: Record<string, string>;
    signal?: AbortSignal | undefined;
}

export interface ImapFetchSinceResult {
    messages: InboundOtpMessage[];
    nextCursor?: string | undefined;
}

export interface ImapClientLike {
    connect(): Promise<void>;
    mailboxOpen(path: string, options?: { readOnly?: boolean }): Promise<{ uidValidity?: bigint | number }>;
    search(query: Record<string, unknown>, options?: { uid?: boolean }): Promise<number[] | false>;
    fetch(
        range: number[] | string,
        query: Record<string, unknown>,
        options?: { uid?: boolean }
    ): AsyncIterable<{
        uid: number;
        envelope?: {
            messageId?: string;
            subject?: string;
            from?: Array<{ address?: string }>;
            to?: Array<{ address?: string }>;
            date?: Date;
        };
        internalDate?: Date | string;
        source?: Buffer;
    }>;
    logout(): Promise<void>;
    close(): void;
}

export type ImapClientFactory = (options: {
    host: string;
    port: number;
    secure: boolean;
    auth: { user: string; pass: string };
    logger: false;
    connectionTimeout: number;
    greetingTimeout: number;
    socketTimeout: number;
}) => ImapClientLike;

const DEFAULT_IMAP_PORT = 993;
const DEFAULT_IMAP_MAILBOX = 'INBOX';
const DEFAULT_IMAP_TIMEOUT_MS = 15_000;

function defaultClientFactory(options: Parameters<ImapClientFactory>[0]): ImapClientLike {
    return new ImapFlow(options) as unknown as ImapClientLike;
}

function parseCursor(cursor?: string): { uidValidity: string; lastUid: number } | null {
    if (!cursor) {
        return null;
    }
    const parts = cursor.split(':');
    if (parts.length !== 2) {
        return null;
    }
    const uidValidity = parts[0];
    const lastUid = Number(parts[1]);
    if (!uidValidity || !Number.isInteger(lastUid) || lastUid < 0) {
        return null;
    }
    return { uidValidity, lastUid };
}

function stripHtmlTags(html: string): string {
    return html
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function extractBodyFromRawSource(source?: Buffer): string {
    if (!source || source.length === 0) {
        return '';
    }
    const raw = source.toString('utf8');

    // Simple MIME split: prefer text/plain part, fall back to stripped text/html, then raw body after headers
    const plainMatch = raw.match(/Content-Type:\s*text\/plain[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n([\s\S]*?)(?:\r?\n--|$)/i);
    if (plainMatch?.[1]) {
        return plainMatch[1].trim();
    }

    const htmlMatch = raw.match(/Content-Type:\s*text\/html[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n([\s\S]*?)(?:\r?\n--|$)/i);
    if (htmlMatch?.[1]) {
        return stripHtmlTags(htmlMatch[1]);
    }

    const headerBodySplit = raw.split(/\r?\n\r?\n/);
    const body = headerBodySplit.length > 1 ? headerBodySplit.slice(1).join('\n\n') : raw;
    if (/<[a-z][\s\S]*>/i.test(body)) {
        return stripHtmlTags(body);
    }
    return body.trim();
}

function formatAddressList(list?: Array<{ address?: string }>): string | undefined {
    const first = list?.find((entry) => typeof entry.address === 'string' && entry.address.trim().length > 0);
    return first?.address?.trim();
}

/**
 * Fetches inbound email messages from an IMAP server (RFC 3501 / RFC 9051, Stalwart-compatible).
 *
 * Note on RFC 3501 date granularity:
 * IMAP `SEARCH SINCE` compares calendar dates only (ignoring time-of-day). We pass `since` to narrow
 * the server search, and callers perform exact millisecond filtering via `matchesChallengeFilters`.
 */
export async function fetchSince(
    { recipient, since, cursor, config, signal }: ImapFetchSinceArgs,
    clientFactory: ImapClientFactory = defaultClientFactory
): Promise<Result<ImapFetchSinceResult, NangoError>> {
    const host = config['imapHost']?.trim();
    const user = config['imapUser']?.trim();
    const pass = config['imapPassword'];
    if (!host || !user || !pass) {
        return Err(new NangoError('invalid_otp_config', { message: 'IMAP requires imapHost, imapUser, and imapPassword' }));
    }

    const parsedPort = config['imapPort'] ? Number(config['imapPort']) : DEFAULT_IMAP_PORT;
    const port = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65_535 ? parsedPort : DEFAULT_IMAP_PORT;
    const secure = config['imapTls'] !== 'false';
    const mailboxName = config['imapMailbox']?.trim() || DEFAULT_IMAP_MAILBOX;

    if (signal?.aborted) {
        return Ok({ messages: [], nextCursor: cursor });
    }

    const client = clientFactory({
        host,
        port,
        secure,
        auth: { user, pass },
        logger: false,
        connectionTimeout: DEFAULT_IMAP_TIMEOUT_MS,
        greetingTimeout: DEFAULT_IMAP_TIMEOUT_MS,
        socketTimeout: DEFAULT_IMAP_TIMEOUT_MS
    });

    const onAbort = () => {
        try {
            client.close();
        } catch {
            // ignore close error on abort
        }
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    try {
        await client.connect();
        const mailbox = await client.mailboxOpen(mailboxName, { readOnly: true });
        const uidValidity = String(mailbox.uidValidity ?? '0');

        const parsedCursor = parseCursor(cursor);
        const canUseCursor = parsedCursor !== null && parsedCursor.uidValidity === uidValidity;

        const searchQuery: Record<string, unknown> = canUseCursor
            ? { uid: `${parsedCursor.lastUid + 1}:*` }
            : { since };

        const uidsResult = await client.search(searchQuery, { uid: true });
        const uids = Array.isArray(uidsResult)
            ? canUseCursor
                ? uidsResult.filter((uid) => uid > parsedCursor.lastUid)
                : uidsResult
            : [];

        if (uids.length === 0) {
            return Ok({
                messages: [],
                nextCursor: canUseCursor ? cursor : `${uidValidity}:0`
            });
        }

        let maxUid = canUseCursor ? parsedCursor.lastUid : 0;
        const messages: InboundOtpMessage[] = [];

        for await (const msg of client.fetch(uids, { envelope: true, internalDate: true, uid: true, source: true }, { uid: true })) {
            if (signal?.aborted) {
                break;
            }
            if (msg.uid > maxUid) {
                maxUid = msg.uid;
            }

            const rawDate = msg.internalDate ?? msg.envelope?.date ?? new Date();
            const receivedDate = rawDate instanceof Date ? rawDate : new Date(rawDate);
            const receivedAt = Number.isNaN(receivedDate.getTime()) ? new Date().toISOString() : receivedDate.toISOString();

            const messageId = msg.envelope?.messageId?.trim() || `${uidValidity}:${msg.uid}`;
            const toAddress = formatAddressList(msg.envelope?.to) ?? recipient;
            const fromAddress = formatAddressList(msg.envelope?.from);

            messages.push({
                provider: 'imap',
                channel: 'email',
                messageId,
                recipient: toAddress,
                sender: fromAddress,
                subject: msg.envelope?.subject,
                body: extractBodyFromRawSource(msg.source),
                receivedAt
            });
        }

        return Ok({
            messages,
            nextCursor: `${uidValidity}:${maxUid}`
        });
    } catch (err) {
        if (signal?.aborted) {
            return Ok({ messages: [], nextCursor: cursor });
        }
        return Err(new NangoError('otp_client_error', { message: `IMAP fetch failed: ${stringifyError(err)}` }));
    } finally {
        signal?.removeEventListener('abort', onAbort);
        try {
            await client.logout();
        } catch {
            try {
                client.close();
            } catch {
                // ignore cleanup errors
            }
        }
    }
}
