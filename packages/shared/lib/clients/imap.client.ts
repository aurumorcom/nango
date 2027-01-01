import { ImapFlow } from 'imapflow';
import { simpleParser } from 'mailparser';

import { Err, Ok, stringifyError } from '@nangohq/utils';

import { NangoError } from '../utils/error.js';
import { stripHtmlTags } from '../utils/utils.js';

import type { InboundOtpMessage } from '@nangohq/types';
import type { Result } from '@nangohq/utils';

export interface ImapFetchSinceArgs {
    recipient: string;
    since: Date;
    cursor?: string | undefined;
    config: Record<string, string>;
    signal?: AbortSignal | undefined;
    /**
     * Optional per-batch delivery callback invoked after each bounded batch finishes
     * (both metadata and matching sources). Returning `true` stops draining immediately.
     */
    onBatch?: ((batch: ImapFetchSinceResult) => Promise<boolean> | boolean) | undefined;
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
const MAX_CANDIDATE_UIDS = 50;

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

export async function extractBodyFromRawSource(source?: Buffer): Promise<string> {
    if (!source || source.length === 0) {
        return '';
    }
    const parsed = await simpleParser(source, {
        skipHtmlToText: true,
        skipImageLinks: true,
        skipTextToHtml: true,
        skipTextLinks: true
    });

    const plainText = parsed.text?.trim();
    if (plainText) {
        return /<[a-z][\s\S]*>/i.test(plainText) ? stripHtmlTags(plainText) : plainText;
    }

    if (typeof parsed.html === 'string' && parsed.html.trim().length > 0) {
        return stripHtmlTags(parsed.html);
    }

    return '';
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
    { recipient, since, cursor, config, signal, onBatch }: ImapFetchSinceArgs,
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
        const normalizedTarget = recipient.trim().toLowerCase();
        const sinceMs = since.getTime();

        interface CandidateMeta {
            uid: number;
            messageId: string;
            recipient: string;
            sender?: string | undefined;
            subject?: string | undefined;
            receivedAt: string;
        }

        // Drain backlog in bounded oldest-first batches on the same IMAP connection so
        // unrelated mail never delays a newly arrived OTP by full poll intervals.
        const sortedUids = [...uids].sort((a, b) => a - b);
        const messages: InboundOtpMessage[] = [];

        for (let offset = 0; offset < sortedUids.length && !signal?.aborted; offset += MAX_CANDIDATE_UIDS) {
            const batchUids = sortedUids.slice(offset, offset + MAX_CANDIDATE_UIDS);
            const candidates: CandidateMeta[] = [];
            let batchMaxUid = maxUid;

            for await (const meta of client.fetch(batchUids, { envelope: true, internalDate: true, uid: true }, { uid: true })) {
                if (signal?.aborted) {
                    break;
                }
                if (meta.uid > batchMaxUid) {
                    batchMaxUid = meta.uid;
                }

                const rawDate = meta.internalDate ?? meta.envelope?.date ?? new Date();
                const receivedDate = rawDate instanceof Date ? rawDate : new Date(rawDate);
                const receivedMs = receivedDate.getTime();
                if (!Number.isNaN(receivedMs) && receivedMs < sinceMs) {
                    continue;
                }

                const toAddresses = (meta.envelope?.to ?? [])
                    .map((entry) => entry.address?.trim().toLowerCase())
                    .filter((addr): addr is string => Boolean(addr));
                if (toAddresses.length > 0 && !toAddresses.includes(normalizedTarget)) {
                    continue;
                }

                candidates.push({
                    uid: meta.uid,
                    messageId: meta.envelope?.messageId?.trim() || `${uidValidity}:${meta.uid}`,
                    recipient: formatAddressList(meta.envelope?.to) ?? recipient,
                    sender: formatAddressList(meta.envelope?.from),
                    subject: meta.envelope?.subject,
                    receivedAt: Number.isNaN(receivedMs) ? new Date().toISOString() : receivedDate.toISOString()
                });
            }

            if (signal?.aborted) {
                break;
            }

            const batchMessages: InboundOtpMessage[] = [];
            if (candidates.length > 0) {
                const metaByUid = new Map(candidates.map((c) => [c.uid, c]));
                const matchingUids = candidates.map((c) => c.uid);

                for await (const msg of client.fetch(matchingUids, { uid: true, source: true }, { uid: true })) {
                    if (signal?.aborted) {
                        break;
                    }
                    const meta = metaByUid.get(msg.uid);
                    if (!meta) {
                        continue;
                    }
                    batchMessages.push({
                        provider: 'imap',
                        channel: 'email',
                        messageId: meta.messageId,
                        recipient: meta.recipient,
                        sender: meta.sender,
                        subject: meta.subject,
                        body: await extractBodyFromRawSource(msg.source),
                        receivedAt: meta.receivedAt
                    });
                }
            }

            if (signal?.aborted) {
                break;
            }

            // Advance cursor only after both metadata and matching sources for the batch succeeded.
            maxUid = batchMaxUid;
            const batchCursor = `${uidValidity}:${maxUid}`;

            if (onBatch) {
                const shouldStop = await onBatch({ messages: batchMessages, nextCursor: batchCursor });
                if (shouldStop) {
                    return Ok({ messages: [], nextCursor: batchCursor });
                }
            } else if (batchMessages.length > 0) {
                messages.push(...batchMessages);
            }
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
