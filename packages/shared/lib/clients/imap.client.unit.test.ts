import { describe, expect, it, vi } from 'vitest';

import { extractBodyFromRawSource, fetchSince } from './imap.client.js';

import type { ImapClientLike } from './imap.client.js';

function createMockImapClient(overrides: Partial<ImapClientLike> = {}): ImapClientLike {
    return {
        connect: vi.fn().mockResolvedValue(undefined),
        mailboxOpen: vi.fn().mockResolvedValue({ uidValidity: 42 }),
        search: vi.fn().mockResolvedValue([]),
        fetch: vi.fn(async function* () {
            // empty
        }),
        logout: vi.fn().mockResolvedValue(undefined),
        close: vi.fn(),
        ...overrides
    };
}

const baseConfig = {
    imapHost: 'imap.example.com',
    imapPort: '993',
    imapUser: 'otp@example.com',
    imapPassword: 'secret'
};

describe('imap.client fetchSince', () => {
    it('returns invalid_otp_config when required keys are missing', async () => {
        const res = await fetchSince({
            recipient: 'alice@example.com',
            since: new Date(),
            config: { imapHost: 'imap.example.com' }
        });
        expect(res.isErr()).toBe(true);
        if (res.isErr()) {
            expect(res.error.type).toBe('invalid_otp_config');
        }
    });

    it('uses SINCE search, fetches metadata first, and extracts text/plain or stripped HTML', async () => {
        const searchMock = vi.fn().mockResolvedValue([10, 11, 12]);
        const logoutMock = vi.fn().mockResolvedValue(undefined);
        const fetchMock = vi.fn(async function* (_range: number[] | string, query: Record<string, unknown>) {
            if (query['source']) {
                yield { uid: 10, source: Buffer.from('Subject: Your code\r\n\r\nYour verification code is 654321') };
                yield {
                    uid: 11,
                    source: Buffer.from('Content-Type: text/html\r\n\r\n<html><body><p>Code: <b>112233</b></p></body></html>')
                };
                return;
            }
            yield {
                uid: 10,
                envelope: {
                    messageId: '<m-10@example.com>',
                    subject: 'Your code',
                    from: [{ address: 'noreply@acme.test' }],
                    to: [{ address: 'alice@example.com' }]
                },
                internalDate: new Date('2026-01-01T10:00:00.000Z')
            };
            yield {
                uid: 11,
                envelope: {
                    subject: 'HTML code',
                    from: [{ address: 'noreply@acme.test' }],
                    to: [{ address: 'alice@example.com' }]
                },
                internalDate: new Date('2026-01-01T10:01:00.000Z')
            };
            yield {
                uid: 12,
                envelope: {
                    subject: 'Other user',
                    from: [{ address: 'noreply@acme.test' }],
                    to: [{ address: 'bob@example.com' }]
                },
                internalDate: new Date('2026-01-01T10:02:00.000Z')
            };
        });
        const client = createMockImapClient({
            search: searchMock,
            logout: logoutMock,
            fetch: fetchMock
        });

        const since = new Date('2026-01-01T09:59:00.000Z');
        const res = await fetchSince(
            {
                recipient: 'alice@example.com',
                since,
                config: baseConfig
            },
            () => client
        );

        expect(res.isOk()).toBe(true);
        expect(searchMock).toHaveBeenCalledWith({ since }, { uid: true });
        expect(fetchMock).toHaveBeenCalledTimes(2);
        expect(fetchMock).toHaveBeenNthCalledWith(2, [10, 11], { uid: true, source: true }, { uid: true });
        expect(logoutMock).toHaveBeenCalledTimes(1);
        if (res.isOk()) {
            expect(res.value.nextCursor).toBe('42:12');
            expect(res.value.messages).toHaveLength(2);
            expect(res.value.messages[0]?.messageId).toBe('<m-10@example.com>');
            expect(res.value.messages[0]?.body).toContain('654321');
            expect(res.value.messages[1]?.messageId).toBe('42:11');
            expect(res.value.messages[1]?.body).toContain('112233');
            expect(res.value.messages[1]?.body).not.toContain('<b>');
        }
    });

    it('decodes base64 and quoted-printable MIME text parts via mailparser', async () => {
        const b64Payload = Buffer.from('Your OTP code is 849201', 'utf8').toString('base64');
        const b64Email = Buffer.from(
            [
                'Content-Type: multipart/alternative; boundary="bnd"',
                '',
                '--bnd',
                'Content-Type: text/plain; charset=utf-8',
                'Content-Transfer-Encoding: base64',
                '',
                b64Payload,
                '--bnd--'
            ].join('\r\n')
        );
        expect(await extractBodyFromRawSource(b64Email)).toBe('Your OTP code is 849201');

        const qpEmail = Buffer.from(
            ['Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: quoted-printable', '', 'Code=3D77=\r\n4411'].join('\r\n')
        );
        expect(await extractBodyFromRawSource(qpEmail)).toBe('Code=774411');

        // Inline boundary text must not truncate the text part, and non-text attachments are ignored
        const inlineBoundaryEmail = Buffer.from(
            [
                'Content-Type: multipart/mixed; boundary="bnd"',
                '',
                '--bnd',
                'Content-Type: text/plain; charset=utf-8',
                '',
                'note about --bnd inline, code is 556677',
                '--bnd',
                'Content-Type: application/pdf',
                'Content-Transfer-Encoding: base64',
                '',
                Buffer.from('PDFDATA', 'utf8').toString('base64'),
                '--bnd--'
            ].join('\r\n')
        );
        expect(await extractBodyFromRawSource(inlineBoundaryEmail)).toBe('note about --bnd inline, code is 556677');
    });

    it('drains backlog in bounded oldest-first batches of 50 on a single connection', async () => {
        const uids = Array.from({ length: 60 }, (_, i) => i + 1);
        const fetchedRanges: number[][] = [];
        const client = createMockImapClient({
            search: vi.fn().mockResolvedValue(uids),
            fetch: vi.fn(async function* (range: number[] | string, query: Record<string, unknown>) {
                if (Array.isArray(range)) {
                    fetchedRanges.push(range);
                    if (query['source']) {
                        for (const uid of range) {
                            yield { uid, source: Buffer.from('Subject: OTP\r\n\r\nCode 424242') };
                        }
                        return;
                    }
                    for (const uid of range) {
                        yield {
                            uid,
                            envelope: { to: [{ address: uid === 60 ? 'alice@example.com' : 'bob@example.com' }] },
                            internalDate: new Date('2026-01-01T10:00:00.000Z')
                        };
                    }
                }
            })
        });

        const res = await fetchSince(
            {
                recipient: 'alice@example.com',
                since: new Date('2026-01-01T09:59:00.000Z'),
                config: baseConfig
            },
            () => client
        );

        // Batch 1 metadata [1..50], batch 2 metadata [51..60], batch 2 source [60]
        expect(fetchedRanges).toHaveLength(3);
        expect(fetchedRanges[0]?.[0]).toBe(1);
        expect(fetchedRanges[0]?.[fetchedRanges[0].length - 1]).toBe(50);
        expect(fetchedRanges[1]?.[0]).toBe(51);
        expect(fetchedRanges[1]?.[fetchedRanges[1].length - 1]).toBe(60);
        expect(fetchedRanges[2]).toEqual([60]);
        expect(res.isOk()).toBe(true);
        if (res.isOk()) {
            expect(res.value.nextCursor).toBe('42:60');
            expect(res.value.messages).toHaveLength(1);
            expect(res.value.messages[0]?.body).toContain('424242');
        }
    });

    it('delivers each batch via onBatch before fetching next batch and stops early on match', async () => {
        const uids = Array.from({ length: 60 }, (_, i) => i + 1);
        const fetchedRanges: number[][] = [];
        const deliveredCursors: Array<string | undefined> = [];

        const client = createMockImapClient({
            search: vi.fn().mockResolvedValue(uids),
            fetch: vi.fn(async function* (range: number[] | string, query: Record<string, unknown>) {
                if (Array.isArray(range)) {
                    fetchedRanges.push(range);
                    if (query['source']) {
                        yield { uid: 1, source: Buffer.from('Subject: OTP\r\n\r\nCode 135790') };
                        return;
                    }
                    for (const uid of range) {
                        yield {
                            uid,
                            envelope: { to: [{ address: uid === 1 ? 'alice@example.com' : 'bob@example.com' }] },
                            internalDate: new Date('2026-01-01T10:00:00.000Z')
                        };
                    }
                }
            })
        });

        const res = await fetchSince(
            {
                recipient: 'alice@example.com',
                since: new Date('2026-01-01T09:59:00.000Z'),
                config: baseConfig,
                onBatch: (batch) => {
                    deliveredCursors.push(batch.nextCursor);
                    return batch.messages.length > 0;
                }
            },
            () => client
        );

        expect(deliveredCursors).toEqual(['42:50']);
        // Only batch 1 metadata [1..50] and batch 1 source [1]; batch 2 [51..60] never fetched
        expect(fetchedRanges).toHaveLength(2);
        expect(res.isOk()).toBe(true);
        if (res.isOk()) {
            expect(res.value.nextCursor).toBe('42:50');
        }
    });

    it('delivers completed batch 1 to onBatch even if batch 2 fetch throws', async () => {
        const uids = Array.from({ length: 60 }, (_, i) => i + 1);
        const deliveredMessages: string[] = [];

        const client = createMockImapClient({
            search: vi.fn().mockResolvedValue(uids),
            fetch: vi.fn(async function* (range: number[] | string, query: Record<string, unknown>) {
                if (Array.isArray(range) && range[0] === 51) {
                    throw new Error('connection reset during batch 2');
                }
                if (query['source']) {
                    yield { uid: 10, source: Buffer.from('Subject: OTP\r\n\r\nCode 246810') };
                    return;
                }
                if (Array.isArray(range)) {
                    for (const uid of range) {
                        yield {
                            uid,
                            envelope: { to: [{ address: uid === 10 ? 'alice@example.com' : 'bob@example.com' }] },
                            internalDate: new Date('2026-01-01T10:00:00.000Z')
                        };
                    }
                }
            })
        });

        const res = await fetchSince(
            {
                recipient: 'alice@example.com',
                since: new Date('2026-01-01T09:59:00.000Z'),
                config: baseConfig,
                onBatch: (batch) => {
                    for (const msg of batch.messages) {
                        deliveredMessages.push(msg.body);
                    }
                    return false;
                }
            },
            () => client
        );

        expect(res.isErr()).toBe(true);
        expect(deliveredMessages).toEqual(['Code 246810']);
    });

    it('uses incremental UID search when cursor uidValidity matches and resets when it changes', async () => {
        const searchMatching = vi.fn().mockResolvedValue([12]);
        const matchingClient = createMockImapClient({ search: searchMatching });
        await fetchSince(
            {
                recipient: 'alice@example.com',
                since: new Date(),
                cursor: '42:11',
                config: baseConfig
            },
            () => matchingClient
        );
        expect(searchMatching).toHaveBeenCalledWith({ uid: '12:*' }, { uid: true });

        const since = new Date('2026-01-02T00:00:00.000Z');
        const searchReset = vi.fn().mockResolvedValue([]);
        const resetClient = createMockImapClient({
            mailboxOpen: vi.fn().mockResolvedValue({ uidValidity: 99 }),
            search: searchReset
        });
        const res = await fetchSince(
            {
                recipient: 'alice@example.com',
                since,
                cursor: '42:11',
                config: baseConfig
            },
            () => resetClient
        );
        expect(searchReset).toHaveBeenCalledWith({ since }, { uid: true });
        if (res.isOk()) {
            expect(res.value.nextCursor).toBe('99:0');
        }
    });

    it('always logs out on error and returns otp_client_error', async () => {
        const logoutMock = vi.fn().mockResolvedValue(undefined);
        const failingClient = createMockImapClient({
            connect: vi.fn().mockRejectedValue(new Error('boom')),
            logout: logoutMock
        });

        const res = await fetchSince(
            {
                recipient: 'alice@example.com',
                since: new Date(),
                config: baseConfig
            },
            () => failingClient
        );

        expect(res.isErr()).toBe(true);
        if (res.isErr()) {
            expect(res.error.type).toBe('otp_client_error');
        }
        expect(logoutMock).toHaveBeenCalledTimes(1);
    });
});
