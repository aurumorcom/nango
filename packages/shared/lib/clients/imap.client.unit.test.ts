import { describe, expect, it, vi } from 'vitest';

import { fetchSince } from './imap.client.js';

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

    it('uses SINCE search on first poll and extracts text/plain or stripped HTML', async () => {
        const searchMock = vi.fn().mockResolvedValue([10, 11]);
        const logoutMock = vi.fn().mockResolvedValue(undefined);
        const client = createMockImapClient({
            search: searchMock,
            logout: logoutMock,
            fetch: vi.fn(async function* () {
                yield {
                    uid: 10,
                    envelope: {
                        messageId: '<m-10@example.com>',
                        subject: 'Your code',
                        from: [{ address: 'noreply@acme.test' }],
                        to: [{ address: 'alice@example.com' }]
                    },
                    internalDate: new Date('2026-01-01T10:00:00.000Z'),
                    source: Buffer.from('Subject: Your code\r\n\r\nYour verification code is 654321')
                };
                yield {
                    uid: 11,
                    envelope: {
                        subject: 'HTML code',
                        from: [{ address: 'noreply@acme.test' }],
                        to: [{ address: 'alice@example.com' }]
                    },
                    internalDate: new Date('2026-01-01T10:01:00.000Z'),
                    source: Buffer.from('Content-Type: text/html\r\n\r\n<html><body><p>Code: <b>112233</b></p></body></html>')
                };
            })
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
        expect(logoutMock).toHaveBeenCalledTimes(1);
        if (res.isOk()) {
            expect(res.value.nextCursor).toBe('42:11');
            expect(res.value.messages).toHaveLength(2);
            expect(res.value.messages[0]?.messageId).toBe('<m-10@example.com>');
            expect(res.value.messages[0]?.body).toContain('654321');
            expect(res.value.messages[1]?.messageId).toBe('42:11');
            expect(res.value.messages[1]?.body).toContain('112233');
            expect(res.value.messages[1]?.body).not.toContain('<b>');
        }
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
