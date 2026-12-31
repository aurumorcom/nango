import crypto from 'node:crypto';

import * as z from 'zod';

import { getKVStore } from '@nangohq/kvstore';
import { accountService, getEncryptionManager, otpClient, smsGateClient } from '@nangohq/shared';
import { getHeaders, zodErrorToHTTP } from '@nangohq/utils';

import { asyncWrapper } from '../../../utils/asyncWrapper.js';
import { isFreshTimestamp, safeCompare, validateHmacSignature } from '../../../webhook/signature.js';

import type { InboundOtpMessage, PostPublicOtpWebhook } from '@nangohq/types';

const paramValidation = z
    .object({
        environmentUuid: z.string().uuid(),
        provider: z.string().min(1)
    })
    .strict();

const SMS_GATE_TOLERANCE_SECONDS = 300;

function stripHtmlTags(html: string): string {
    return html
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function parsePostalPayload(body: unknown): InboundOtpMessage[] {
    if (!body || typeof body !== 'object') {
        return [];
    }
    const raw = body as Record<string, unknown>;
    const payload = (raw['payload'] && typeof raw['payload'] === 'object' ? raw['payload'] : raw) as Record<string, unknown>;
    const message = (payload['message'] && typeof payload['message'] === 'object' ? payload['message'] : payload) as Record<string, unknown>;

    const messageId = typeof message['message_id'] === 'string' ? message['message_id'] : typeof message['id'] === 'string' ? message['id'] : '';
    const recipient = typeof message['rcpt_to'] === 'string' ? message['rcpt_to'] : typeof message['to'] === 'string' ? message['to'] : '';
    if (!messageId || !recipient) {
        return [];
    }

    const plainBody = typeof message['plain_body'] === 'string' ? message['plain_body'] : '';
    const htmlBody = typeof message['html_body'] === 'string' ? stripHtmlTags(message['html_body']) : '';
    const textBody = plainBody || htmlBody;
    if (!textBody) {
        return [];
    }

    const rawTimestamp = message['timestamp'] ?? payload['timestamp'];
    let receivedAt: string;
    if (typeof rawTimestamp === 'number' && Number.isFinite(rawTimestamp)) {
        receivedAt = new Date(rawTimestamp < 1e12 ? rawTimestamp * 1_000 : rawTimestamp).toISOString();
    } else if (typeof rawTimestamp === 'string' && rawTimestamp) {
        const parsed = new Date(rawTimestamp);
        receivedAt = Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
    } else {
        receivedAt = new Date().toISOString();
    }

    return [
        {
            provider: 'postal',
            channel: 'email',
            messageId,
            recipient,
            sender: typeof message['mail_from'] === 'string' ? message['mail_from'] : typeof message['from'] === 'string' ? message['from'] : undefined,
            subject: typeof message['subject'] === 'string' ? message['subject'] : undefined,
            body: textBody,
            receivedAt
        }
    ];
}

function getWebhookSecret(provider: 'sms-gate' | 'postal', environmentUuid: string): string | null {
    const envSpecificKey =
        provider === 'sms-gate' ? `NANGO_OTP_SMS_GATE_SIGNING_KEY_${environmentUuid.replace(/-/g, '_').toUpperCase()}` : `NANGO_OTP_POSTAL_SECRET_${environmentUuid.replace(/-/g, '_').toUpperCase()}`;
    const globalKey = provider === 'sms-gate' ? 'NANGO_OTP_SMS_GATE_SIGNING_KEY' : 'NANGO_OTP_POSTAL_WEBHOOK_SECRET';
    return process.env[envSpecificKey]?.trim() || process.env[globalKey]?.trim() || null;
}

function verifyPostalSignature(secret: string, rawBody: string, headers: Record<string, string | string[] | undefined>): boolean {
    const sigHeader = headers['x-postal-signature'];
    const signature = typeof sigHeader === 'string' ? sigHeader.trim() : '';
    if (!signature) {
        return false;
    }

    // Support HMAC-SHA256 hex or base64 for shared-secret webhook verification.
    const expectedHex = crypto.createHmac('sha256', secret).update(rawBody, 'utf8').digest('hex');
    if (safeCompare(expectedHex, signature, 'utf8')) {
        return true;
    }
    const expectedBase64 = crypto.createHmac('sha256', secret).update(rawBody, 'utf8').digest('base64');
    return safeCompare(expectedBase64, signature, 'utf8');
}

export const postOtpWebhook = asyncWrapper<PostPublicOtpWebhook>(async (req, res) => {
    const paramValue = paramValidation.safeParse(req.params);
    if (!paramValue.success) {
        res.status(400).send({ error: { code: 'invalid_uri_params', errors: zodErrorToHTTP(paramValue.error) } });
        return;
    }

    const { environmentUuid, provider } = paramValue.data;
    if (provider !== 'sms-gate' && provider !== 'postal') {
        res.status(404).send({ error: { code: 'unknown_provider' } });
        return;
    }

    const resEnv = await accountService.getAccountContext({ environmentUuid });
    if (!resEnv) {
        res.status(404).send({ error: { code: 'unknown_environment' } });
        return;
    }

    const { environment, account } = resEnv;
    if (account.suspended_at) {
        res.status(403).send({ error: { code: 'account_suspended' } });
        return;
    }

    const secret = getWebhookSecret(provider, environmentUuid);
    if (!secret) {
        res.status(401).send({ error: { code: 'webhook_missing_secret' } });
        return;
    }

    const rawBody = req.rawBody ?? '';
    const headers = getHeaders(req.headers);

    if (provider === 'sms-gate') {
        const sigHeader = headers['x-signature'];
        const tsHeader = headers['x-timestamp'];
        const signature = typeof sigHeader === 'string' ? sigHeader.trim() : '';
        const timestamp = typeof tsHeader === 'string' ? tsHeader.trim() : '';

        if (!signature || !timestamp || !isFreshTimestamp(timestamp, SMS_GATE_TOLERANCE_SECONDS)) {
            res.status(401).send({ error: { code: 'webhook_invalid_signature' } });
            return;
        }

        // Verified against capcom6/android-sms-gateway PayloadSingingPlugin.kt:
        // signed content is raw body directly followed by timestamp with no separator.
        const isValid = validateHmacSignature({
            secret,
            rawBody,
            payload: `${rawBody}${timestamp}`,
            signature
        });
        if (!isValid) {
            res.status(401).send({ error: { code: 'webhook_invalid_signature' } });
            return;
        }
    } else if (!verifyPostalSignature(secret, rawBody, headers)) {
        res.status(401).send({ error: { code: 'webhook_invalid_signature' } });
        return;
    }

    const fallbackRecipient = process.env[`NANGO_OTP_SMS_GATE_FALLBACK_RECIPIENT`]?.trim() ?? '';
    const messages = provider === 'sms-gate' ? smsGateClient.normalizeSmsGateWebhookEvent(req.body, fallbackRecipient) : parsePostalPayload(req.body);

    const kv = await getKVStore('system');
    const store = new otpClient.OtpChallengeStore(kv, getEncryptionManager());

    for (const message of messages) {
        await otpClient.ingestInboundOtpMessage({
            store,
            environmentId: environment.id,
            message
        });
    }

    res.status(200).send({ received: messages.length });
});
