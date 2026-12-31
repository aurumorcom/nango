import * as z from 'zod';

import db from '@nangohq/database';
import { getKVStore } from '@nangohq/kvstore';
import { defaultOperationExpiration, endUserToMeta, logContextGetter } from '@nangohq/logs';
import {
    configService,
    ConnectionCreationCappedError,
    connectionService,
    errorManager,
    ErrorSourceEnum,
    getEncryptionManager,
    getProvider,
    LogActionEnum,
    NangoError,
    otpClient,
    syncEndUserToConnection
} from '@nangohq/shared';
import { metrics, zodErrorToHTTP } from '@nangohq/utils';

import { connectionConfigParamsSchema, connectionCredential, connectionIdSchema, providerConfigKeySchema } from '../../helpers/validation.js';
import { handleValidateConnectionFailure, validateConnection } from '../../hooks/connection/on/validate-connection.js';
import {
    connectionCreated as connectionCreatedHook,
    connectionCreationFailed as connectionCreationFailedHook,
    prepareConnectionCreatedWebhook
} from '../../hooks/hooks.js';
import { asyncWrapperWithEnvironment } from '../../utils/asyncWrapper.js';
import { errorRestrictConnectionId, isIntegrationAllowed, resolveConnectionConfig, resolveOutboundWebhookUrlOverride } from '../../utils/auth.js';
import { hmacCheck } from '../../utils/hmac.js';

import type { LogContext } from '@nangohq/logs';
import type { Config as ProviderConfig } from '@nangohq/shared';
import type { AuthOperationType, Metadata, OtpChallengeRecord, PostPublicOtpAuthorization, ProviderOtp } from '@nangohq/types';
import type { NextFunction } from 'express';

const bodyValidation = z
    .object({
        recipient: z.string().min(1),
        channel: z.enum(['email', 'sms']).optional(),
        params: z.record(z.string(), z.string()).optional(),
        metadata: z.record(z.string(), z.unknown()).optional()
    })
    .strict();

const queryValidation = z
    .object({
        connection_id: connectionIdSchema.optional(),
        params: connectionConfigParamsSchema,
        user_scope: z.string().optional()
    })
    .and(connectionCredential);

const paramsValidation = z
    .object({
        providerConfigKey: providerConfigKeySchema
    })
    .strict();

export const postPublicOtpAuthorization = asyncWrapperWithEnvironment<PostPublicOtpAuthorization>(async (req, res, next: NextFunction) => {
    const valBody = bodyValidation.safeParse(req.body);
    if (!valBody.success) {
        res.status(400).send({ error: { code: 'invalid_body', errors: zodErrorToHTTP(valBody.error) } });
        return;
    }

    const valQuery = queryValidation.safeParse(req.query);
    if (!valQuery.success) {
        res.status(400).send({ error: { code: 'invalid_query_params', errors: zodErrorToHTTP(valQuery.error) } });
        return;
    }

    const valParams = paramsValidation.safeParse(req.params);
    if (!valParams.success) {
        res.status(400).send({ error: { code: 'invalid_uri_params', errors: zodErrorToHTTP(valParams.error) } });
        return;
    }

    const { account, environment, connectSession } = res.locals;
    const body: PostPublicOtpAuthorization['Body'] = valBody.data;
    const query: PostPublicOtpAuthorization['Querystring'] = valQuery.data;
    const { providerConfigKey } = valParams.data;

    let connectionId = query.connection_id || connectionService.generateConnectionId();
    const connectionConfig = resolveConnectionConfig({ params: query.params, connectSession, providerConfigKey });
    const webhookUrlOverride = resolveOutboundWebhookUrlOverride({ connectSession });
    const hmac = 'hmac' in query ? query.hmac : undefined;
    const isConnectSession = res.locals['authType'] === 'connectSession';

    if (isConnectSession && query.connection_id) {
        errorRestrictConnectionId(res);
        return;
    }

    let logCtx: LogContext | undefined;
    let config: ProviderConfig | null = null;
    let attemptedOperation: AuthOperationType = 'unknown';
    let challengeStore: otpClient.OtpChallengeStore | null = null;
    let challenge: OtpChallengeRecord | null = null;

    const abortController = new AbortController();
    const onRequestClose = () => {
        if (!res.writableEnded) {
            abortController.abort();
        }
    };
    res.on('close', onRequestClose);

    try {
        logCtx =
            isConnectSession && connectSession.operationId
                ? logContextGetter.get({ id: connectSession.operationId, accountId: account.id })
                : await logContextGetter.create(
                      {
                          operation: { type: 'auth', action: 'create_connection' },
                          meta: { authType: 'otp', connectSession: endUserToMeta(res.locals.endUser) },
                          expiresAt: defaultOperationExpiration.auth()
                      },
                      { account, environment }
                  );

        if (!isConnectSession) {
            const checked = await hmacCheck({ environment, logCtx, providerConfigKey, connectionId, hmac, res });
            if (!checked) {
                return;
            }
        }

        config = await configService.getProviderConfig(providerConfigKey, environment.id);
        if (!config) {
            void logCtx.error('Unknown provider config');
            await logCtx.failed();
            res.status(404).send({ error: { code: 'unknown_provider_config' } });
            return;
        }

        const provider = getProvider(config.provider);
        if (!provider) {
            void logCtx.error('Unknown provider');
            await logCtx.failed();
            res.status(404).send({ error: { code: 'unknown_provider_template' } });
            return;
        }

        if (provider.auth_mode !== 'OTP') {
            void logCtx.error('Provider does not support OTP auth', { provider: config.provider });
            await logCtx.failed();
            res.status(400).send({ error: { code: 'invalid_auth_mode' } });
            return;
        }

        if (!(await isIntegrationAllowed({ config, res, logCtx }))) {
            return;
        }

        let metadata: Metadata | undefined = body.metadata ? (body.metadata as Metadata) : {};
        if (isConnectSession && connectSession.connectionId) {
            const existing = await connectionService.getConnectionById(connectSession.connectionId);
            if (!existing) {
                void logCtx.error('Invalid connection');
                await logCtx.failed();
                res.status(400).send({ error: { code: 'invalid_connection' } });
                return;
            }
            connectionId = existing.connection_id;
            attemptedOperation = 'override';
            metadata = undefined;
        } else {
            const existingResult = await connectionService.getConnection(connectionId, providerConfigKey, environment.id);
            attemptedOperation = existingResult.response ? 'override' : 'creation';
        }

        await logCtx.enrichOperation({ integrationId: config.id!, integrationName: config.unique_key, providerName: config.provider });

        const otpProvider = provider as ProviderOtp;
        const settingsResult = otpClient.getOtpSettings(config, otpProvider, body.channel);
        if (settingsResult.isErr()) {
            void logCtx.error('Invalid OTP settings', { error: settingsResult.error.type });
            await logCtx.failed();
            errorManager.errResFromNangoErr(res, settingsResult.error);
            return;
        }
        const settings = settingsResult.value;
        if (settings.transportMode === 'stream') {
            const unsupportedErr = new NangoError('unsupported_otp_transport', { message: 'OTP stream transport is not implemented' });
            void logCtx.error('Unsupported OTP transport', { error: unsupportedErr.type });
            await logCtx.failed();
            errorManager.errResFromNangoErr(res, unsupportedErr);
            return;
        }

        const kv = await getKVStore('system');
        challengeStore = new otpClient.OtpChallengeStore(kv, getEncryptionManager());

        const challengeResult = await challengeStore.createChallenge({
            environmentId: environment.id,
            providerConfigKey,
            connectionId,
            channel: settings.channel,
            providerId: settings.providerId,
            transportMode: settings.transportMode,
            recipient: body.recipient,
            senderFilter: settings.senderFilter,
            subjectPattern: settings.subjectPattern,
            otpPattern: settings.otpPattern,
            timeoutMs: settings.timeoutMs
        });
        if (challengeResult.isErr()) {
            void logCtx.error('Failed to create OTP challenge', { error: challengeResult.error.type });
            await logCtx.failed();
            errorManager.errResFromNangoErr(res, challengeResult.error);
            return;
        }
        challenge = challengeResult.value;

        const requestResult = await otpClient.requestOtpCode({
            provider: otpProvider,
            settings,
            recipient: challenge.recipient,
            extraParams: body.params
        });
        if (requestResult.isErr()) {
            void logCtx.error('Failed to request OTP code', { error: requestResult.error.type });
            await logCtx.failed();
            errorManager.errResFromNangoErr(res, requestResult.error);
            return;
        }

        const otpResult = await otpClient.waitForOtpCode({
            store: challengeStore,
            challenge,
            settings,
            signal: abortController.signal
        });
        if (otpResult.isErr()) {
            if (abortController.signal.aborted) {
                return;
            }
            void logCtx.error('Timed out waiting for OTP code', { error: otpResult.error.type });
            await logCtx.failed();
            errorManager.errResFromNangoErr(res, otpResult.error);
            return;
        }

        const verifyResult = await otpClient.verifyOtpAndExchangeToken({
            provider: otpProvider,
            settings,
            recipient: challenge.recipient,
            code: otpResult.value,
            extraParams: body.params
        });
        if (verifyResult.isErr()) {
            void logCtx.error('Failed to verify OTP code', { error: verifyResult.error.type });
            await logCtx.failed();
            errorManager.errResFromNangoErr(res, verifyResult.error);
            return;
        }
        const credentials = verifyResult.value;

        connectionConfig['otp_channel'] = settings.channel;
        connectionConfig['otp_recipient'] = challenge.recipient;

        const queueCreatedWebhook = await prepareConnectionCreatedWebhook({
            account,
            environment,
            providerConfig: config,
            auth_mode: 'OTP',
            endUser: res.locals.endUser
        });
        const upsertParams: Parameters<typeof connectionService.upsertAuthConnection>[1] = {
            connectionId,
            providerConfigKey,
            credentials,
            connectionConfig,
            webhookUrlOverride,
            metadata,
            config,
            environment,
            tags: connectSession?.tags
        };
        const [storedConnection] = await db.knex.transaction(async (trx) => {
            const upserted = await connectionService.upsertAuthConnection(trx, upsertParams);
            await queueCreatedWebhook?.(trx, upserted);
            return upserted;
        });

        if (!storedConnection) {
            res.status(500).send({ error: { code: 'server_error', message: 'failed to create connection' } });
            void logCtx.error('Failed to create connection');
            await logCtx.failed();
            return;
        }
        attemptedOperation = storedConnection.operation;

        const customValidationResponse = await validateConnection({
            connection: storedConnection.connection,
            config,
            account,
            environment,
            logCtx
        });
        if (customValidationResponse.isErr()) {
            void logCtx.error('Connection failed custom validation', { error: customValidationResponse.error });

            const message = await handleValidateConnectionFailure({
                operation: storedConnection.operation,
                connection: storedConnection.connection,
                config,
                account,
                environment,
                provider,
                error: customValidationResponse.error,
                logCtx
            });

            await logCtx.failed();

            res.status(400).send({ error: { code: 'connection_validation_failed', message } });
            return;
        }

        if (isConnectSession) {
            await syncEndUserToConnection(db.knex, { connectSession, connection: storedConnection.connection, account, environment });
        }

        await logCtx.enrichOperation({ connectionId: storedConnection.connection.id, connectionName: storedConnection.connection.connection_id });
        void logCtx.info('OTP connection creation was successful');
        await logCtx.success();

        req.audit = {
            ...req.audit,
            connectionUpsert: {
                operation: storedConnection.operation,
                connectionId: storedConnection.connection.connection_id,
                providerConfigKey: storedConnection.connection.provider_config_key,
                account: { id: account.id, uuid: account.uuid },
                environment: { uuid: environment.uuid, name: environment.name },
                endUser: res.locals.endUser
            }
        };

        void connectionCreatedHook(
            {
                connection: storedConnection.connection,
                environment,
                account,
                auth_mode: 'OTP',
                operation: storedConnection.operation,
                endUser: res.locals.endUser
            },
            account,
            config,
            logContextGetter,
            { webhookQueued: Boolean(queueCreatedWebhook) }
        );

        metrics.increment(metrics.Types.AUTH_SUCCESS, 1, {
            auth_mode: 'OTP',
            provider: config.provider,
            providerConfigKey: config.unique_key,
            environmentId: environment.id
        });
        res.status(200).send({ connectionId, providerConfigKey });
    } catch (err) {
        void connectionCreationFailedHook(
            {
                connection: { connection_id: connectionId, provider_config_key: providerConfigKey, webhook_url_override: webhookUrlOverride },
                environment,
                account,
                auth_mode: 'OTP',
                error: { type: 'server_error', description: 'Error creating OTP connection' },
                operation: attemptedOperation
            },
            account,
            config ?? undefined
        );
        errorManager.report(err, {
            source: ErrorSourceEnum.PLATFORM,
            operation: LogActionEnum.AUTH,
            environmentId: environment.id,
            metadata: { providerConfigKey, connectionId }
        });
        if (logCtx) {
            void logCtx.error('uncaught error', { error: err });
            await logCtx.failed();
        }
        metrics.increment(metrics.Types.AUTH_FAILURE, 1, {
            auth_mode: 'OTP',
            ...(config ? { provider: config.provider, providerConfigKey: config.unique_key } : {}),
            environmentId: environment.id
        });
        if (err instanceof ConnectionCreationCappedError) {
            res.status(err.status).send({ error: { code: 'resource_capped', message: err.message } });
            return;
        }
        next(err);
    } finally {
        res.removeListener('close', onRequestClose);
        if (challengeStore && challenge) {
            await challengeStore.cleanupChallenge(challenge);
        }
    }
});
