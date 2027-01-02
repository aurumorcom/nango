import { Cookie, CookieJar } from 'tough-cookie';

import { Err, Ok, redactHeaders, redactObjectOrString, redactURL } from '@nangohq/utils';

import { NangoInternalError } from './error.js';

import type { LogContextStateless } from '@nangohq/logs';
import type { HTTP_METHOD, MessageHTTPRequest, MessageRow } from '@nangohq/types';
import type { Result } from '@nangohq/utils';
import type { Agent } from 'undici';

/**
 * Controls how `loggedFetch` follows redirects. When provided, automatic redirect following is
 * disabled (`redirect: 'manual'`) and every hop is validated before being followed, so the caller's
 * outbound policy applies to the whole redirect chain — including hops to raw IP literals, which an
 * agent's DNS lookup never sees.
 */
export interface LoggedFetchRedirectPolicy {
    /** Maximum number of redirect hops to follow before failing. */
    maxRedirects: number;
    /** Validate the next hop. Throw to block it (e.g. blocked IP literal or denied host). */
    validate: (target: URL) => Promise<void> | void;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
// Credential material is never forwarded across a redirect hop (same-origin included). Forwarding is
// not opt-in anywhere on this path, so we drop these on every hop rather than relying on cross-origin
// heuristics — matching the OAuth axios path, which also strips credential headers on every hop.
const CREDENTIAL_HEADERS_STRIPPED_ON_REDIRECT = ['authorization', 'cookie', 'proxy-authorization'];

/**
 * Follow redirects manually, validating every hop against `redirectPolicy`. Undici's fetch skips the
 * dispatcher's safe DNS lookup for IP-literal hosts, so relying on the agent alone would let a public
 * token URL redirect straight to a blocked internal IP; validating each `Location` here closes that gap
 * and enforces `maxRedirects` (which the dispatcher does not).
 *
 * Credentials are never forwarded across redirects: credential headers are stripped on every hop, and a
 * cross-origin 307/308 (which would otherwise replay the original credential-bearing POST body — e.g.
 * `client_secret`, a JWT assertion, or a custom-auth password) is refused rather than replayed.
 */
async function fetchFollowingPolicyRedirects(initialUrl: URL, baseProps: RequestInit, redirectPolicy: LoggedFetchRedirectPolicy): Promise<Response> {
    let currentUrl = initialUrl;
    let method = (baseProps.method ?? 'GET').toUpperCase();
    let body = baseProps.body ?? null;
    const headers = new Headers(baseProps.headers);
    let followed = 0;

    for (;;) {
        const res = await fetch(currentUrl, { ...baseProps, method, headers, body, redirect: 'manual' });
        if (!REDIRECT_STATUSES.has(res.status)) {
            return res;
        }
        const location = res.headers.get('location');
        if (!location) {
            return res;
        }

        let target: URL;
        try {
            target = new URL(location, currentUrl);
        } catch {
            // Malformed Location: surface the redirect response rather than following an unparseable target.
            return res;
        }

        // Release the socket before issuing the next request.
        await res.body?.cancel().catch(() => undefined);

        if (followed >= redirectPolicy.maxRedirects) {
            throw new Error(`Maximum number of redirects (${redirectPolicy.maxRedirects}) exceeded`);
        }

        await redirectPolicy.validate(target);

        const isCrossOrigin = target.origin !== currentUrl.origin;

        // Never forward credential headers across a redirect, regardless of origin.
        for (const header of CREDENTIAL_HEADERS_STRIPPED_ON_REDIRECT) {
            headers.delete(header);
        }

        if (res.status === 303 || ((res.status === 301 || res.status === 302) && method !== 'GET' && method !== 'HEAD')) {
            // 301/302/303 downgrade an unsafe method to GET and drop the request body entirely.
            method = 'GET';
            body = null;
            headers.delete('content-type');
            headers.delete('content-length');
        } else if (isCrossOrigin && body != null) {
            // 307/308 preserve method + body. Replaying a credential-bearing body to a different origin
            // would leak it, so refuse the hop instead of forwarding the body unchanged.
            throw new Error(`Refusing to replay request body across origins on redirect to ${target.origin}`);
        }

        currentUrl = target;
        followed += 1;
    }
}

export async function loggedFetch<TBody>(
    {
        url,
        method,
        headers,
        body,
        agent,
        redirect
    }: {
        url: URL;
        method?: HTTP_METHOD;
        headers?: Record<string, string> | undefined;
        body?: string | null;
        agent?: Agent | undefined;
        redirect?: LoggedFetchRedirectPolicy | undefined;
    },
    options: {
        // TODO: maybe put that in logCtx
        valuesToFilter: string[];
        logCtx: LogContextStateless;
        context: MessageRow['context'];
    }
): Promise<Result<{ res: Response; body: TBody }>> {
    const props: RequestInit = {
        headers: new Headers(headers),
        method: method || 'GET'
    };

    if (agent) {
        (props as any).dispatcher = agent;
    }

    if (body) {
        props.body = body;
    }

    const createdAt = new Date();
    const redactedUrl = redactURL({ url: url.href, valuesToFilter: options.valuesToFilter });
    const requestLog: MessageHTTPRequest = {
        headers: redactHeaders({ headers: headers }),
        method: props.method!,
        url: redactedUrl,
        body: body ? redactObjectOrString({ data: body, valuesToFilter: options.valuesToFilter }) : undefined
    };
    try {
        const res = redirect ? await fetchFollowingPolicyRedirects(url, props, redirect) : await fetch(url, props);
        let body: TBody;
        const contentType = res.headers.get('content-type');
        if (contentType?.includes('application/json')) {
            body = (await res.json()) as TBody;
        } else {
            body = (await res.text()) as TBody;
        }

        if (res.status >= 300) {
            void options.logCtx.http(`${props.method} ${redactedUrl}`, {
                request: requestLog,
                response: { code: res.status, headers: redactHeaders({ headers: res.headers }) },
                context: options.context,
                createdAt,
                meta: { body }
            });
        } else {
            void options.logCtx.http(`${props.method} ${redactedUrl}`, {
                request: requestLog,
                response: { code: res.status, headers: redactHeaders({ headers: res.headers }) },
                context: options.context,
                createdAt
            });
        }
        return Ok({ res, body });
    } catch (err) {
        let error = err;

        if (err instanceof TypeError && err.cause) {
            // Actual network error are in cause
            error = err.cause;
        }

        void options.logCtx.http(`${props.method} ${redactedUrl}`, {
            level: 'error',
            request: requestLog,
            response: undefined,
            context: options.context,
            createdAt,
            error: error
        });

        return Err(new NangoInternalError('fetch_unknown_error', { cause: err }));
    }
}

/**
 * Extracts configured response headers (including RFC 6265 `set-cookie` pairs merged under `_cookies`).
 * Lookup is case-insensitive to handle varying HTTP client header normalization.
 */
export function extractResponseHeaderValues(headers: Record<string, any>, entries: string[]): Record<string, string> {
    const result: Record<string, string> = {};
    const cookiePairs = new Map<string, string>();

    for (const headerName of entries) {
        const normalized = headerName.toLowerCase();
        const value = getHeaderCaseInsensitive(headers, normalized);
        if (!value) {
            continue;
        }

        if (normalized === 'set-cookie') {
            const cookies = Array.isArray(value) ? value : [value];
            for (const cookie of cookies) {
                const parsed = typeof cookie === 'string' ? Cookie.parse(cookie) : undefined;
                if (!parsed) {
                    continue;
                }
                if ((parsed.expiryTime() ?? Infinity) <= Date.now()) {
                    cookiePairs.delete(parsed.key);
                    continue;
                }
                const pair = parsed.cookieString();
                if (pair) {
                    const eqIdx = pair.indexOf('=');
                    if (eqIdx > 0) {
                        const cookieName = pair.slice(0, eqIdx).trim();
                        const cookieValue = pair.slice(eqIdx + 1).trim();
                        cookiePairs.set(cookieName, cookieValue);
                    }
                }
            }
        } else {
            result[headerName] = Array.isArray(value) ? (value[0] as string) : String(value);
        }
    }

    if (cookiePairs.size > 0) {
        return {
            ...Object.fromEntries(cookiePairs),
            ...result,
            _cookies: Array.from(cookiePairs, ([name, value]) => `${name}=${value}`).join('; ')
        };
    }
    return result;
}

/**
 * Merges one or more serialized `Cookie` header strings (`a=1; b=2`).
 * Later entries overwrite earlier entries with the same cookie name.
 */
export function mergeCookieHeaders(...cookieHeaders: Array<string | undefined>): string | undefined {
    const cookieMap = new Map<string, string>();

    for (const header of cookieHeaders) {
        if (!header) {
            continue;
        }
        for (const segment of header.split(';')) {
            const eqIdx = segment.indexOf('=');
            if (eqIdx <= 0) {
                continue;
            }
            const name = segment.slice(0, eqIdx).trim();
            const value = segment.slice(eqIdx + 1).trim();
            if (name) {
                cookieMap.set(name, value);
            }
        }
    }

    if (cookieMap.size === 0) {
        return undefined;
    }
    return Array.from(cookieMap, ([name, value]) => `${name}=${value}`).join('; ');
}

function getHeaderCaseInsensitive(headers: Record<string, any>, targetName: string): unknown {
    const lowerTarget = targetName.toLowerCase();
    for (const [key, value] of Object.entries(headers)) {
        if (key.toLowerCase() === lowerTarget) {
            return value;
        }
    }
    return undefined;
}

/**
 * Parses `Set-Cookie` headers and returns the earliest valid future expiration date.
 * Per RFC 6265 §5.2.2, `Max-Age` takes precedence over `Expires` on the same cookie.
 * Deletion cookies (`Max-Age <= 0` or past `Expires`) are ignored.
 */
export function parseEarliestCookieExpiration(headers: Record<string, any> | undefined, nowMs = Date.now()): Date | undefined {
    if (!headers) {
        return undefined;
    }
    const rawSetCookie = getHeaderCaseInsensitive(headers, 'set-cookie');
    if (!rawSetCookie) {
        return undefined;
    }

    const cookies = Array.isArray(rawSetCookie) ? rawSetCookie : [rawSetCookie];
    let earliestMs: number | undefined;

    for (const cookie of cookies) {
        if (typeof cookie !== 'string') {
            continue;
        }
        const attributes = cookie.split(';').slice(1);
        let maxAgeMs: number | undefined;
        let hasMaxAge = false;
        let expiresMs: number | undefined;

        for (const attr of attributes) {
            const eqIdx = attr.indexOf('=');
            if (eqIdx <= 0) {
                continue;
            }
            const key = attr.slice(0, eqIdx).trim().toLowerCase();
            const value = attr.slice(eqIdx + 1).trim();

            if (key === 'max-age') {
                if (/^-?\d+$/.test(value)) {
                    hasMaxAge = true;
                    const seconds = Number(value);
                    if (Number.isSafeInteger(seconds) && seconds > 0) {
                        maxAgeMs = nowMs + seconds * 1_000;
                    }
                }
            } else if (key === 'expires') {
                const parsed = Date.parse(value);
                if (!Number.isNaN(parsed) && parsed > nowMs) {
                    expiresMs = parsed;
                }
            }
        }

        const candidateMs = hasMaxAge ? maxAgeMs : expiresMs;
        if (candidateMs !== undefined && (earliestMs === undefined || candidateMs < earliestMs)) {
            earliestMs = candidateMs;
        }
    }

    return earliestMs !== undefined ? new Date(earliestMs) : undefined;
}

/** Restore scoped session state; never infer scope from a flattened Cookie header. */
export function restoreCookieJar(serialized?: string): CookieJar {
    return serialized ? CookieJar.deserializeSync(serialized) : new CookieJar();
}

/** Returns live cookies across all paths without selecting a destination or updating access times. */
export function getActiveCookies(jar: CookieJar): Cookie[] {
    const now = Date.now();
    return jar.serializeSync().cookies.flatMap((entry) => {
        const cookie = Cookie.fromJSON(entry);
        return cookie && (cookie.expiryTime() ?? Infinity) > now ? [cookie] : [];
    });
}

export function applyResponseCookies(jar: CookieJar, headers: Record<string, unknown> | undefined, url: string): boolean {
    const value = headers && getHeaderCaseInsensitive(headers, 'set-cookie');
    const issued = new Map<string, string>();
    for (const header of Array.isArray(value) ? value : [value]) {
        if (typeof header !== 'string') {
            continue;
        }
        const cookie = jar.setCookieSync(header, url, { ignoreError: true });
        if (cookie) {
            const key = JSON.stringify([cookie.domain, cookie.path, cookie.key]);
            if ((cookie.expiryTime() ?? Infinity) > Date.now() && cookie.value) {
                issued.set(key, cookie.value);
            } else {
                issued.delete(key);
            }
        }
    }
    return getActiveCookies(jar).some((cookie) => issued.get(JSON.stringify([cookie.domain, cookie.path, cookie.key])) === cookie.value);
}

export function getScopedCookieHeader(serialized: string, url: string): string {
    return restoreCookieJar(serialized).getCookieStringSync(url);
}
