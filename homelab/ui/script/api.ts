export type Refusal = { reason: 'rejected' | 'cookieless' | 'anonymous' | 'step-up' | 'forbidden' | 'taken' | 'last-admin' | 'last-method' | 'missing' | 'changed' | 'full' | 'gone' | 'malformed' | 'breached' | 'unavailable' | 'busy' | 'limited' | 'unreachable' | 'failed' | 'application' | 'too-large'; seconds: string; why?: Why };

export type Why = { member: string; reason: string; detail: string };

/** The JSON of a 200 or a 202, `null` for a 204, or the refusal. */
export type Answer = { body: unknown } | { refusal: Refusal };

const REASONS = new Map<unknown, Refusal['reason']>([
    ['https://ident.rs/problem/rejected', 'rejected'],
    ['https://ident.rs/problem/cookieless', 'cookieless'],
    ['https://ident.rs/problem/anonymous', 'anonymous'],
    ['https://ident.rs/problem/step-up', 'step-up'],
    ['https://ident.rs/problem/forbidden', 'forbidden'],
    ['https://ident.rs/problem/taken', 'taken'],
    ['https://ident.rs/problem/last-admin', 'last-admin'],
    ['https://ident.rs/problem/last-method', 'last-method'],
    ['https://ident.rs/problem/missing', 'missing'],
    ['https://ident.rs/problem/changed', 'changed'],
    ['https://ident.rs/problem/full', 'full'],
    ['https://ident.rs/problem/gone', 'gone'],
    ['https://ident.rs/problem/malformed', 'malformed'],
    ['https://ident.rs/problem/breached', 'breached'],
    ['https://ident.rs/problem/busy', 'busy'],
    ['https://ident.rs/problem/unavailable', 'unavailable'],
    ['https://ident.rs/problem/limited', 'limited'],
    ['https://ident.rs/problem/application', 'application'],
    ['https://ident.rs/problem/too-large', 'too-large'],
]);

export const member = (json: unknown, name: string): unknown =>
    typeof json === 'object' && json !== null && Object.hasOwn(json, name) ? (json as Record<string, unknown>)[name] : undefined;

const whyOf = (json: unknown): { why?: Why } => {
    const [about, reason, detail] = ['member', 'reason', 'detail'].map((name) => member(json, name));
    return typeof reason === 'string' && typeof detail === 'string' ? { why: { member: typeof about === 'string' ? about : '', reason, detail } } : {};
};

const parsed = (text: string): unknown => {
    try {
        return JSON.parse(text);
    } catch {
        return undefined;
    }
};

// in milliseconds, and the bytes that a slow phone sends in one of them
const PATIENCE = 30_000;
const PACE = 8;

/**
 * `account` is the one that the page shows: the host changes nothing of another that has signed in here since.
 * After `unreachable` the host may have done it, or do it yet.
 */
const asked = async (method: string, path: string, body?: unknown, account = ''): Promise<Answer> => {
    const headers = { ...(body !== undefined && { 'Content-Type': 'application/json' }), ...(account !== '' && { 'Ident-Account': account }) };
    const sent = body === undefined ? null : JSON.stringify(body);
    let answer: Response;
    let text: string;
    try {
        answer = await fetch(path, { method, headers, body: sent, signal: AbortSignal.timeout(PATIENCE + Math.ceil((sent?.length ?? 0) / PACE)) });
        text = await answer.text();
    } catch {
        return { refusal: { reason: 'unreachable', seconds: '' } };
    }
    const json = parsed(text);
    if ((answer.status === 200 || answer.status === 202) && json !== undefined) return { body: json };
    if (answer.status === 204) return { body: null };
    const type = member(json, 'type');
    const reason = REASONS.get(type) ?? (answer.status === 503 && type === undefined ? 'unreachable' : 'failed');
    const seconds = /^\d{1,6}$/.exec(answer.headers.get('Retry-After') ?? '')?.[0] ?? '';
    return { refusal: { reason: reason === 'limited' && seconds === '' ? 'busy' : reason, seconds, ...whyOf(json) } };
};

const early = new Map<string, Promise<Answer>>();
if ('document' in globalThis) for (const link of document.querySelectorAll('link[as="fetch"]')) early.set(link.getAttribute('href') ?? '', asked('GET', link.getAttribute('href') ?? ''));

/** The first other request drops what the page asked for early: what is read later may be for somebody else. */
export const send = (...request: Parameters<typeof asked>): Promise<Answer> => {
    const [method, path] = request;
    const ready = method === 'GET' ? early.get(path) : undefined;
    if (ready === undefined) early.clear();
    else early.delete(path);
    return ready ?? asked(...request);
};

/** Whether the host may have done what it did not say it did. */
export const unclear = ({ reason }: Refusal): boolean => reason === 'unreachable' || reason === 'failed';

export const post = async (path: string, body: unknown): Promise<Answer> => {
    const answer = await send('POST', path, body);
    return 'body' in answer && answer.body === null ? { refusal: { reason: 'failed', seconds: '' } } : answer;
};

export const refused = <S = never>({ reason, seconds }: Refusal, own: Partial<Record<Refusal['reason'], S>>): [S | 'busy' | 'limited' | 'unreachable' | 'failed', { seconds: string }] => [
    own[reason] ?? (reason === 'unavailable' ? 'busy' : reason === 'busy' || reason === 'limited' || reason === 'unreachable' ? reason : 'failed'),
    { seconds },
];
