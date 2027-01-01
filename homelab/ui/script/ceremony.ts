import { member, referred, refused, unclear } from './api.ts';
import type { Answer, Refusal } from './api.ts';

export type Ports = {
    request: (path: string, body: unknown) => Promise<Answer>;
    credentials: (options: unknown) => Promise<unknown>;
    show: (state: 'waiting' | 'checking') => void;
};

type Fields = Readonly<Record<string, string>>;
type Enrolled = 'ended' | 'cancelled' | 'known' | 'rejected' | 'codes' | 'done' | 'lost' | 'busy' | 'limited' | 'unreachable' | 'failed';

/** WebAuthn Level 3, 5.1.8 and 5.1.9. */
export const supported = (type: unknown): boolean => typeof type === 'function' && 'parseCreationOptionsFromJSON' in type && 'toJSON' in type.prototype;

export const passwords = (): boolean => document.documentElement.dataset['passwords'] !== undefined;

/** `inside` is another app's own browser, which seldom has passkeys. */
export const standing = (able: boolean, passwords: boolean, { userAgent, standalone, cookieEnabled }: { userAgent: string; standalone?: boolean; cookieEnabled?: boolean }): 'ready' | 'cookieless' | 'inside' | 'password-only' | 'unsupported' => {
    if (cookieEnabled === false) return 'cookieless';
    if (!able) return passwords ? 'password-only' : 'unsupported';
    return /; wv\)/.test(userAgent) || (/\((?:iPhone|iPad)/.test(userAgent) && !userAgent.includes('Safari/') && standalone !== true) ? 'inside' : 'ready';
};

const KINDS: readonly [RegExp, string][] = [[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android device'], [/CrOS/, 'Chromebook'], [/Windows/, 'Windows computer'], [/Macintosh/, 'Mac'], [/Linux/, 'Linux computer']];
/** An iPad may call itself a Mac, which has no touch. */
export const labelOf = ({ userAgent, maxTouchPoints }: { userAgent: string; maxTouchPoints: number }): string => {
    const kind = KINDS.find(([said]) => said.test(userAgent))?.[1] ?? 'passkey';
    return `My ${kind === 'Mac' && maxTouchPoints > 1 ? 'iPad' : kind}`;
};

export const created = async (options: unknown): Promise<unknown> => {
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options as PublicKeyCredentialCreationOptionsJSON);
    const made = await navigator.credentials.create({ publicKey });
    return made instanceof PublicKeyCredential ? made.toJSON() : null;
};

const pastOf = (older: unknown): Fields => {
    if (older === undefined) return {};
    const [passkeys, pair] = [Number(member(older, 'passkeys')) > 0, member(older, 'pair') === true];
    if (!passkeys && !pair) return { past: 'none' };
    return { past: member(older, 'kept') === true ? 'kept' : 'removed', ways: passkeys && pair ? 'passkeys both password' : passkeys ? 'passkeys' : 'password' };
};

/** It is `lost` when it may be done, and with new codes that nobody has seen. */
export const completed = (answer: Answer): ['done' | 'lost'] | ['codes' | 'lost', Fields] => {
    if ('refusal' in answer) return ['lost', referred(answer.refusal)];
    const codes = member(answer.body, 'codes');
    if (codes === undefined) return ['done'];
    if (!Array.isArray(codes) || codes.length === 0 || !codes.every((code) => typeof code === 'string' && /^[!-~]+$/.test(code))) return ['lost'];
    return ['codes', { codes: codes.join(' '), ...pastOf(member(answer.body, 'older')) }];
};

export const enrol = async <S = never>(
    { request, credentials, show }: Ports,
    label: string,
    own: Partial<Record<Refusal['reason'], S>> = {},
    judge: (username: unknown) => S | null = () => null,
    keeps: () => boolean = () => false,
): Promise<[Enrolled | S, Fields?]> => {
    show('waiting');
    const start = await request('/api/v1/enrol/passkey/start', {});
    if ('refusal' in start) return refused<Enrolled | S>(start.refusal, { gone: 'ended', ...own });
    const other = judge(member(member(start.body, 'user'), 'name'));
    if (other !== null) return [other];
    let response: unknown;
    try {
        response = await credentials(start.body);
    } catch (e) {
        const name = e instanceof Error ? e.name : '';
        return [name === 'NotAllowedError' ? 'cancelled' : name === 'InvalidStateError' ? 'known' : 'failed'];
    }
    if (response === null) return ['cancelled'];
    show('checking');
    const finish = await request('/api/v1/enrol/passkey/finish', { label, response, ...(keeps() && { keep: true }) });
    return 'refusal' in finish && !unclear(finish.refusal) ? refused<Enrolled | S>(finish.refusal, { gone: 'ended', rejected: 'rejected', ...own }) : completed(finish);
};
