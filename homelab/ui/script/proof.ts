import { refused } from './answer.ts';
import type { Answer, Refusal } from './api.ts';

export type Ports = {
    request: (path: string, body: unknown) => Promise<Answer>;
    credentials: (options: unknown) => Promise<unknown>;
    show: (state: 'waiting' | 'checking') => void;
};

type Fields = Readonly<Record<string, string>>;
type Way = 'cancelled' | 'rejected' | 'gone' | 'busy' | 'limited' | 'unreachable' | 'failed';
type PairWay = 'unmatched' | 'busy' | 'limited' | 'unreachable' | 'failed';

export const asserted = async (options: unknown): Promise<unknown> => {
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options as PublicKeyCredentialRequestOptionsJSON);
    const made = await navigator.credentials.get({ publicKey });
    return made instanceof PublicKeyCredential ? made.toJSON() : null;
};

export const proven = async <S = never>(
    path: string,
    { request, credentials, show }: Ports,
    own: Partial<Record<Refusal['reason'], S>> = {},
): Promise<[Way | S, Fields?] | null> => {
    show('waiting');
    const start = await request('/api/v1/login/passkey/start', {});
    if ('refusal' in start) return refused<Way | S>(start.refusal, { rejected: 'rejected', gone: 'gone', ...own });
    let assertion: unknown;
    try {
        assertion = await credentials(start.body);
    } catch (e) {
        return [e instanceof Error && e.name === 'NotAllowedError' ? 'cancelled' : 'failed'];
    }
    if (assertion === null) return ['cancelled'];
    show('checking');
    const finish = await request(path, assertion);
    return 'refusal' in finish ? refused<Way | S>(finish.refusal, { rejected: 'rejected', gone: 'gone', ...own }) : null;
};

export const address = (typed: string): string => {
    const at = typed.lastIndexOf('@') + 1;
    return (typed.slice(0, at) + typed.slice(at).toLowerCase()).trim();
};

export type Pair = { identifier: string; password: string; code: string };

/** However an app groups them, or no text. */
export const codeOf = (typed: string): string => {
    const digits = typed.trim().replace(/[ -]/g, '');
    return /^[0-9]{6}$/.test(digits) ? digits : '';
};

/** A password stays as it is. */
export const pairOf = ({ identifier, password, code }: Pair): Pair => ({ identifier: address(identifier), password, code: codeOf(code) });

export const lacking = (pair: Pair): (keyof Pair)[] => (['identifier', 'password', 'code'] as const).filter((part) => pair[part] === '');

export const matched = async <S = never>(
    path: string,
    pair: Pair,
    { request, show }: { request: (path: string, body: unknown) => Promise<Answer>; show: (state: 'checking') => void },
    own: Partial<Record<Refusal['reason'], S>> = {},
): Promise<[PairWay | S, Fields?] | null> => {
    show('checking');
    const answer = await request(path, pair);
    return 'refusal' in answer ? refused<PairWay | S>(answer.refusal, { rejected: 'unmatched', malformed: 'unmatched', ...own }) : null;
};
