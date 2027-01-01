import type { Answer, Refusal } from './api.ts';
import type { Me } from './people.ts';
import { lacking, matched, pairOf, proven } from './proof.ts';

export type State = 'prove' | 'waiting' | 'checking' | 'check' | 'cancelled' | 'rejected' | 'unmatched' | 'busy' | 'limited' | 'unreachable' | 'failed' | 'unproven';

export type Ports = {
    request: (method: string, path: string, body: unknown, account: string) => Promise<Answer>;
    asserted: (options: unknown) => Promise<unknown>;
    me: () => Me | null;
    tell: (state: State, fields?: Readonly<Record<string, string>>) => void;
    on: () => void;
    over: () => void;
};

export type Confirmation = {
    /** The host does nothing of a request that wants a fresh login, so it is sent once more after it. A second such answer is a fault, but for one that wants a passkey after a password. */
    ask: (method: string, path: string, body?: unknown) => Promise<Answer>;
    prove: (typed?: { password: string; code: string }) => Promise<void>;
    no: () => void;
    waits: () => boolean;
    /** Whether it waits for a passkey, and a password would not do. */
    passkey: () => boolean;
};

const UNPROVEN: Answer = { refusal: { reason: 'step-up', seconds: '' } };
const ENDED: Answer = { refusal: { reason: 'anonymous', seconds: '' } };

export const reasonOf = (answer: Answer): Refusal['reason'] | null => ('refusal' in answer ? answer.refusal.reason : null);

/** An application can take a passkey only. Whoever has none is told so with the answer itself. */
export const wantsPasskey = (answer: Answer): boolean => reasonOf(answer) === 'step-up' && 'refusal' in answer && answer.refusal.why?.reason === 'passkey';

export const confirming = ({ request, asserted, me, tell, on, over }: Ports): Confirmation => {
    let proof: { passkey: boolean; over: Promise<Answer | null>; end: (instead: Answer | null) => void } | null = null;
    let proofs = 0;
    let proving = false;

    const fresh = (passkey: boolean): Promise<Answer | null> => {
        if (proof === null) {
            const { promise, resolve } = Promise.withResolvers<Answer | null>();
            proof = { passkey, over: promise, end: resolve };
            tell('prove');
        }
        return proof.over;
    };
    return {
        waits: () => proof !== null,
        passkey: () => proof?.passkey === true,
        ask: async (method, path, body) => {
            let strict = false;
            for (let again = false; ; again = true) {
                const instead = proof === null ? null : await proof.over;
                if (instead !== null) return instead;
                const before = proofs;
                const answer = await request(method, path, body, me()?.id ?? '');
                if (!('refusal' in answer)) return answer;
                const { refusal } = answer;
                // a confirmation gives the session a new secret, so a request that crossed one has the old one
                const crossed = proofs !== before;
                if (refusal.reason !== 'step-up' && !(refusal.reason === 'anonymous' && crossed)) return answer;
                const passkey = wantsPasskey(answer);
                if (again && (strict || !passkey)) return { refusal: { ...refusal, reason: 'failed' } };
                if (passkey && me()?.passkey !== true) return answer;
                if (crossed) continue;
                strict = passkey;
                const none = await fresh(passkey);
                if (none !== null) return none;
            }
        },
        prove: async (typed) => {
            const who = me();
            if (proof === null || proving || who === null) return;
            const pair = typed && pairOf({ identifier: who.username, ...typed });
            const [wrong] = pair === undefined ? [] : lacking(pair);
            if (wrong !== undefined) return tell('check', { at: `own-${wrong}` });
            proving = true;
            const ports = { request: (path: string, body: unknown): Promise<Answer> => request('POST', path, body, who.id), credentials: asserted, show: (to: 'waiting' | 'checking') => tell(to) };
            const ended = { anonymous: 'signed-out' as const };
            const stopped = await (pair === undefined ? proven('/api/v1/step-up/passkey', ports, ended) : matched('/api/v1/step-up/pair', pair, ports, ended)).catch(() => ['failed'] as const);
            proving = false;
            if (stopped !== null && stopped[0] !== 'signed-out') return tell(stopped[0] === 'gone' ? 'failed' : stopped[0], stopped[1]);
            if (stopped === null) proofs++;
            const { end } = proof;
            proof = null;
            if (stopped === null) on();
            else over();
            end(stopped === null ? null : ENDED);
        },
        no: () => {
            if (proof === null || proving) return;
            const { end } = proof;
            proof = null;
            tell('unproven');
            end(UNPROVEN);
        },
    };
};
