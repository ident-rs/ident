import type { Answer, Refusal } from './api.ts';
import { supported } from './ceremony.ts';
import type { Me } from './people.ts';
import { lacking, matched, pairOf, proven } from './proof.ts';
import { byId } from './say.ts';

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
    /** The host does nothing of a request that wants a fresh login, so it is sent once more after it. A second such answer is a fault. */
    ask: (method: string, path: string, body?: unknown) => Promise<Answer>;
    prove: (typed?: { password: string; code: string }) => Promise<void>;
    no: () => void;
    waits: () => boolean;
};

const FAILED: Answer = { refusal: { reason: 'failed', seconds: '' } };
const UNPROVEN: Answer = { refusal: { reason: 'step-up', seconds: '' } };
const ENDED: Answer = { refusal: { reason: 'anonymous', seconds: '' } };

export const reasonOf = (answer: Answer): Refusal['reason'] | null => ('refusal' in answer ? answer.refusal.reason : null);

export const confirming = ({ request, asserted, me, tell, on, over }: Ports): Confirmation => {
    let proof: { over: Promise<Answer | null>; end: (instead: Answer | null) => void } | null = null;
    let proofs = 0;
    let proving = false;

    const fresh = (): Promise<Answer | null> => {
        if (proof === null) {
            const { promise, resolve } = Promise.withResolvers<Answer | null>();
            proof = { over: promise, end: resolve };
            tell('prove');
        }
        return proof.over;
    };
    return {
        waits: () => proof !== null,
        ask: async (method, path, body) => {
            for (let again = false; ; again = true) {
                const instead = proof === null ? null : await proof.over;
                if (instead !== null) return instead;
                const before = proofs;
                const answer = await request(method, path, body, me()?.id ?? '');
                const reason = reasonOf(answer);
                // a confirmation gives the session a new secret, so a request that crossed one has the old one
                const crossed = proofs !== before;
                if (reason !== 'step-up' && !(reason === 'anonymous' && crossed)) return answer;
                if (again) return FAILED;
                const none = crossed ? null : await fresh();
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

export const ways = (me: Me | null): void => {
    byId('prove-passkey').hidden = !supported(globalThis.PublicKeyCredential) || me?.passkey !== true;
    byId('prove-pair').hidden = me?.pair !== true;
    byId('no-proof').hidden = !byId('prove-passkey').hidden || !byId('prove-pair').hidden;
};

export const proving = ({ prove, no }: Pick<Confirmation, 'prove' | 'no'>): void => {
    const value = (id: string): string => (byId(id) as HTMLInputElement).value;
    byId('prove-passkey').addEventListener('click', () => void prove());
    byId('prove-pair').addEventListener('submit', (event) => {
        event.preventDefault();
        void prove({ password: value('own-password'), code: value('own-code') });
    });
    byId('no').addEventListener('click', no);
};
