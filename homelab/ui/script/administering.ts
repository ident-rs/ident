import type { Answer, Refusal } from './api.ts';
import { confirming, reasonOf } from './confirm.ts';
import type { Confirmation } from './confirm.ts';
import { meOf } from './people.ts';
import type { Me } from './people.ts';
import { limited, referred, TOLD, UNCONFIRMED } from './told.ts';
import type { Said } from './told.ts';

export type Reason = Refusal['reason'];

/** What every page of the administrators shows, whatever it is about. */
export type Common = {
    me: Me | null;
    is: 'loading' | 'ready' | 'unread' | 'signed-out' | 'forbidden' | 'unproven';
    working: boolean;
    /** The confirmation that the host waits for: what it does or what was wrong with it. */
    proof: string | null;
    /** Whether only a passkey confirms it. */
    strict: boolean;
    said: Said | null;
    /** Where the log of the host tells why the page is `unread`. */
    reference: string;
};
export const BEGUN: Common = { me: null, is: 'loading', working: false, proof: null, strict: false, said: null, reference: '' };

export type Ports<S> = {
    request: (method: string, path: string, body: unknown, account: string) => Promise<Answer>;
    asserted: (options: unknown) => Promise<unknown>;
    draw: (shown: S) => void;
    go: (to: string) => void;
    /** `instead` takes the place of the address that is there. */
    at: (hash: string, instead?: boolean) => void;
    copy: (text: string) => Promise<void>;
    save: (name: string, text: string) => void;
};

/** What is said where the host did nothing and every page says it alike. */
export const undone = ({ reason, seconds, why }: Refusal): string | undefined => {
    if (reason === 'step-up') return TOLD.unproven;
    if (reason === 'busy' || (reason === 'unavailable' && why === undefined)) return TOLD.busy;
    if (reason === 'spent') return TOLD.spent;
    return reason === 'limited' ? limited(seconds) : undefined;
};
/** Whether the host may have done what it did not say it did. */
export const doubtful = ({ reason, why }: Refusal): boolean => reason === 'unreachable' || reason === 'failed' || why?.reason === 'unsure';

export type Administering<S> = Pick<Confirmation, 'ask' | 'prove' | 'no'> & {
    now: () => S;
    tell: (more: Partial<S> | Partial<Common>) => void;
    say: (text: string, more?: Partial<S>) => void;
    warn: (text: string, again?: boolean, more?: Partial<S>) => void;
    /** With the reference of what failed in this act. `tell` does it for all that is `said`. */
    traced: (text: string) => string;
    busy: (more?: Partial<S>) => void;
    /** Whether nothing more can be done here: the session is over, or the role. */
    ending: (reason: Reason | null) => boolean;
    out: (is: 'signed-out' | 'forbidden') => void;
    /** Whether the page is ready after it. */
    load: (read: () => Promise<Reason | null>) => Promise<boolean>;
    copied: (what: string, text: string) => Promise<void>;
};

/** `stays` is what is kept of a page that begins anew, and `holds` what it says if something typed outlives the session. */
export const administering = <S extends Common>({ request, asserted, draw, go, copy }: Ports<S>, none: S, { stays, holds }: { stays: (shown: S) => Partial<S>; holds: (shown: S) => Partial<S> | null }): Administering<S> => {
    let shown = none;
    let fault = '';
    const traced = (text: string): string => referred(text, fault);
    const tell = (more: Partial<S> | Partial<Common>): void => {
        const { said } = more;
        shown = { ...shown, ...more, ...(said?.is === 'wrong' && { said: { ...said, text: traced(said.text) } }) };
        if (said !== undefined || more.working === false) fault = '';
        draw(shown);
    };
    const begun = (more: Partial<Common>): void => tell({ ...none, ...stays(shown), ...more });
    const say = (text: string, more: Partial<S> = {}): void => tell({ said: { text, is: 'done', again: false }, ...more });
    const warn = (text: string, again = false, more: Partial<S> = {}): void => tell({ said: { text, is: 'wrong', again }, ...more });
    const out = (is: 'signed-out' | 'forbidden'): void => begun({ me: is === 'forbidden' && shown.me !== null ? { ...shown.me, admin: false } : null, is });
    const ended = (): void => {
        const held = holds(shown);
        if (held === null) out('signed-out');
        else tell(held);
    };
    const ending = (reason: Reason | null): boolean => {
        if (reason === 'anonymous') ended();
        else if (reason === 'forbidden') out('forbidden');
        return reason === 'anonymous' || reason === 'forbidden';
    };
    const { ask: sent, prove, no, passkey } = confirming({
        request,
        asserted,
        me: () => shown.me,
        tell: (state, fields) => tell({ strict: passkey(), proof: state === 'unproven' ? null : state === 'waiting' || state === 'checking' ? TOLD[state] : referred(UNCONFIRMED[state] ?? '', fields?.['reference']) }),
        on: () => tell({ proof: null }),
        over: () => {
            tell({ proof: null });
            ended();
        },
    });
    const ask: Confirmation['ask'] = async (...what) => {
        const answer = await sent(...what);
        if ('refusal' in answer && doubtful(answer.refusal) && (shown.working || shown.is === 'loading')) fault = answer.refusal.reference ?? fault;
        return answer;
    };
    return {
        now: () => shown,
        tell,
        say,
        warn,
        traced,
        busy: (more = {}) => tell({ working: true, said: { text: TOLD.working, is: 'working', again: false }, ...more }),
        ending,
        out,
        ask,
        prove,
        no,
        load: async (read) => {
            begun({});
            const own = await ask('GET', '/api/v1/account');
            if (reasonOf(own) === 'anonymous') {
                out('signed-out');
                go('/login');
                return false;
            }
            const me = 'body' in own ? meOf(own.body) : null;
            tell(me === null ? { is: 'unread', reference: fault } : { me });
            if (me === null) return false;
            if (!me.admin) {
                out('forbidden');
                return false;
            }
            const reason = await read();
            if (ending(reason)) return false;
            tell({ is: reason === null ? 'ready' : reason === 'step-up' ? 'unproven' : 'unread', reference: fault });
            return reason === null;
        },
        copied: (what, text) => copy(text).then(() => say(`${what} is copied.`), () => warn(TOLD.uncopied)),
    };
};
