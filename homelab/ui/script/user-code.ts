import { referred, refused } from './answer.ts';
import type { Answer, Refusal } from './api.ts';
import { confirming, reasonOf, wantsPasskey } from './confirm.ts';
import type { Confirmation, Ports as Proving, State as Proof } from './confirm.ts';
import { count, text } from './own.ts';
import { meOf } from './people.ts';
import type { Me } from './people.ts';
import { isName } from './resume.ts';
import { sayingOf } from './saying.ts';
import type { Browser, Fields, Saying } from './saying.ts';
import { provedBy } from './told.ts';

export type Question = { ticket: string; client: string; name: string; scope: string; resource: string; started: number; expires: number };

export type State = Proof | 'passkey' | 'no-passkey' | 'loading' | 'unread' | 'ready' | 'sending' | 'question' | 'allowed' | 'denied' | 'mistyped' | 'missing' | 'forbidden' | 'over' | 'lost' | 'stranger' | 'signed-out';

export type Shown = { me: Me | null; question: Question | null; proving: boolean; passkey: boolean; fields: Fields };

export type Ports = Pick<Proving, 'request' | 'asserted'> & { show: (state: State, shown: Shown) => void; go: (to: string) => void };

type Typing = Pick<Confirmation, 'prove' | 'no'> & { load: () => Promise<void>; type: (typed: string) => Promise<void>; answer: (allow: boolean) => Promise<void> };

type End = [State, Fields?];

const FAILED: End = ['failed'];
// `rejected` has another meaning at each route
const reasonsOf = (answer: Answer): Partial<Record<Refusal['reason'], State>> => ({ missing: 'missing', forbidden: 'forbidden', anonymous: 'signed-out', 'step-up': wantsPasskey(answer) ? 'no-passkey' : 'unproven' });
const OPEN: readonly State[] = ['unproven', 'lost', 'busy', 'limited'];

/** Whatever is no letter is dropped. */
export const codeOf = (typed: string): string => {
    const letters = typed.replace(/[^A-Za-z]/g, '').toUpperCase();
    return /^[BCDFGHJKLMNPQRSTVWXZ]{8}$/.test(letters) ? letters : '';
};

export const questionOf = (json: unknown): Question | null => {
    try {
        const resource = Object.hasOwn(json as object, 'resource') ? text(json, 'resource') : '';
        const name = Object.hasOwn(json as object, 'client_name') ? text(json, 'client_name') : '';
        const asked = { ticket: text(json, 'ticket'), client: text(json, 'client_id'), name, scope: text(json, 'scope'), resource, started: count(json, 'started'), expires: count(json, 'expires') };
        return /^[!-~]+$/.test(asked.client) && /^[!-~]+(?: [!-~]+)*$/.test(asked.scope) && /^[!-~]*$/.test(resource) && (name === '' || isName(name)) ? asked : null;
    } catch {
        return null;
    }
};

/** By the clock of this browser, but never more than the code lives. */
export const minutes = ({ started, expires }: Question, now: number): number => Math.floor(Math.max(0, Math.min(now, expires) - started) / 60);

/** A yes or a no goes with the values of the question that is in sight. */
export const typing = ({ request, asserted, show, go }: Ports): Typing => {
    let me: Me | null = null;
    let question: Question | null = null;
    let working = false;
    const tell = (state: State, fields: Fields = {}): void => show(state === 'prove' && passkey() ? 'passkey' : state, { me, question, proving: waits(), passkey: passkey(), fields });
    const { ask, prove, no, waits, passkey } = confirming({ request, asserted, me: () => me, tell, on: () => tell('sending'), over: () => {} });

    const alone = async (work: () => Promise<End>): Promise<void> => {
        if (working) return;
        working = true;
        const [state, fields] = await work().catch(() => FAILED);
        working = false;
        if (!OPEN.includes(state) && state !== 'question') question = null;
        if (state === 'signed-out') me = null;
        tell(state, fields);
    };
    return {
        prove,
        no,
        load: () =>
            alone(async () => {
                tell('loading');
                const answer = await request('GET', '/api/v1/account', undefined, '');
                if (reasonOf(answer) === 'anonymous') {
                    go('/login?device');
                    return ['signed-out'];
                }
                me = 'body' in answer ? meOf(answer.body) : null;
                return me !== null ? ['ready'] : ['unread', 'refusal' in answer ? referred(answer.refusal) : {}];
            }),
        type: (typed) =>
            alone(async () => {
                const code = codeOf(typed);
                if (me === null || code === '') return ['mistyped'];
                tell('sending');
                const answer = await ask('POST', '/api/v1/device/verify', { user_code: code });
                if ('refusal' in answer) return refused<State>(answer.refusal, { ...reasonsOf(answer), rejected: 'stranger', malformed: 'mistyped' });
                question = questionOf(answer.body);
                return question === null ? FAILED : ['question'];
            }),
        answer: (allow) =>
            alone(async () => {
                if (question === null) return FAILED;
                const { ticket, client, scope } = question;
                tell('sending');
                const answer = await ask('POST', '/api/v1/device/approve', { ticket, ...(allow && { client_id: client, scope }) });
                if ('refusal' in answer) return refused<State>(answer.refusal, { ...reasonsOf(answer), rejected: 'over', malformed: 'over', unreachable: 'lost' });
                return [allow ? 'allowed' : 'denied'];
            }),
    };
};

/** What the page shows: nothing but what is said, the field for a code, the question of the device, or the one whether it is still you. */
export type Seen = {
    said: Saying<State>;
    view: 'none' | 'code' | 'question' | 'proof';
    moved: boolean;
    me: Me | null;
    question: Question | null;
    /** How long ago the device asked. */
    ago: number;
    passkey: boolean;
    /** The field that is wrong. */
    wrong: 'password' | 'code' | undefined;
    going: boolean;
    /** Whether a password or a code that is typed for a confirmation stays. */
    keeps: boolean;
};
const SILENT: readonly State[] = ['ready', 'question', 'prove'];
const GOING: readonly State[] = ['sending', 'waiting', 'checking'];
const ENDED: readonly State[] = ['allowed', 'denied'];
const CALM: readonly State[] = [...GOING, ...ENDED, 'passkey'];

export const seenOf = (before: Seen | null, state: State, { me, question, proving, passkey, fields }: Shown): Seen => {
    const said = sayingOf(state, fields, CALM, SILENT);
    const view = ENDED.includes(state) || me === null ? 'none' : proving ? 'proof' : question !== null ? 'question' : 'code';
    const going = GOING.includes(state);
    return {
        said,
        view,
        moved: said.is !== 'wrong' && before !== null && before.said.state !== 'loading' && view !== before.view,
        me,
        question,
        ago: question === null ? 0 : minutes(question, Date.now() / 1000),
        passkey,
        wrong: state === 'mistyped' ? 'code' : state === 'check' ? provedBy(fields['at']) : undefined,
        going,
        keeps: going || state === 'check',
    };
};

export type Presses = Typing & { show: (state: State, shown: Shown) => void; forget: () => void };

export const allowing = ({ draw, request, asserted, go }: Browser<Seen>): Presses => {
    let seen: Seen | null = null;
    const show = (state: State, shown: Shown): void => draw((seen = seenOf(seen, state, shown)));
    return { ...typing({ request, asserted, show, go }), show, forget: () => { if (seen !== null) draw((seen = { ...seen, keeps: false })); } };
};
