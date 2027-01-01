import { referred, refused, unclear } from './answer.ts';
import type { Answer } from './api.ts';
import { completed, enrol } from './ceremony.ts';
import { isLine } from './names.ts';
import { linkOf, ownOf, requestOf, TOLD } from './own.ts';
import type { Action, Fields, Own, Shown, State } from './own.ts';
import { confirmed, isPassword, offered } from './offer.ts';
import { codeOf, lacking, matched, pairOf, proven } from './proof.ts';
import type { Pair } from './proof.ts';

export type Ports = {
    request: (method: string, path: string, body: unknown, account: string) => Promise<Answer>;
    created: (options: unknown) => Promise<unknown>;
    asserted: (options: unknown) => Promise<unknown>;
    able: boolean;
    met: (account: unknown) => void;
    show: (state: State, shown: Shown) => void;
    go: (to: string) => void;
};

export type Presses = {
    load: () => Promise<void>;
    open: (action: Action) => Promise<void>;
    yes: (to: string) => Promise<void>;
    /** With the passkey, unless the password and a code are typed. */
    prove: (typed?: { password: string; code: string }) => Promise<void>;
    confirm: (code: string) => Promise<void>;
    no: () => void;
};

type End = [State, (Fields | undefined)?];

const ACCOUNT = '/api/v1/account';
const FAILED: End = ['failed'];

/** If the host wants a fresh login it did nothing, and the action is sent once more after it. A second such answer is a fault. */
export const changing = ({ request: send, created, asserted, able, met, show, go }: Ports): Presses => {
    let own: Own | null = null;
    let asked: Shown['asked'] = null;
    let working = false;
    // the account whose recovery codes may have been made and not seen
    let lost = '';
    // another account may have signed in here since this one was read
    const request = (method: string, path: string, body?: unknown): Promise<Answer> => send(method, path, body, own?.id ?? '');
    const post = (path: string, body: unknown): Promise<Answer> => request('POST', path, body);
    const tell = (state: State, fields: Fields = {}): void => show(state, { own, asked, fields });

    const calm = (): State => (own !== null && own.id === lost && own.codes_left > 0 ? 'codes-lost' : 'ready');
    const read = async (): Promise<End> => {
        const before = own?.id;
        const first = async (): Promise<Answer> => {
            const answer = await request('GET', ACCOUNT);
            if (before === undefined && 'body' in answer) met(answer.body);
            return answer;
        };
        const answers = await Promise.all([first(), ...['/sessions', '/consents'].map((part) => request('GET', `${ACCOUNT}${part}`))]);
        own = null;
        for (const answer of answers) if ('refusal' in answer) return refused<State>(answer.refusal, { anonymous: 'signed-out' });
        own = ownOf(answers.map((answer) => ('body' in answer ? answer.body : null)));
        if (own === null) return FAILED;
        if (before === undefined || before === own.id) return [calm()];
        own = null;
        return ['signed-out'];
    };

    const after = async (...end: End): Promise<End> => {
        const first = end[0] === 'unreachable' && own?.codes_left === 0;
        if (first) lost = own?.id ?? '';
        const [now] = await read();
        return now === 'signed-out' ? [now] : first && now === 'codes-lost' ? [now, end[1]] : end;
    };

    // no route ends them all and keeps this one
    const others = async (): Promise<End> => {
        let left = 0;
        let reference = {};
        const rest = (own?.sessions ?? []).filter(({ current }) => !current);
        for (const [at, { id }] of rest.entries()) {
            const answer = await request('DELETE', `${ACCOUNT}/sessions/${id}`);
            if (!('refusal' in answer) || answer.refusal.reason === 'missing') continue;
            if (answer.refusal.reason === 'anonymous') return ['signed-out'];
            reference = referred(answer.refusal);
            if (answer.refusal.reason === 'unreachable') return ['some', { count: String(left + rest.length - at), ...reference }];
            left++;
        }
        return left === 0 ? ['ended'] : ['some', { count: String(left), ...reference }];
    };

    const perform = async (action: Action): Promise<End> => {
        if (action.does === 'others') return others();
        if (action.does === 'add' || action.does === 'pair') {
            const opened = await post('/api/v1/enrol', {});
            if ('refusal' in opened) return refused(opened.refusal, TOLD);
            if (action.does === 'pair') {
                const [state, fields] = await offered(post, action.password);
                return [state === 'ended' ? 'over' : state, fields];
            }
            const [state, fields] = await enrol({ request: post, credentials: created, show: tell }, action.label, { full: 'full' as const });
            return [state === 'done' ? 'added' : state === 'ended' ? 'over' : state === 'lost' ? 'unreachable' : state, fields];
        }
        if (action.does === 'codes') {
            const answer = await post(`${ACCOUNT}/codes`, {});
            if ('refusal' in answer && !unclear(answer.refusal)) return refused(answer.refusal, TOLD);
            const [state, fields] = completed(answer);
            if (state === 'codes') return [state, fields];
            lost = own?.id ?? '';
            return ['codes-lost', fields];
        }
        if (action.does === 'device') {
            const answer = await post(`${ACCOUNT}/link`, {});
            if ('refusal' in answer) return refused(answer.refusal, TOLD);
            const link = linkOf(answer.body);
            return link === null ? FAILED : ['device', { link }];
        }
        if (action.does === 'confirm') return FAILED;
        const [method, path, done, body] = requestOf(action);
        const answer = await request(method, `${ACCOUNT}${path}`, body);
        return 'refusal' in answer ? refused(answer.refusal, TOLD) : [done];
    };

    const run = async (action: Action, proof: boolean | Pair): Promise<End> => {
        asked = { action, proof: proof !== false };
        if (proof) {
            const over = { anonymous: 'signed-out' as const };
            const stopped = proof === true
                ? await proven('/api/v1/step-up/passkey', { request: post, credentials: asserted, show: tell }, over)
                : await matched('/api/v1/step-up/pair', proof, { request: post, show: tell }, over);
            if (stopped !== null) return stopped[0] === 'gone' ? FAILED : [stopped[0], stopped[1]];
        }
        tell('working');
        const [state, fields] = await perform(action).catch(() => FAILED);
        if (state === 'prove' && !proof && action.does !== 'name') {
            const can = able || own?.pair === true;
            asked = can ? { action, proof: true } : null;
            return [can ? 'prove' : 'unsupported'];
        }
        asked = state === 'key' ? { action: { does: 'confirm' }, proof: false } : null;
        if (state === 'key' || state === 'left' || state === 'codes' || state === 'device' || state === 'signed-out') return [state, fields];
        const was = own;
        const end = await after(state === 'prove' ? 'failed' : state, fields);
        if (action.does !== 'rename' || end[0] === 'renamed' || end[0] === 'signed-out') return end;
        // the name that was typed stays in its question until the passkey has it, also where the account cannot be read
        own ??= was;
        if (own?.passkeys.some(({ id, label }) => id === action.id && label !== action.to)) asked = { action, proof: false };
        return end;
    };

    const alone = async (work: () => Promise<End>): Promise<void> => {
        if (working) return;
        working = true;
        const [state, fields] = await work().catch(() => FAILED);
        working = state === 'left';
        if (state === 'signed-out') [own, asked] = [null, null];
        if (state === 'codes') lost = '';
        tell(state, fields);
        if (state === 'left') go('/login?out');
    };

    return {
        load: () =>
            alone(async () => {
                asked = null;
                tell('loading');
                const end = await read();
                if (end[0] === 'signed-out') go('/login');
                return end;
            }),
        open: (action) =>
            alone(async () => {
                if (action.does === 'pair') return isPassword(action.password) ? run(action, false) : ['check', { at: 'password' }];
                if (action.does === 'name') {
                    const name = action.name.trim();
                    return isLine(name) ? run({ ...action, name }, false) : ['check', { at: 'name' }];
                }
                if (action.does === 'device') return run(action, false);
                if (action.does !== 'add') {
                    asked = { action, proof: false };
                    return ['ask'];
                }
                const label = action.label.trim();
                if (!isLine(label)) return ['check'];
                return able ? run({ ...action, label }, false) : ['unsupported'];
            }),
        yes: (typed) =>
            alone(async () => {
                if (asked === null) return FAILED;
                const { action } = asked;
                if (action.does !== 'rename') return run(action, false);
                const to = typed.trim();
                return isLine(to) ? run({ ...action, to }, false) : ['check'];
            }),
        prove: (typed) =>
            alone(async () => {
                if (own === null || !asked?.proof) return FAILED;
                if (typed === undefined) return run(asked.action, true);
                const pair = pairOf({ identifier: own.username, ...typed });
                const [wrong] = lacking(pair);
                return wrong === undefined ? run(asked.action, pair) : ['check', { at: `own-${wrong}` }];
            }),
        confirm: (typed) =>
            alone(async () => {
                if (asked?.action.does !== 'confirm') return FAILED;
                const code = codeOf(typed);
                if (code === '') return ['check', { at: 'otp' }];
                tell('checking');
                const [state, fields] = await confirmed(post, code);
                if (state !== 'done' && state !== 'codes' && state !== 'ended' && state !== 'lost') return [state, fields];
                asked = null;
                if (state === 'codes') return [state, fields];
                return after(state === 'done' ? 'paired' : state === 'ended' ? 'over' : 'unreachable');
            }),
        no: () => {
            if (working) return;
            asked = null;
            tell(calm());
        },
    };
};
