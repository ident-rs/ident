import { member, posting, refused } from './answer.ts';
import type { Refusal } from './api.ts';
import { called, decoded, isName, spend, taken } from './resume.ts';
import type { ResumePorts } from './resume.ts';
import { sayingOf } from './saying.ts';
import type { Browser, Fields, Saying } from './saying.ts';

export type State = 'loading' | 'ready' | 'closed' | 'sending' | 'sent' | 'missing' | 'gone' | 'signed-out' | 'busy' | 'limited' | 'unreachable' | 'failed';

/** Without `scope` it asks nothing, since it is not open to this account. */
export type Question = { ticket: string; client: string; name: string; alike: '' | 'yes'; scope: string; resource: string; remember: '' | 'no' };

export type Decision = { allow: boolean; remember: boolean };

const WHOLE = /^#ticket=([A-Za-z0-9_-]{43})&client_id=([A-Za-z0-9._~%-]+)(?:&client_name=([A-Za-z0-9._~%-]+)(&alike=yes)?)?(?:&scope=([A-Za-z0-9._~%-]+)(?:&resource=([A-Za-z0-9._~%-]+))?(&remember=no)?)?$/;
const DESCRIBED = ['openid', 'profile', 'email', 'groups', 'other', 'offline_access'];

export const questionOf = (address: string): Question | null => {
    const [, ticket = '', client_id = '', client_name, twin, ...values] = WHOLE.exec(new URL(address).hash) ?? [];
    const remember = values.pop() === undefined ? '' : 'no';
    const alike = twin === undefined ? '' : 'yes';
    const [client = '', name = '', scope = '', resource = ''] = [client_id, client_name, ...values].map((value) => value && decoded(value));
    const whole = /^[!-~]+$/.test(client) && (values[0] === undefined || /^[!-~]+(?: [!-~]+)*$/.test(scope)) && (client_name === undefined || isName(name)) && (values[1] === undefined || /^[!-~]+$/.test(resource));
    return whole ? { ticket, client, name, alike, scope, resource, remember } : null;
};

export const described = (scope: string): { name: string; scope: string }[] =>
    scope
        .split(' ')
        .map((one) => ({ name: DESCRIBED.includes(one) ? one : 'other', scope: one }))
        .sort((one, other) => DESCRIBED.indexOf(one.name) - DESCRIBED.indexOf(other.name));

export const bodyOf = ({ ticket, scope }: Question, { allow, remember }: Decision): { ticket: string; scope?: string; remember?: true } =>
    allow ? { ticket, scope, ...(remember && { remember }) } : { ticket };

export const deciding = (question: Question, { show, ...ports }: ResumePorts & { show: (state: State, fields?: Fields) => void }): ((decision: Decision) => Promise<void>) => {
    let working = false;
    return async (decision) => {
        if (working) return;
        working = true;
        show('sending');
        const refusal = await spend('/api/v1/consent', bodyOf(question, decision), ports).catch((): Refusal => ({ reason: 'failed', seconds: '' }));
        if (refusal === null) return show('sent');
        working = false;
        show(...refused<State>(refusal, { rejected: 'gone', gone: 'gone', anonymous: 'signed-out' }));
    };
};

/** What the page shows of the question. `who` is empty as long as it is not known who is signed in. */
export type Asked = { who: string; client: string; beside: string; scope: string; resource: string; remember: boolean };
export type Seen = { said: Saying<State>; asked: Asked | null; over: boolean; going: boolean; other: string };
const SILENT: readonly State[] = ['ready', 'closed'];
const GOING: readonly State[] = ['sending', 'sent'];
const OVER: readonly State[] = ['loading', 'missing', 'gone', 'signed-out'];

export const seenOf = (before: Seen | null, state: State, fields: Fields = {}): Seen => {
    const { username: who = '', client = '', name = '', alike, scope = '', resource = '', remember } = fields;
    const named = called(client, name);
    return {
        said: sayingOf(state, fields, GOING, SILENT),
        asked: client === '' ? (before?.asked ?? null) : { who, client: named.client, beside: alike === 'yes' ? named.beside : '', scope, resource, remember: remember !== 'no' },
        over: OVER.includes(state),
        going: GOING.includes(state),
        other: before?.other ?? '/login',
    };
};
/** The heading and the title, which say that there is nothing to allow. */
export const headingOf = ({ asked }: Seen): string | undefined => (asked !== null && asked.scope === '' ? 'Not open to this account' : undefined);

export type Presses = { load: () => Promise<void>; open: (address: string) => void; show: (state: State, fields?: Fields) => void; press: (decision: Decision) => void };

export const consenting = ({ draw, request, lead }: Browser<Seen>): Presses => {
    const question = questionOf(taken(location, history));
    let seen: Seen | null = question === null ? null : { ...seenOf(null, 'loading'), other: `/login#ticket=${question.ticket}` };
    const show = (state: State, fields?: Fields): void => draw((seen = seenOf(seen, state, fields)));
    const press = question === null ? null : deciding(question, { request: posting(request), here: () => location.href, go: lead, show });
    return {
        show,
        load: async () => {
            if (question === null) return show('missing');
            const { ticket: _, ...asked } = question;
            show('loading', asked);
            const answer = await request('GET', '/api/v1/account');
            const username = 'body' in answer ? member(answer.body, 'username') : undefined;
            show(asked.scope === '' ? 'closed' : 'ready', { ...asked, username: typeof username === 'string' ? username : '' });
        },
        // a new question for a tab that has the page open changes the fragment and loads nothing
        open: (address) => { if (questionOf(address) !== null) location.reload(); },
        press: (decision) => void press?.(decision),
    };
};
