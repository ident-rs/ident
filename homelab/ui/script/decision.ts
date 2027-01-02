import { member, posting, refused } from './answer.ts';
import type { Refusal } from './api.ts';
import { text } from './own.ts';
import { called, isName, spend, taken } from './resume.ts';
import type { ResumePorts } from './resume.ts';
import { sayingOf } from './saying.ts';
import type { Browser, Fields, Saying } from './saying.ts';

export type State = 'loading' | 'ready' | 'closed' | 'sending' | 'sent' | 'missing' | 'gone' | 'signed-out' | 'busy' | 'limited' | 'unreachable' | 'failed';

/** Without `scope` it asks nothing, since it is not open to this account. */
export type Question = { ticket: string; client: string; name: string; alike: '' | 'yes'; scope: string; resource: string; remember: '' | 'no' };

export type Decision = { allow: boolean; remember: boolean };

const WHOLE = /^#ticket=([A-Za-z0-9_-]{43})$/;
const DESCRIBED = ['openid', 'profile', 'email', 'groups', 'other', 'offline_access'];

export const ticketOf = (address: string): string | null => WHOLE.exec(new URL(address).hash)?.[1] ?? null;

export const questionOf = (ticket: string, body: unknown): Question | null => {
    try {
        if (typeof body !== 'object' || body === null) return null;
        const client = text(body, 'client_id');
        const hasName = Object.hasOwn(body, 'client_name');
        const hasScope = Object.hasOwn(body, 'scope');
        const hasResource = Object.hasOwn(body, 'resource');
        const name = hasName ? text(body, 'client_name') : '';
        const scope = hasScope ? text(body, 'scope') : '';
        const resource = hasResource ? text(body, 'resource') : '';
        const alike = member(body, 'alike') === true ? 'yes' : '';
        const remember = member(body, 'remember') === true ? '' : 'no';
        const whole = /^[!-~]+$/.test(client) && (!hasName || isName(name)) && (!hasScope || /^[!-~]+(?: [!-~]+)*$/.test(scope)) && (!hasResource || (hasScope && /^[!-~]+$/.test(resource)));
        return whole ? { ticket, client, name, alike, scope, resource, remember } : null;
    } catch {
        return null;
    }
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
    const ticket = ticketOf(taken(location, history));
    let seen: Seen | null = ticket === null ? null : { ...seenOf(null, 'loading'), other: `/login#ticket=${ticket}` };
    const show = (state: State, fields?: Fields): void => draw((seen = seenOf(seen, state, fields)));
    const post = posting(request);
    let press: ((decision: Decision) => Promise<void>) | null = null;
    return {
        show,
        load: async () => {
            if (ticket === null) return show('missing');
            show('loading');
            const asked = await post('/api/v1/consent/question', { ticket });
            if ('refusal' in asked) return show(...refused<State>(asked.refusal, { rejected: 'gone', gone: 'gone', anonymous: 'signed-out' }));
            const question = questionOf(ticket, asked.body);
            if (question === null) return show('failed');
            press = deciding(question, { request: post, here: () => location.href, go: lead, show });
            const answer = await request('GET', '/api/v1/account');
            const username = 'body' in answer ? member(answer.body, 'username') : undefined;
            const { ticket: _, ...fields } = question;
            show(fields.scope === '' ? 'closed' : 'ready', { ...fields, username: typeof username === 'string' ? username : '' });
        },
        // a new question for a tab that has the page open changes the fragment and loads nothing
        open: (address) => { if (ticketOf(address) !== null) location.reload(); },
        press: (decision) => void press?.(decision),
    };
};
