import { refused } from './api.ts';
import type { Refusal } from './api.ts';
import { decoded, isName, spend } from './resume.ts';
import type { ResumePorts } from './resume.ts';

export type State = 'loading' | 'ready' | 'closed' | 'sending' | 'sent' | 'missing' | 'gone' | 'signed-out' | 'busy' | 'limited' | 'unreachable' | 'failed';

export type Fields = Readonly<Record<string, string>>;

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
