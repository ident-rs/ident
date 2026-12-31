import { post } from './api.ts';
import { leaveOf, leaving } from './leaving.ts';
import type { Fields, State } from './leaving.ts';
import { called, taken } from './resume.ts';
import { byId, filled, headed, hush, say } from './say.ts';

const DONE: readonly State[] = ['leaving', 'signed-out', 'kept'];
const OVER: readonly State[] = [...DONE, 'missing', 'refused'];

export const show = (state: State, fields: Fields = {}): void => {
    if (fields['client'] !== undefined) {
        filled(byId('sign-out'), { ...fields, ...called(fields['client'], fields['name'] ?? '') });
        byId('named').hidden = fields['client'] === '';
        byId('unnamed').hidden = fields['client'] !== '';
    }
    byId('sign-out').hidden = OVER.includes(state);
    for (const id of ['stay', 'leave']) byId(id).setAttribute('aria-disabled', String(state === 'sending'));
    headed(byId(state === 'ready' ? 'sign-out' : `say-${state}`));
    if (state === 'ready') hush();
    else say(state === 'sending' || DONE.includes(state) ? 'status' : 'alert', state, fields);
    if (DONE.includes(state)) byId('main').focus();
};

const leave = leaveOf(taken(location, history));
// a new request for a tab that has the page open changes the fragment and loads nothing
addEventListener('hashchange', () => leaveOf(location.href) !== null && location.reload());

if (leave === null) show('missing');
else {
    show('ready', { client: leave.client, name: leave.name });
    const press = leaving(leave.request, { request: post, here: () => location.href, go: (to) => location.replace(to), show });
    byId('stay').addEventListener('click', () => void press(false));
    byId('leave').addEventListener('click', () => void press(true));
    // a page that the browser kept would still say that it is on its way
    addEventListener('pageshow', (event) => event.persisted && location.reload());
}
