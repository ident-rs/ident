import { member, post, send } from './api.ts';
import { deciding, described, questionOf } from './decision.ts';
import type { Fields, State } from './decision.ts';
import { called, taken } from './resume.ts';
import { all, byId, copied, filled, headed, hush, say } from './say.ts';

const SILENT: readonly State[] = ['ready', 'closed'];
const GOING: readonly State[] = ['sending', 'sent'];
const CALM: readonly State[] = [...GOING, 'loading'];
const OVER: readonly State[] = ['loading', 'missing', 'gone', 'signed-out'];

let part = byId('consent');

export const show = (state: State, fields: Fields = {}): void => {
    if (fields['client'] !== undefined) {
        part = byId(fields['scope'] ? 'consent' : 'closed');
        headed(part);
        const { client, beside } = called(fields['client'], fields['name'] ?? '');
        filled(part, { ...fields, client, beside: fields['alike'] === 'yes' ? beside : '' });
        for (const who of all('[data-who]')) who.hidden = !fields['username'];
        byId('scopes').replaceChildren(...described(fields['scope'] ?? '').map(({ name, scope }) => copied(`scope-${name}`, { scope })));
        byId('resource').hidden = !fields['resource'];
        byId('remembering').hidden = fields['remember'] === 'no';
    }
    const going = GOING.includes(state);
    part.hidden = OVER.includes(state);
    for (const id of ['back', 'deny', 'allow']) byId(id).setAttribute('aria-disabled', String(going));
    if (SILENT.includes(state)) hush();
    else say(CALM.includes(state) ? 'status' : 'alert', state, fields);
};

const question = questionOf(taken(location, history));
// a new question for a tab that has the page open changes the fragment and loads nothing
addEventListener('hashchange', () => questionOf(location.href) !== null && location.reload());

if (question === null) show('missing');
else {
    const { ticket, ...asked } = question;
    show('loading', asked);
    for (const other of all('[data-other]')) other.setAttribute('href', `/login#ticket=${ticket}`);
    void send('GET', '/api/v1/account').then((answer) => {
        const username = 'body' in answer ? member(answer.body, 'username') : undefined;
        show(asked.scope === '' ? 'closed' : 'ready', { ...asked, username: typeof username === 'string' ? username : '' });
    });
    const press = deciding(question, { request: post, here: () => location.href, go: (to) => location.assign(to), show });
    const remember = byId('remember') as HTMLInputElement;
    for (const id of ['back', 'deny']) byId(id).addEventListener('click', () => void press({ allow: false, remember: false }));
    byId('allow').addEventListener('click', () => void press({ allow: true, remember: remember.checked }));
    // a page that the browser kept would still say that it is on its way
    addEventListener('pageshow', (event) => event.persisted && location.reload());
}
