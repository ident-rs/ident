import { send } from './api.ts';
import { proving, ways } from './confirm.ts';
import { described } from './decision.ts';
import { asserted } from './proof.ts';
import { called } from './resume.ts';
import { all, byId, copied, emptied, filled, focused, hush, only, say } from './say.ts';
import { minutes, typing } from './user-code.ts';
import type { Question, Shown, State } from './user-code.ts';

const SILENT: readonly State[] = ['ready', 'question', 'prove'];
const GOING: readonly State[] = ['sending', 'waiting', 'checking'];
const CALM: readonly State[] = [...GOING, 'loading', 'allowed', 'denied'];
const ENDED: readonly State[] = ['allowed', 'denied'];
const code = byId('code') as HTMLInputElement;
let last = '';

const ask = (question: Question, username: string): void => {
    const ago = minutes(question, Date.now() / 1000);
    filled(byId('question'), { username, ...called(question.client, question.name), resource: question.resource, minutes: String(ago) });
    only(byId('question'), 'ago', ago === 0 ? 'now' : ago === 1 ? 'one' : 'more');
    byId('scopes').replaceChildren(...described(question.scope).map(({ name, scope }) => copied(`scope-${name}`, { scope })));
    byId('resource').hidden = question.resource === '';
};

export const show = (state: State, { me, question, proving, fields }: Shown): void => {
    const view = ENDED.includes(state) || me === null ? 'none' : proving ? 'proof' : question !== null ? 'question' : 'code';
    if (question !== null) {
        ask(question, me?.username ?? '');
        code.value = '';
    }
    for (const part of all('[data-view]')) part.hidden = part.dataset['view'] !== view;
    byId('not-you').hidden = state !== 'allowed';
    ways(me);
    if (!GOING.includes(state) && state !== 'check') emptied();
    for (const button of all('main button')) button.setAttribute('aria-disabled', String(GOING.includes(state)));
    code.ariaInvalid = String(state === 'mistyped');
    for (const id of ['own-password', 'own-code']) byId(id).ariaInvalid = String(fields['at'] === id);
    if (SILENT.includes(state)) hush();
    else say(CALM.includes(state) ? 'status' : 'alert', state, { ...fields, username: me?.username ?? '' });
    if (state === 'mistyped') code.focus();
    else if (state === 'check') byId(fields['at'] ?? 'alert').focus();
    else if (view !== last && last !== '' && (SILENT.includes(state) || CALM.includes(state))) focused(byId(view === 'proof' ? 'proof-heading' : 'main'));
    if (state !== 'loading') last = view;
};

const presses = typing({ request: send, asserted, show, go: (to) => location.replace(to) });
byId('typing').addEventListener('submit', (event) => {
    event.preventDefault();
    void presses.type(code.value);
});
byId('deny').addEventListener('click', () => void presses.answer(false));
byId('allow').addEventListener('click', () => void presses.answer(true));
proving(presses);
void presses.load();
// a page that the browser kept may be of somebody else by now
addEventListener('pageshow', (event) => event.persisted && location.reload());
