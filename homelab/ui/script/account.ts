import { send } from './api.ts';
import { bar } from './bar.ts';
import { created, supported } from './ceremony.ts';
import { changing } from './change.ts';
import { keeping, list } from './codes.ts';
import { carrying, holding, pictured } from './key.ts';
import { asking } from './asking.ts';
import { called as appOf } from './resume.ts';
import { calledOf, CALM, clock, day, GOING, lastOf, openedBy, SILENT, usedHere, viewOf } from './own.ts';
import type { Action, Own, Shown, State } from './own.ts';
import { asserted } from './proof.ts';
import { renaming } from './rename.ts';
import { byId, copied, emptied, filled, focused, hush, only, say } from './say.ts';
import { meOf } from './tiles.ts';

const field = (id: string): HTMLInputElement => byId(id) as HTMLInputElement;
const able = supported(globalThis.PublicKeyCredential);
let pressed = '';
const ABOUT: Partial<Record<State, string>> = { breached: 'password', miscoded: 'otp', unmatched: 'own-password' };

export const show = (state: State, { own, asked, fields }: Shown): void => {
    const view = viewOf(state, { own, asked });
    const last = byId('own').dataset['view'] ?? 'none';
    byId('own').dataset['view'] = view;
    for (const part of document.querySelectorAll<HTMLElement>('[data-part]')) part.hidden = part.dataset['part'] !== view;
    if (own !== null || state === 'signed-out' || state === 'left') bar(own, '/account');
    if (own !== null && view === 'account') account(own);
    if (state === 'named') saved();
    if (state === 'added') field('label').value = '';
    if (asked !== null && view === 'ask') ask(asked, own, state === 'ask');
    if (!GOING.includes(state) && state !== 'check') emptied();
    if (state === 'key') holding(fields);
    else if (view !== 'key') holding({});
    if (state === 'device') handing(fields['link'] ?? '');
    else if (view !== 'device') handing('');
    if (state === 'codes') list(fields['codes'] ?? '', own?.username ?? '');
    for (const button of document.querySelectorAll('#own button')) button.setAttribute('aria-disabled', String(GOING.includes(state)));
    const wrong = state === 'check' ? (fields['at'] ?? (view === 'ask' ? 'to' : 'label')) : ABOUT[state];
    for (const id of ['name', 'label', 'to', 'password', 'otp', 'own-password', 'own-code']) field(id).setAttribute('aria-invalid', String(id === wrong));
    byId('own').classList.toggle('broken', state === 'check');
    const silent = SILENT.includes(state);
    if (silent) hush();
    else say(CALM.includes(state) ? 'status' : 'alert', state, fields);
    if (wrong !== undefined) field(wrong).focus();
    else if (state === 'named') byId('rename').focus();
    else if (state === 'ready' && last !== 'none' && pressed !== '' && focused(document.querySelector(pressed))) pressed = '';
    else if (state === 'prove' || (view !== last && last !== 'none' && (silent || CALM.includes(state)))) document.querySelector<HTMLElement>(`[data-part="${view}"] h2`)?.focus();
    if (state !== 'left') question(view === 'ask' || view === 'key' || view === 'device');
};

// whoever sees the link can use it, so it is in the page only while its part shows
const handing = (link: string): void => {
    const address = link === '' ? '' : new URL(link, location.href).href;
    byId('link').textContent = address;
    pictured('link-qr', address);
};

const { called, saved } = renaming((name) => void presses.open({ does: 'name', name }));
const presses = changing({ request: send, created, asserted, able, met: (body) => bar(meOf(body), '/account'), show, go: (to) => location.replace(to) });

const question = asking(() => presses.no());

const open = (action: Action): void => {
    pressed = 'id' in action ? `[data-does="${action.does}"][data-id="${action.id}"]` : `#${{ add: 'label', pair: 'password' }[action.does as string] ?? action.does}`;
    void presses.open(action);
};

const entry = (template: string, values: Readonly<Record<string, string>>, ...actions: Action[]): DocumentFragment => {
    const copy = copied(template, values);
    for (const action of actions) {
        const button = copy.querySelector<HTMLElement>(`[data-does="${action.does}"]`);
        if (button === null) continue;
        if ('id' in action) button.dataset['id'] = action.id;
        button.addEventListener('click', () => open(action));
    }
    return copy;
};

const account = (own: Own): void => {
    filled(byId('who'), { name: own.name, username: own.username, email: own.email, until: own.end === null ? '' : day(own.end - 1) });
    byId('until').hidden = own.end === null;
    called(own.name, own.id);
    filled(byId('left'), { count: String(own.codes_left), made: own.codes_made === null ? '' : `${day(own.codes_made)}, ${clock(own.codes_made)}` });
    byId('made').hidden = own.codes_made === null;
    const names = calledOf(own.passkeys);
    byId('passkeys').replaceChildren(
        ...own.passkeys.map(({ id, label: bare, added }) => {
            const { name: label, twin } = names.get(id) ?? { name: bare, twin: false };
            const last = twin ? lastOf(own, id) : undefined;
            const copy = entry('passkey', { label, added: twin ? `${day(added)}, ${clock(added)}` : day(added), seen: last ? day(last.last_seen) : '', browser: last?.browser ?? '' }, { does: 'rename', id, label, to: '' }, { does: 'remove', id, label });
            only(copy, 'where', usedHere(own, id) ? 'here' : 'there');
            only(copy, 'last', last ? 'known' : 'none');
            return copy;
        }),
    );
    byId('sessions').replaceChildren(
        ...own.sessions.map((one) => {
            const { id, created: made, last_seen, browser, passkey, current } = one;
            const label = names.get(passkey)?.name ?? '';
            const copy = entry('session', { browser, label, created: day(made), seen: day(last_seen) }, { does: 'end', id, label: browser, since: day(made) });
            only(copy, 'where', current ? 'here' : 'there');
            only(copy, 'by', openedBy(one, own.passkeys));
            return copy;
        }),
    );
    byId('consents').replaceChildren(
        ...own.consents.map(({ id, client_id, client_name, resource, expires }) => {
            const name = appOf(client_id, client_name);
            const copy = entry('consent', { ...name, resource, expires: day(expires) }, { does: 'revoke', id, ...name });
            for (const at of copy.querySelectorAll<HTMLElement>('[data-at]')) at.hidden = resource === '';
            return copy;
        }),
    );
    byId('allowed').hidden = own.consents.length === 0;
    byId('pair').hidden = !own.pair;
    only(byId('set-pair'), 'pair', own.pair ? 'set' : 'none');
    byId('passwords').toggleAttribute('data-password', !own.pair);
    byId('others').hidden = own.sessions.length < 2;
};

const ask = ({ action, proof }: NonNullable<Shown['asked']>, own: Own | null, fresh: boolean): void => {
    byId('question').replaceChildren(copied(`ask-${action.does}`, { label: 'label' in action ? action.label : '', client: 'client' in action ? action.client : '', beside: 'beside' in action && action.beside !== '' ? ` ${action.beside}` : '', since: 'since' in action ? action.since : '' }));
    only(byId('question'), 'where', action.does === 'remove' && usedHere(own, action.id) ? 'here' : 'there');
    byId('renaming').hidden = action.does !== 'rename';
    if (fresh && action.does === 'rename') field('to').value = own?.passkeys.find(({ id }) => id === action.id)?.label ?? action.label;
    byId('prove').hidden = !proof || !able || own?.passkeys.length === 0;
    byId('prove-pair').hidden = !proof || own?.pair !== true;
    byId('yes').hidden = proof;
    byId('yes').textContent = byId('question').querySelector<HTMLElement>('h2')?.dataset['act'] ?? '';
    for (const id of ['yes', 'prove', 'use-pair']) byId(id).classList.toggle('away', byId('question').querySelector('.away') !== null);
};

byId('add').addEventListener('submit', (event) => {
    event.preventDefault();
    open({ does: 'add', label: field('label').value });
});
byId('ask').addEventListener('submit', (event) => {
    event.preventDefault();
    void presses.yes(field('to').value);
});
byId('set-pair').addEventListener('submit', (event) => {
    event.preventDefault();
    open({ does: 'pair', password: field('password').value });
});
byId('confirming').addEventListener('submit', (event) => {
    event.preventDefault();
    void presses.confirm(field('otp').value);
});
byId('prove-pair').addEventListener('submit', (event) => {
    event.preventDefault();
    void presses.prove(field('own-password').value, field('own-code').value);
});
for (const id of ['no', 'no-key']) byId(id).addEventListener('click', () => presses.no());
byId('again').addEventListener('click', () => void presses.load());
for (const does of ['device', 'unpair', 'codes', 'others', 'all'] as const) byId(does).addEventListener('click', () => open({ does }));
carrying((state) => show(state, { own: null, asked: null, fields: {} }));
keeping((state) => show(state, { own: null, asked: null, fields: {} }), () => void presses.load());
byId('copy-link').addEventListener('click', () => {
    const said = (state: State) => () => show(state, { own: null, asked: null, fields: {} });
    void navigator.clipboard.writeText(byId('link').textContent ?? '').then(said('link-copied'), said('link-uncopied'));
});
byId('handed').addEventListener('click', () => void presses.load());
addEventListener('pagehide', () => handing(''));
// a page that the browser kept may be of a session that is over
addEventListener('pageshow', (event) => event.persisted && location.reload());
bar(null, '/account');
void presses.load();
