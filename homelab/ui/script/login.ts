import { post, send } from './api.ts';
import { passwords, standing } from './ceremony.ts';
import { neverKept } from './kept.ts';
import { asserted } from './proof.ts';
import { taken } from './resume.ts';
import { byId, emptied, filled, hush, only, say } from './say.ts';
import { askedBy, signIn, supported, ticketOf } from './sign-in.ts';
import type { Fields, State } from './sign-in.ts';

const FIELDS = ['identifier', 'password', 'code'] as const;
const field = (id: string): HTMLInputElement => byId(id) as HTMLInputElement;
const GOING: readonly State[] = ['waiting', 'checking', 'signed-in'];
const CALM: readonly State[] = [...GOING, 'out', 'new', 'device', 'passkey'];

const told = ({ client, passkey }: Fields): void => {
    if (client) {
        filled(byId('login'), { client });
        only(byId('login'), 'named', 'yes');
    }
    if (!passkey) return;
    const pair = byId('by-password');
    const within = pair.contains(document.activeElement);
    for (const one of ['only', 'none-yet']) byId(one).hidden = false;
    pair.hidden = true;
    byId('start').setAttribute('aria-describedby', 'only');
    if (within) byId('start').focus();
};

export const show = (state: State, fields: Fields = {}): void => {
    const going = GOING.includes(state);
    told(state === 'passkey' ? { ...fields, passkey: 'yes' } : fields);
    if (state === 'password-only' || state === 'unsupported') byId('by-passkey').hidden = true;
    if (state === 'password-only') (byId('by-password') as HTMLDetailsElement).open = true;
    for (const id of ['start', 'enter']) byId(id).setAttribute('aria-disabled', String(going));
    // what was typed stays whichever of it was wrong, but for the code, which works once
    if (state === 'unmatched') field('code').value = '';
    else if ((!going && state !== 'check') || state === 'signed-in') emptied();
    if (state === 'ready') hush();
    else say(CALM.includes(state) ? 'status' : 'alert', state, fields);
    if (state === 'passkey') byId('start').focus();
};

const ticket = ticketOf(taken(location, history));
// a new ticket for a tab that has the page open changes the fragment and loads nothing
addEventListener('hashchange', () => ticketOf(location.href) !== null && location.reload());

const mark = (wrong: readonly string[]): void => {
    for (const id of FIELDS) field(id).setAttribute('aria-invalid', String(wrong.includes(id)));
};
const { search } = location;
const way = standing(supported(globalThis.PublicKeyCredential), passwords(), navigator);
const strict = (): void => {
    told({ passkey: 'yes' });
    if (way === 'password-only') show('unsupported');
};
// one word and never an address, so nobody can be led elsewhere
const home = search === '?device' ? '/device' : '/';
const press = signIn({ request: post, credentials: asserted, ticket, home, here: () => location.href, go: (to) => location.assign(to), mark, show: (state, fields) => (state === 'passkey' && way === 'password-only' ? strict() : show(state, fields)) });
show(way);
if (search === '?out') show('out');
else if (way === 'ready' && (search === '?new' || home === '/device')) show(home === '/device' ? 'device' : 'new');
if (search !== '' && home === '/') history.replaceState(history.state, '', location.pathname);
if (ticket === null && (search === '' || home === '/device')) void send('GET', '/api/v1/account').then((answer) => 'body' in answer && location.replace(home));
if (ticket !== null)
    void post('/api/v1/login/application', { ticket }).then((answer) => {
        const fields = askedBy(answer);
        told({ client: fields['client'] ?? '' });
        if (fields['passkey']) strict();
    });
byId('start').addEventListener('click', () => void press());
byId('pair').addEventListener('submit', (event) => {
    event.preventDefault();
    void press({ identifier: field('identifier').value, password: field('password').value, code: field('code').value }).then((tried) => {
        FIELDS.map(field).find((input) => (tried ? input.value === '' : input.ariaInvalid === 'true'))?.focus();
    });
});
addEventListener('pagehide', emptied);
neverKept();
