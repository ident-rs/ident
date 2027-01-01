import type { Row as Applied } from '../script/entry.ts';
import { linesOf } from '../script/invitees.ts';
import type { Did } from '../script/many.ts';
import type { Message } from '../script/messages.ts';
import type { Me, Person, Row } from '../script/people.ts';
import type { Asks, Many, Shown } from '../script/peopled.ts';
import { differences, draftIn, marked, NONE, WORDS } from '../script/peopled.ts';
import type { Said } from '../script/told.ts';
import { limited, TOLD, UNCONFIRMED } from '../script/told.ts';

const HOUR = 3600;
const START = 1_790_000_000;
const NOW = Math.floor(Date.now() / 1000);

export const people: Person[] = (
    [
        ['ada', 'Ada Lovelace', 'active', ['household', 'finance'], true],
        ['grace', 'Grace Hopper', 'active', ['household'], false],
        ['alan', 'Alan Turing', 'pending', ['guests'], false],
        ['mary', 'Mary Somerville', 'disabled', ['guests'], false],
        ['emmy', 'Emmy Noether', 'active', [], false],
    ] as const
).map(([username, name, standing, groups, admin], i) => ({
    id: `id-${username}`,
    username,
    email: `${username}@id.example`,
    proof: i === 0 ? 'vouched' : username === 'grace' ? 'none' : 'mailed',
    name,
    admin,
    standing,
    held: false,
    end: username === 'alan' ? START + 3650 * 24 * HOUR : null,
    groups: [...groups],
    passkey: standing !== 'pending',
    pair: i === 1,
    codes: standing !== 'pending',
    seen: username === 'ada' ? NOW - 600 : username === 'grace' ? START : null,
    invited: username === 'alan' ? START + 7 * 24 * HOUR : null,
    ways: {
        locked: null,
        passkeys: standing === 'pending' ? [] : [{ id: `key-${username}`, label: 'Phone', added: START + i * HOUR }, { id: `two-${username}`, label: 'Key in the drawer', added: START + i * 9 * HOUR }],
        codes_left: standing === 'pending' ? 0 : 8,
    },
}));

export const me: Me = { id: 'id-ada', name: 'Ada Lovelace', username: 'ada', admin: true, passkey: true, pair: true };

const application = (client_name: string, enters: Applied['enters'], groups: string[], fault = ''): Applied => ({
    id: client_name,
    declared: client_name === 'Wiki',
    enters,
    fault,
    application: {
        client_id: client_name.toLowerCase(),
        client_name,
        redirect_uris: ['https://app.example/callback'],
        post_logout_redirect_uris: [],
        token_endpoint_auth_method: 'client_secret_basic',
        id_token_signed_response_alg: 'RS256',
        pkce_optional: false,
        preauthorized: false,
        refresh: false,
        groups,
        backchannel_logout_session_required: false,
        device_grant: false,
        passkey_only: false,
    },
});
export const applications: Applied[] = [
    application('Wiki', 'groups', ['household']),
    application('Photos', 'groups', ['household', 'photos']),
    application('Recipes', 'groups', ['guests', 'household']),
    application('Accounts', 'groups', ['finance']),
    application('Chat', 'nobody', []),
    application('Notes', 'groups', ['household'], 'No key signs in this algorithm yet.'),
    { id: 'unread', declared: false, enters: null, application: null, fault: 'This release cannot read how the application is stored.' },
];


const rows: Person[] = [
    ...people,
    ...'Agnes Pockels,Barbara McClintock,Carl Gauss,Cecilia Payne,Chien-Shiung Wu,Dorothy Hodgkin,Edith Clarke,Emilie du Chatelet,Ernest Rutherford,Evariste Galois,Florence Nightingale,Georg Cantor,Hedy Lamarr,Henri Poincare,Hypatia,Inge Lehmann,Irene Curie,James Maxwell,Jocelyn Bell,Joseph Fourier,Karen Uhlenbeck,Katherine Johnson,Leonhard Euler,Lise Meitner,Maria Mitchell,Marie Curie,Maryam Mirzakhani,Max Planck,Michael Faraday,Niels Bohr,Paul Dirac,Rachel Carson,Rosalind Franklin,Sofia Kovalevskaya,Srinivasa Ramanujan,Vera Rubin'.split(',').map((name, i): Person => {
        const username = name.toLowerCase().replaceAll(' ', '-');
        const standing = i % 9 === 4 ? 'pending' : i % 13 === 6 ? 'disabled' : i % 17 === 10 ? 'ended' : 'active';
        const groups = ['household', 'guests', 'finance', 'photos', 'network-keepers'].filter((_, g) => i % (g + 2) === 1);
        const end = standing === 'ended' ? START : i % 11 === 2 ? NOW + 5 * 24 * HOUR : null;
        return { id: `id-${username}`, username, email: `${username}@id.example`, proof: 'mailed', name, admin: i === 20, standing, held: false, end, groups, passkey: standing !== 'pending' && i !== 8, pair: i === 8, codes: standing !== 'pending' && i !== 7, seen: standing === 'active' && i % 3 > 0 ? NOW - i * 20 * HOUR : null, invited: standing === 'pending' && i > 9 ? NOW + 3 * 24 * HOUR : null, ways: null };
    }),
];
const lost: Row[] = [
    { id: 'id-kurt', username: 'kurt', person: null, read: 'missing' },
    { id: 'id-rosalind', username: 'rosalind', person: null, read: 'unread' },
];
const groups = ['finance', 'guests', 'household', 'network-keepers', 'photos'].map((name) => ({ name, defined: true, declared: false, people: rows.filter((one) => one.groups.includes(name)).length, services: [], applications: [], messages: 0 }));
const link = 'https://id.example/link#BwcHBwcHBwcHBwcHBwcHBw.q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s';
export const messages: Message[] = [
    { id: 'm-1', by: 'id-ada', sent: START + 300 * HOUR, until: null, to: 'everybody', text: '## The router is replaced\nOn **Saturday** from 9 to 11.\n- Books and media stay on.\n- Join `house` again, as https://rules.example/house says.' },
    { id: 'm-2', by: 'id-grace', sent: START + 200 * HOUR, until: START + 24_000 * HOUR, to: { group: 'household' }, text: 'Who has the key to the cellar?' },
    { id: 'm-3', by: 'id-ada', sent: START + 100 * HOUR, until: null, to: { person: 'id-alan' }, text: 'Your invitation is in the mail. '.repeat(16).slice(0, 500) },
    { id: 'm-4', by: 'id-left', sent: START, until: null, to: { several: { groups: ['guests', 'household'], people: ['id-left'] } }, text: '<b>As typed</b>, https://photos.example' },
];

const few: Shown = { ...NONE, me, is: 'ready', people, groups, version: '4', applications, backup: { is: 'made', at: NOW - 9 * HOUR } };
const list: Shown = { ...few, people: rows, lost: lost.slice(0, 1) };
const at = (name: string, more: Partial<Shown> = {}): Shown => {
    const from = draftIn((more.people ?? people).find(({ username }) => username === name));
    return { ...few, place: { at: 'person', id: `id-${name}` }, live: [], from, draft: from, ...more };
};
const said = (text: string, is: Said['is'] = 'done', again = false): Partial<Shown> => ({ said: { text, is, again } });
const typed = (shown: Shown, more: Partial<Shown['draft']>): Shown => ({ ...shown, draft: { ...shown.draft, ...more } });
const asked = (shown: Shown, act: Asks['act'], id = ''): Shown => ({ ...shown, asks: { act, id } });
const become = (name: string, more: Partial<Person>): Person[] => people.map((one) => (one.username === name ? { ...one, ...more } : one));

const access = at('grace', {
    live: [
        { id: 'one', created: START, last_seen: START + 40 * HOUR, method: 'passkey', browser: 'Firefox on Linux', passkey: 'key-grace' },
        { id: 'two', created: START + 20 * HOUR, last_seen: START + 30 * HOUR, method: 'pair', browser: 'Chrome on Android', passkey: '' },
    ],
});
const history: Shown = {
    ...access,
    part: 'history',
    older: 12,
    past: [
        { at: START + 90 * HOUR, event: 'all-opened', actor: 'id-grace', client: '', asked: null },
        { at: START + 80 * HOUR, event: 'acted', actor: 'id-grace', client: '', asked: { action: 'opened', target: 'id-alan' } },
        { at: START + 70 * HOUR, event: 'application-changed', actor: 'id-grace', client: 'notes-cli', asked: null },
        { at: START + 60 * HOUR, event: 'groups-changed', actor: 'id-ada', client: '', asked: null },
        { at: START + 40 * HOUR, event: 'logged-in', actor: 'id-grace', client: '', asked: null },
        { at: START + 2 * HOUR, event: 'a-new-kind', actor: 'id-grace', client: '', asked: null },
        { at: START, event: 'invited', actor: null, client: '', asked: null },
    ],
};
const signIn: Shown = { ...access, part: 'sign-in' };
const account: Shown = { ...access, part: 'account' };
const changing = typed(access, { groups: ['finance', 'household'], day: '2099-12-31' });
const theirs = { ...access.from, groups: ['guests', 'household'] };
const invite: Shown = { ...few, place: { at: 'invite', id: '' } };
const text = 'Rosalind Franklin, rosalind@id.example, , household photos\nGrace Again, grace@id.example\nLise Meitner, lise, lise\nMax Planck, max@id.example, ada';
const pasting: Shown = { ...invite, pasting: true, pasted: { text, groups: ['guests'], lines: null } };
const writing: Shown = { ...few, place: { at: 'messages', id: '' }, messages };
const many = (act: Many['act'], more: Partial<Many> = {}): Shown => {
    const all = rows.slice(0, 5).map(({ id, name }): Did => ({ id, name, is: 'waits', says: '' }));
    return { ...list, chosen: all.map(({ id }) => id), many: { act, is: 'asking', how: 'add', groups: [], day: '', never: false, all, waits: 0, ...more } };
};
const ends: Did[] = [
    { id: 'id-ada', name: 'Ada Lovelace', is: 'left', says: 'This is your own account.' },
    { id: 'id-grace', name: 'Grace Hopper', is: 'done', says: '' },
    { id: 'id-alan', name: 'Alan Turing', is: 'failed', says: TOLD.failed },
];
export const fixtures: Record<string, Shown> = {
    loading: NONE,
    ready: list,
    empty: { ...few, people: [] },
    partly: { ...list, lost, partly: true, backup: { is: 'overdue', at: NOW - 52 * HOUR } },
    unread: { ...NONE, me, is: 'unread', reference: 'abcdefghijkl' },
    'signed-out': { ...NONE, is: 'signed-out', ...said(WORDS.signedOut) },
    forbidden: { ...NONE, me: { ...me, admin: false }, is: 'forbidden' },
    unproven: { ...NONE, me, is: 'unproven' },
    chosen: { ...list, chosen: rows.slice(0, 5).map(({ id }) => id) },
    groups: many('groups', { groups: ['guests'] }),
    day: many('day'),
    off: many('off'),
    out: many('out'),
    going: { ...many('off', { is: 'going', waits: 5 }), working: true },
    over: many('off', { is: 'over', all: ends }),
    held: { ...list, people: rows.map((one) => ({ ...one, held: one.id !== me.id })) },
    access,
    typed: changing,
    wrong: { ...changing, draft: { ...changing.draft, day: '2020-01-01' }, wrong: marked(['day', 'groups']), ...said(TOLD.check, 'wrong') },
    conflict: { ...changing, theirs, by: { name: 'Mary Somerville' }, met: 1 },
    kept: { ...changing, over: { theirs, took: differences(changing, theirs) }, by: { name: 'Mary Somerville' } },
    'sign-in': signIn,
    locked: { ...at('grace', { people: become('grace', { ways: { passkeys: [], codes_left: 0, locked: NOW + HOUR } }) }), part: 'sign-in' },
    invited: { ...at('alan'), part: 'sign-in' },
    link: { ...at('alan'), part: 'sign-in', link, ...said('The link is ready. Give it to them yourself.') },
    'sessions-unread': { ...signIn, live: 'unread' },
    'ways-unread': { ...at('grace', { people: become('grace', { ways: 'unread' }) }), part: 'sign-in' },
    history,
    'history-reading': { ...history, past: 'reading', older: null },
    'history-unread': { ...history, past: 'unread', older: null },
    account,
    readdressed: typed(account, { email: 'hopper@id.example', vouched: false }),
    administrator: at('ada'),
    disabled: { ...at('mary'), part: 'account' },
    'administrator-history': { ...at('ada'), part: 'history', past: [{ at: START + 80 * HOUR, event: 'acted', actor: 'id-ada', client: '', asked: { action: 'opened', target: 'id-alan' } }] },
    'held-one': at('grace', { people: become('grace', { held: true }) }),
    cut: { ...list, place: { at: 'person', id: 'id-kurt' } },
    gone: { ...few, place: { at: 'person', id: 'id-nobody' } },
    'leave-typed': asked(changing, 'leave'),
    'leave-link': asked({ ...at('alan'), link }, 'leave'),
    'ask-save': asked(typed(at('ada'), { email: 'countess@id.example' }), 'save'),
    'ask-off': asked(account, 'off'),
    'ask-off-own': asked(at('ada'), 'off'),
    'ask-out': asked(signIn, 'out'),
    'ask-there': asked(signIn, 'there', 'one'),
    'ask-admin': asked(account, 'role'),
    'ask-member': asked(at('ada'), 'role'),
    'ask-delete': asked(account, 'delete'),
    'last-admin': { ...at('ada'), part: 'account', ...said(WORDS.lastAdmin, 'wrong') },
    invite,
    'invite-wrong': { ...invite, wrong: marked(['in-name', 'in-username', 'in-email']), ...said(TOLD.check, 'wrong') },
    pasting,
    checked: { ...pasting, pasted: { ...pasting.pasted, lines: linesOf(text, pasting) } },
    messages: writing,
    'message-typed': { ...writing, message: { to: 'some', groups: ['household'], people: ['id-alan'], text: 'The **router** is replaced.', day: '2099-12-31' } },
    'messages-none': { ...writing, messages: [] },
    'messages-unread': { ...writing, messages: 'unread' },
    crowded: { ...writing, messages: [...messages, ...messages.map((one) => ({ ...one, id: `${one.id}-2` }))] },
    'ask-remove': asked(writing, 'remove', 'm-2'),
    prove: { ...access, working: true, proof: '' },
    strict: { ...access, working: true, proof: UNCONFIRMED['rejected'] ?? '', strict: true },
    limited: { ...account, ...said(limited('60'), 'wrong') },
    working: { ...account, working: true, ...said(TOLD.working, 'working') },
};
