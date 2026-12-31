import type { Row as Applied } from '../script/entry.ts';
import type { Me, Person, Row, Shown, State } from '../script/people.ts';

const HOUR = 3600;
const START = 1_790_000_000;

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
    ways: {
        passkeys: standing === 'pending' ? [] : [{ id: `key-${username}`, label: 'Phone', added: START + i * HOUR }, { id: `two-${username}`, label: 'Key in the drawer', added: START + i * 9 * HOUR }],
        codes_left: standing === 'pending' ? 0 : 8,
    },
}));

export const me: Me = { id: 'id-ada', name: 'Ada Lovelace', username: 'ada', admin: true, passkey: true, pair: true };

const application = (client_name: string, enters: Applied['enters'], groups: string[], fault = ''): Applied => ({
    id: client_name,
    declared: enters === 'everybody',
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
        ...(enters === 'everybody' ? {} : { groups }),
        backchannel_logout_session_required: false,
        device_grant: false,
    },
});
export const applications: Applied[] = [
    application('Wiki', 'everybody', []),
    application('Photos', 'groups', ['household', 'photos']),
    application('Recipes', 'groups', ['guests', 'household']),
    application('Accounts', 'groups', ['finance']),
    application('Chat', 'nobody', []),
    application('Notes', 'groups', ['household'], 'No key signs in this algorithm yet.'),
    { id: 'unread', declared: false, enters: null, application: null, fault: 'This release cannot read how the application is stored.' },
];

const done = (person: Person): Row => ({ id: person.id, username: person.username, person, read: 'done' });
const rows: Row[] = people.map(done);
const many: Row[] = [
    ...rows,
    ...'Agnes Pockels,Barbara McClintock,Carl Gauss,Cecilia Payne,Chien-Shiung Wu,Dorothy Hodgkin,Edith Clarke,Emilie du Chatelet,Ernest Rutherford,Evariste Galois,Florence Nightingale,Georg Cantor,Hedy Lamarr,Henri Poincare,Hypatia,Inge Lehmann,Irene Curie,James Maxwell,Jocelyn Bell,Joseph Fourier,Karen Uhlenbeck,Katherine Johnson,Leonhard Euler,Lise Meitner,Maria Mitchell,Marie Curie,Maryam Mirzakhani,Max Planck,Michael Faraday,Niels Bohr,Paul Dirac,Rachel Carson,Rosalind Franklin,Sofia Kovalevskaya,Srinivasa Ramanujan,Vera Rubin'.split(',').map((name, i) => {
        const username = name.toLowerCase().replaceAll(' ', '-');
        const standing = i % 9 === 4 ? 'pending' : i % 13 === 6 ? 'disabled' : i % 17 === 10 ? 'ended' : 'active';
        const groups = ['household', 'guests', 'finance', 'photos', 'network-keepers'].filter((_, g) => i % (g + 2) === 1);
        const end = standing === 'ended' ? START : i % 11 === 2 ? Math.floor(Date.now() / 1000) + 5 * 24 * HOUR : null;
        return done({ id: `id-${username}`, username, email: `${username}@id.example`, proof: 'mailed', name, admin: i === 20, standing, held: false, end, groups, passkey: standing !== 'pending', pair: false, codes: standing !== 'pending' && i !== 7, ways: null });
    }),
    { id: 'id-kurt', username: 'kurt', person: null, read: 'missing' },
];
const some: Row[] = [
    ...rows.slice(0, 2),
    { id: 'id-rosalind', username: 'rosalind', person: null, read: 'waiting' },
    { id: 'id-lise', username: 'lise', person: null, read: 'unread' },
    { id: 'id-kurt', username: 'kurt', person: null, read: 'missing' },
];
const past: Row[] = rows.map((row) => (row.person?.username === 'mary' ? { ...row, person: { ...row.person, standing: 'ended', end: START } } : row));
const restored: Row[] = many.map((row) => (row.person === null || row.id === me.id || row.person.standing === 'disabled' ? row : { ...row, person: { ...row.person, held: true } }));
const left: Row[] = many.map((row, i) => (i === 1 && row.person ? { ...row, person: { ...row.person, held: true } } : row));
const link = 'https://id.example/link#BwcHBwcHBwcHBwcHBwcHBw.q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s';
const fields = { username: 'grace' };

const list: Shown = { me, listed: true, rows, next: null, place: { at: 'list', id: '' }, part: 'access', live: 'reading', past: 'reading', older: null, named: ['household', 'network-keepers'], applications, link: null, sure: false, all: false, left: false, proving: false, fields: {} };
const none: Shown = { ...list, me: null, listed: false, rows: [] };
const access: Shown = {
    ...list,
    place: { at: 'person', id: 'id-grace' },
    live: [
        { id: 'one', created: START, last_seen: START + 40 * HOUR, method: 'passkey' },
        { id: 'two', created: START + 20 * HOUR, last_seen: START + 30 * HOUR, method: 'pair' },
    ],
    fields,
};
const history: Shown = {
    ...access,
    part: 'history',
    older: 12,
    past: [
        { at: START + 90 * HOUR, event: 'all-opened', actor: 'id-grace', client: '', asked: null },
        { at: START + 80 * HOUR, event: 'acted', actor: 'id-grace', client: '', asked: { action: 'opened', target: 'id-alan' } },
        { at: START + 75 * HOUR, event: 'opened', actor: 'id-ada', client: '', asked: null },
        { at: START + 70 * HOUR, event: 'application-changed', actor: 'id-grace', client: 'notes-cli', asked: null },
        { at: START + 60 * HOUR, event: 'groups-changed', actor: 'id-ada', client: '', asked: null },
        { at: START + 50 * HOUR, event: 'name-changed', actor: 'id-grace', client: '', asked: null },
        { at: START + 40 * HOUR, event: 'logged-in', actor: 'id-grace', client: '', asked: null },
        { at: START + 30 * HOUR, event: 'acted', actor: 'id-grace', client: '', asked: { action: 'groups-changed', target: 'id-alan' } },
        { at: START + 20 * HOUR, event: 'passkey-added', actor: 'id-grace', client: '', asked: null },
        { at: START + 10 * HOUR, event: 'witnessed', actor: 'id-grace', client: 'notes-cli', asked: null },
        { at: START + 2 * HOUR, event: 'a-new-kind', actor: 'id-grace', client: '', asked: null },
        { at: START, event: 'invited', actor: null, client: '', asked: null },
    ],
};
const signIn: Shown = { ...access, part: 'sign-in' };
const account: Shown = { ...access, part: 'account' };
const at = (name: string, shown: Shown): Shown => ({ ...shown, live: [], place: { at: 'person', id: `id-${name}` }, fields: { username: name } });
const invite: Shown = { ...list, place: { at: 'invite', id: '' }, fields: { username: 'rosalind' } };
const proving: Shown = { ...access, proving: true };

export const fixtures = {
    loading: none,
    reading: { ...signIn, live: 'reading' },
    ready: { ...list, rows: many },
    partly: { ...list, rows: some },
    unread: { ...at('lise', access), live: 'unread', rows: some },
    'signed-out': none,
    left: none,
    forbidden: none,
    prove: proving,
    waiting: proving,
    checking: proving,
    cancelled: proving,
    rejected: proving,
    unmatched: proving,
    unproven: none,
    check: { ...invite, fields: { at: 'in-username in-email' } },
    working: history,
    sure: { ...account, sure: true },
    'sure-all': { ...list, rows: restored, all: true },
    opening: { ...list, rows: restored, next: 1, fields: { opened: '64' } },
    'all-opened': { ...list, rows: many, fields: { opened: '37' } },
    'partly-opened': { ...list, rows: left, left: true, fields: { opened: '36', failed: '1', rest: 'yes' } },
    stopped: { ...list, rows: restored, next: 1, left: true, fields: { opened: '64', failed: '2', rest: 'yes', seconds: '60' } },
    grouped: access,
    changed: { ...access, fields: { ...fields, groups: 'household', chosen: 'finance household photos' } },
    renamed: access,
    moved: { ...account, live: [] },
    vouched: { ...account, rows: rows.map((row) => (row.person?.username === 'grace' ? { ...row, person: { ...row.person, proof: 'vouched' } } : row)) },
    readdressed: account,
    dated: { ...at('alan', access), applications: applications.slice(3) },
    undated: access,
    unchanged: account,
    disabled: at('mary', account),
    enabled: account,
    'enabled-over': { ...at('mary', account), rows: past },
    opened: at('alan', access),
    'opened-over': { ...at('mary', access), rows: past },
    ended: { ...signIn, live: [] },
    deleted: { ...list, fields },
    gone: { ...list, next: 1, fields },
    linked: { ...signIn, link },
    invited: { ...invite, link },
    mailed: at('alan', access),
    unmailed: account,
    'invite-unmailed': at('alan', access),
    unpurged: { ...list, fields },
    copied: { ...at('alan', signIn), link },
    uncopied: { ...signIn, link },
    lost: { ...list, fields },
    'link-lost': signIn,
    'invite-lost': { ...list, fields: { username: 'rosalind' } },
    taken: { ...account, fields: { ...fields, at: 'email' } },
    'invite-taken': { ...invite, fields: { at: 'in-username in-email' } },
    capped: invite,
    'last-admin': at('ada', account),
    missing: { ...at('kurt', access), rows: some },
    malformed: access,
    off: at('mary', signIn),
    held: { ...at('grace', signIn), rows: restored },
    over: { ...at('mary', signIn), rows: past },
    busy: { ...at('alan', account), fields: { ...fields, about: 'grace' } },
    limited: { ...access, fields: { ...fields, seconds: '60' } },
    unsure: { ...access, applications: 'unread' },
    'invite-unsure': invite,
    unreachable: { ...at('lise', access), rows: some },
    failed: { ...history, past: 'unread', older: null },
} satisfies Record<State, Shown>;
