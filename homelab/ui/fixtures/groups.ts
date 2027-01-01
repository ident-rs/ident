import { groupsIn } from '../script/group.ts';
import { NONE, WORDS } from '../script/grouped.ts';
import type { Shown } from '../script/grouped.ts';
import type { Person } from '../script/people.ts';
import { nameOf } from '../script/entry.ts';
import type { Application, Row } from '../script/entry.ts';
import { limited, TOLD, UNCONFIRMED } from '../script/told.ts';
import type { Said } from '../script/told.ts';
import { me, people as some } from './admin.ts';
import { rows as served } from './services.ts';

/** The applications, which the page of that name has too. */
export const stored = (client_id: string, client_name: string, redirect: string, more: Partial<Application> = {}): Application => ({
    client_id,
    client_name,
    redirect_uris: [redirect],
    post_logout_redirect_uris: [],
    token_endpoint_auth_method: 'client_secret_basic',
    id_token_signed_response_alg: 'RS256',
    pkce_optional: false,
    preauthorized: false,
    refresh: false,
    groups: ['household'],
    resources: [],
    backchannel_logout_session_required: false,
    device_grant: false,
    passkey_only: false,
    ...more,
});
const id = (letter: string): string => letter.repeat(43);
const wiki = stored('wiki', 'Wiki', 'https://wiki.example/callback', { post_logout_redirect_uris: ['https://wiki.example/'], groups: ['network-keepers'] });

export const rows: Row[] = [
    { id: id('w'), declared: true, enters: 'groups', application: wiki, fault: '' },
    { id: id('n'), declared: false, enters: 'groups', application: stored('nextcloud', 'Nextcloud', 'https://cloud.example/apps/user_oidc/code', { backchannel_logout_uri: 'https://cloud.example/index.php/apps/user_oidc/backchannel-logout/sso', backchannel_logout_session_required: true, service: 'x'.repeat(22) }), fault: '' },
    { id: id('g'), declared: false, enters: 'groups', application: stored('grafana', 'Grafana', 'https://graphs.example/login/generic_oauth', { groups: ['finance', 'household'], passkey_only: true, role_claim: { name: 'role', roles: [{ group: 'finance', value: 'Admin' }] } }), fault: '' },
    { id: id('m'), declared: false, enters: 'nobody', application: stored('mealie', 'Mealie', 'https://meals.example/login', { groups: [] }), fault: '' },
    { id: id('q'), declared: false, enters: 'groups', application: stored('notes', 'Notes', 'https://notes.example/cb', { id_token_signed_response_alg: 'ML-DSA-65' }), fault: 'No key signs in this algorithm yet. Choose ES256 or RS256. ML-DSA-65 has to be asked for in the declared list first.' },
    { id: id('b'), declared: false, enters: null, application: null, fault: 'This release cannot read how the application is stored. Give it again under the same client_id, or remove it.' },
];

const [first] = some as [Person, ...Person[]];
const NAMES = ['Annie Easley', 'Barbara Liskov', 'Edith Clarke', 'Frances Allen', 'Hedy Lamarr', 'Jean Bartik', 'Joan Clarke', 'Karen Sparck Jones', 'Katherine Johnson', 'Radia Perlman', 'Sophie Wilson', 'Stephanie Shirley'];
/** With somebody who holds a name that is no group. */
export const people: Person[] = [
    ...some,
    ...NAMES.map((name, i): Person => ({ ...first, id: `id-${i}`, username: name.split(' ')[0]?.toLowerCase() ?? '', name, admin: false, standing: 'active', held: false, end: null, groups: i === 4 ? ['choir', 'prompt-admin'] : i % 3 === 0 ? ['household', 'choir'] : ['choir'] })),
];

/** All that the host holds of groups; `messages` has the group of each. */
export type World = {
    stored: string[];
    services: { id: string; name: string; groups: string[] }[];
    applications: { id: string; name: string; declared: boolean; groups: string[]; roles: string[] }[];
    messages: string[];
};
export const world: World = {
    stored: ['choir', 'empty', 'finance', 'guests', 'household'],
    services: served.map(({ id, name, groups }) => ({ id, name, groups })),
    applications: [
        { id: 'r'.repeat(43), name: 'Router', declared: true, groups: ['network-keepers'], roles: [] },
        ...rows.flatMap(({ id, declared, application }) => (application === null ? [] : [{ id, name: nameOf(application), declared, groups: application.groups ?? [], roles: application.role_claim?.roles.map(({ group }) => group) ?? [] }])),
    ],
    messages: ['household', 'guests', 'guests'],
};
/** The groups as the host lists them, with their members among these people. */
export const listed = ({ stored, services, applications, messages }: World, people: readonly Pick<Person, 'id' | 'groups'>[]): object[] => {
    const defined = new Set([...stored, ...services.flatMap(({ groups }) => groups), ...applications.flatMap(({ groups, roles }) => [...groups, ...roles])]);
    return [...new Set([...defined, ...people.flatMap(({ groups }) => groups)])].sort().map((name) => {
        const uses = applications.filter(({ groups, roles }) => [...groups, ...roles].includes(name));
        return {
            name,
            defined: defined.has(name),
            stored: stored.includes(name),
            declared: uses.some(({ declared }) => declared),
            members: people.filter(({ groups }) => groups.includes(name)).map(({ id }) => id),
            services: services.filter(({ groups }) => groups.includes(name)).map(({ id, name, groups }) => ({ id, name, only: groups.length === 1 })),
            applications: uses.map((one) => ({ id: one.id, name: one.name, declared: one.declared, opens: one.groups.includes(name), only: one.groups.length === 1 && one.groups.includes(name), role: one.roles.includes(name) })),
            messages: messages.filter((to) => to === name).length,
        };
    });
};
export const all = groupsIn([{ version: 'now', groups: listed(world, people) }]) ?? { version: '', following: false, groups: [] };

const ready: Shown = { ...NONE, me, is: 'ready', ...all, people };
const open: Shown = { ...ready, open: 'household' };
const making: Shown = { ...ready, asks: { act: 'make', name: '' } };
const renaming: Shown = { ...open, asks: { act: 'rename', name: 'household' } };
const said = (text: string, is: Said['is'] = 'done', again = false): Partial<Shown> => ({ said: { text, is, again } });

export const fixtures: Record<string, Shown> = {
    loading: NONE,
    ready,
    empty: { ...ready, groups: [] },
    following: { ...ready, following: true },
    unread: { ...NONE, me, is: 'unread' },
    'signed-out': { ...NONE, is: 'signed-out' },
    forbidden: { ...NONE, me: { ...me, admin: false }, is: 'forbidden' },
    unproven: { ...NONE, me, is: 'unproven' },
    open,
    partly: { ...open, partly: true },
    nobody: { ...ready, open: 'empty' },
    role: { ...ready, open: 'finance' },
    declared: { ...ready, open: 'network-keepers' },
    gone: { ...ready, open: 'nowhere' },
    make: making,
    'make-held': { ...making, asks: { act: 'make', name: 'prompt-admin' } },
    wrong: { ...making, wrong: WORDS.rule },
    taken: { ...renaming, wrong: WORDS.taken },
    over: { ...making, wrong: TOLD.over },
    rename: renaming,
    working: { ...renaming, working: true },
    removing: { ...open, working: true, ...said(TOLD.working, 'working') },
    remove: { ...ready, open: 'guests', asks: { act: 'remove', name: 'guests' } },
    'remove-last': { ...open, asks: { act: 'remove', name: 'household' } },
    changed: { ...open, ...said(TOLD.changed, 'wrong') },
    prove: { ...making, proof: '' },
    unmatched: { ...open, proof: UNCONFIRMED['unmatched'] ?? '' },
    made: { ...ready, open: 'empty', ...said('empty is made. Nobody is added and nothing uses it yet.') },
    limited: { ...open, ...said(limited('60'), 'wrong') },
    undecided: { ...open, ...said(TOLD.undecided, 'wrong', true) },
};
