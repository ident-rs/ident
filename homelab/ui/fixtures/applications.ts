import { begun, draftOf, EMPTY, followed } from '../script/entry.ts';
import type { Application, Known, Made, Ready, Row, Shown, State } from '../script/entry.ts';
import { me, people as everybody } from './admin.ts';

const ISSUER = 'https://id.example';
const one = (client_id: string, client_name: string, redirect: string, more: Partial<Application> = {}): Application => ({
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
    ...more,
});
const id = (letter: string): string => letter.repeat(43);
const { groups: _, ...open } = one('wiki', 'Wiki', 'https://wiki.example/callback', { post_logout_redirect_uris: ['https://wiki.example/'] });

export const rows: Row[] = [
    { id: id('w'), declared: true, enters: 'everybody', application: open, fault: '' },
    { id: id('n'), declared: false, enters: 'groups', application: one('nextcloud', 'Nextcloud', 'https://cloud.example/apps/user_oidc/code', { backchannel_logout_uri: 'https://cloud.example/index.php/apps/user_oidc/backchannel-logout/sso', backchannel_logout_session_required: true, service: 'x'.repeat(22) }), fault: '' },
    { id: id('g'), declared: false, enters: 'groups', application: one('grafana', 'Grafana', 'https://graphs.example/login/generic_oauth', { groups: ['finance', 'household'], role_claim: { name: 'role', roles: [{ group: 'finance', value: 'Admin' }] } }), fault: '' },
    { id: id('m'), declared: false, enters: 'nobody', application: one('mealie', 'Mealie', 'https://meals.example/login', { groups: [] }), fault: '' },
    { id: id('q'), declared: false, enters: 'groups', application: one('notes', 'Notes', 'https://notes.example/cb', { id_token_signed_response_alg: 'ML-DSA-65' }), fault: 'No key signs in this algorithm yet. Choose ES256 or RS256. ML-DSA-65 has to be asked for in the declared list first.' },
    { id: id('b'), declared: false, enters: null, application: null, fault: 'This release cannot read how the application is stored. Give it again under the same client_id, or remove it.' },
];

const settings = (client_id: string, client_name: string, redirects: string[], steps: string, more: Partial<Ready> = {}): Ready => {
    const { groups: _, ...application } = one(client_id, client_name, '');
    return { application: { ...application, redirect_uris: redirects }, claim: '', values: [], kept: false, steps: `${steps} The application's own password login stays open until you turn it off there. Try the sign-in from here first.`, tried: false, ...more };
};
export const known: Ready[] = [
    settings(
        'grafana',
        'Grafana',
        ['{address}/login/generic_oauth'],
        'Set root_url to {address}/, and in [auth.generic_oauth] set enabled, client_id, client_secret, scopes = openid profile email, auth_url = {issuer}/authorize, token_url = {issuer}/token, api_url = {issuer}/userinfo, use_pkce = true and auth_style = InHeader. If you give roles here, set role_attribute_path = role as well: a person without one becomes a Viewer. If you give none, set skip_org_role_sync = true, or each sign-in makes everybody a Viewer again, also those you promoted there. Leave oauth_allow_insecure_email_lookup off.',
        { claim: 'role', values: ['Admin', 'Editor', 'Viewer'] },
    ),
    settings('immich', 'Immich', ['{address}/auth/login', '{address}/user-settings', '{address}/api/oauth/mobile-redirect'], 'Under Administration, Settings, OAuth, enter {issuer} as the Issuer URL, the client ID and the secret, and choose client_secret_basic as the Token Endpoint Auth Method. For the mobile app turn on the Mobile Redirect URI Override with {address}/api/oauth/mobile-redirect.', { claim: 'immich_role', values: ['admin', 'user'], kept: true }),
    settings('paperless-ngx', 'Paperless-ngx', ['{address}/accounts/oidc/sso/login/callback/'], 'Set PAPERLESS_APPS=allauth.socialaccount.providers.openid_connect and PAPERLESS_SOCIALACCOUNT_PROVIDERS={"openid_connect":{"OAUTH_PKCE_ENABLED":true,"APPS":[{"provider_id":"sso","name":"Sign in","client_id":"...","secret":"...","settings":{"server_url":"{issuer}","token_auth_method":"client_secret_basic"}}]}} with the client ID and the secret in it.'),
];
const [grafana, immich] = known as [Ready, Ready, Ready];

const people: Known[] = everybody.map(({ id, name, groups, standing }) => ({ id, name, groups, in: standing === 'active' }));
const list: Shown = { me, listed: true, rows, issuer: ISSUER, algorithms: ['ES256', 'RS256'], devices: true, place: { at: 'list', id: '' }, draft: EMPTY, typed: false, theirs: null, known, made: null, sure: null, leaving: false, proving: false, people, counted: true, untold: [{ client_id: 'nextcloud', account: 'id-grace', at: 1_790_000_000, why: 'unreached' }], fields: {} };
const none: Shown = { ...list, me: null, listed: false, rows: [], untold: null, people: null };
const at = (letter: string, more: Partial<Shown> = {}): Shown => {
    const row = rows.find((row) => row.id === id(letter));
    return { ...list, place: { at: 'application', id: id(letter) }, draft: row?.application ? draftOf(row.application) : EMPTY, fields: { name: row?.application?.client_name ?? '' }, ...more };
};
const edited = at('g');
const typed: Shown = { ...edited, draft: { ...edited.draft, name: 'Graphs' }, typed: true };
const blank: Shown = { ...list, place: { at: 'new', id: '' }, fields: {} };
const start = begun(immich, rows, list.algorithms);
const adding: Shown = { ...blank, draft: followed(start, { ...start, address: 'https://photos.example', groups: ['household'] }, immich, rows), typed: true };
const own: Shown = { ...blank, draft: { ...begun(null, rows, list.algorithms), name: 'Notes for all', client_id: 'notes-for-all', groups: ['household'] }, typed: true };
const secret = 'vGm2Zr0b3uJ8dN5qXyT7kLwE1sHfRc9aPoUi4BtMgVQ';
const made: Made = { name: 'Grafana', client_id: 'grafana', secret, ready: grafana, address: 'https://graphs.example', again: false, closed: false };
const proving: Shown = { ...typed, proving: true };

export const fixtures = {
    loading: none,
    ready: list,
    unread: none,
    unreadable: list,
    'signed-out': none,
    over: { ...edited, made },
    forbidden: none,
    prove: proving,
    waiting: proving,
    checking: proving,
    cancelled: proving,
    rejected: proving,
    unmatched: proving,
    unproven: typed,
    check: { ...own, draft: { ...own.draft, name: '', redirects: 'notes.example', groups: [] }, fields: { at: 'name redirects' } },
    refused: { ...adding, fields: { at: 'client-id', detail: 'Another application has this id.' } },
    working: adding,
    sure: { ...edited, sure: 'renew' },
    leave: { ...edited, made, leaving: true },
    added: { ...edited, made },
    saved: edited,
    renewed: { ...edited, made: { ...made, ready: null, again: true } },
    unchanged: at('m'),
    removed: { ...list, rows: [], untold: [], fields: { name: 'Grafana' } },
    gone: { ...list, fields: { name: '' } },
    orphaned: own,
    changed: { ...typed, theirs: { ...edited.draft, groups: [], refresh: true } },
    'changed-unread': typed,
    unmade: at('n'),
    stale: at('w'),
    full: own,
    'too-large': own,
    malformed: own,
    busy: { ...edited, sure: 'remove' },
    limited: { ...typed, fields: { seconds: '60' } },
    unsure: { ...at('g'), rows: rows.map((row) => (row.id === id('g') ? { ...row, fault: 'This release cannot read how the application is stored. Give it again under the same client_id, or remove it.' } : row)) },
    'unsure-new': blank,
    unseen: edited,
    copied: { ...edited, made: { ...made, name: 'Notes', client_id: 'notes', ready: null, closed: true } },
    uncopied: { ...edited, made },
    unreachable: { ...typed, draft: { ...typed.draft, secret: false } },
    failed: at('b'),
} satisfies Record<State, Shown>;
