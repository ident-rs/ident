import { differences, NONE, WORDS } from '../script/applied.ts';
import type { Shown } from '../script/applied.ts';
import { begun, draftOf, followed, NEW } from '../script/entry.ts';
import type { Draft, Made, Ready } from '../script/entry.ts';
import { GROUP_RULE } from '../script/group.ts';
import { MANY } from '../script/regroup.ts';
import type { Many } from '../script/regroup.ts';
import { limited, TOLD, UNCONFIRMED } from '../script/told.ts';
import type { Said } from '../script/told.ts';
import { me } from './admin.ts';
import { all, people, rows, stored as one } from './groups.ts';

const ISSUER = 'https://id.example';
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

const list: Shown = { ...NONE, me, is: 'ready', rows, version: 4, issuer: ISSUER, algorithms: ['ES256', 'RS256'], devices: true, groups: all.groups, people, known, untold: [{ client_id: 'nextcloud', account: 'id-grace', at: 1_790_000_000, why: 'unreached' }] };
const at = (letter: string, more: Partial<Shown> = {}): Shown => {
    const row = rows.find((row) => row.id === letter.repeat(43));
    const from = row?.application ? draftOf(row.application) : NONE.from;
    return { ...list, place: { at: 'application', id: letter.repeat(43) }, from, draft: from, ...more };
};
const draft = (shown: Shown, more: Partial<Draft>): Shown => ({ ...shown, draft: { ...shown.draft, ...more } });
const said = (text: string, is: Said['is'] = 'done', again = false): Partial<Shown> => ({ said: { text, is, again } });
const open = at('g');
const typed = draft(open, { name: 'Graphs', groups: ['finance'] });
const theirs: Draft = { ...open.from, groups: [], refresh: true };
const blank: Shown = { ...list, place: NEW };
const start = begun(immich, rows, list.algorithms);
const adding: Shown = { ...blank, from: start, draft: followed(start, { ...start, address: 'https://photos.example', groups: ['household'] }, immich, rows) };
const own: Shown = draft({ ...blank, from: begun(null, rows, list.algorithms) }, { ...begun(null, rows, list.algorithms), name: 'Notes for all', client_id: 'notes-for-all', groups: ['household'] });
const made: Made = { client_id: 'grafana', secret: 'vGm2Zr0b3uJ8dN5qXyT7kLwE1sHfRc9aPoUi4BtMgVQ', ready: grafana, address: 'https://graphs.example', again: false };
const many: Many = { is: 'asking', how: 'add', groups: ['guests'], waits: 0, all: rows.slice(0, 4).map(({ id, application }) => ({ id, name: application?.client_name ?? '', is: 'waits', says: '' })) };
const [wiki, cloud, graphs, meals] = many.all as [Many['all'][0], Many['all'][0], Many['all'][0], Many['all'][0]];
const chosen = many.all.map(({ id }) => id);
export const fixtures: Record<string, Shown> = {
    loading: NONE,
    ready: list,
    empty: { ...list, rows: [] },
    waiting: { ...list, rows: [], algorithms: [], signs_from: 1_790_000_000 },
    unread: { ...NONE, me, is: 'unread' },
    damaged: { ...NONE, me, is: 'unread', ...said(WORDS.damaged, 'wrong') },
    'signed-out': { ...NONE, is: 'signed-out' },
    forbidden: { ...NONE, me: { ...me, admin: false }, is: 'forbidden' },
    unproven: { ...NONE, me, is: 'unproven' },
    open,
    partly: { ...open, partly: true },
    'partly-list': { ...list, partly: true },
    file: at('w'),
    nobody: at('m'),
    untold: at('n'),
    mend: at('q', { algorithms: ['ES256', 'RS256', 'ML-DSA-65'] }),
    unreadable: at('b'),
    gone: { ...list, place: { at: 'application', id: 'x'.repeat(43) } },
    typed,
    group: { ...typed, adding: 'Brass Band', wrong: { 'new-group': GROUP_RULE } },
    'new-group': draft(typed, { groups: ['finance', 'prompt-admin'] }),
    anew: draft(open, { secret: false }),
    undecided: { ...typed, theirs, met: 1 },
    over: { ...typed, from: theirs, over: { theirs, took: differences(typed, theirs) } },
    leave: { ...typed, asks: 'leave' },
    new: { ...blank, known: 'reading' },
    'known-unread': { ...blank, known: 'unread' },
    'ready-settings': adding,
    own,
    'waiting-new': { ...own, algorithms: [] },
    wrong: { ...draft(own, { name: '', redirects: 'notes.example', after: 'x' }), wrong: { name: '1 to 64 characters.', redirects: 'A whole address.', after: 'A whole address.' }, ...said(TOLD.check, 'wrong') },
    working: { ...adding, working: true, ...said(TOLD.working, 'working') },
    secret: { ...open, made },
    'secret-again': { ...open, made: { ...made, ready: null, again: true } },
    'secret-leave': { ...open, made, asks: 'leave' },
    entered: { ...open, made: { ...made, secret: '' } },
    renew: { ...open, asks: 'renew' },
    remove: { ...open, asks: 'remove' },
    chosen: { ...list, chosen },
    many: { ...list, chosen, many },
    going: { ...list, chosen, working: true, many: { ...many, is: 'going', waits: 20, all: [{ ...wiki, is: 'left', says: WORDS.fromFile }, { ...cloud, is: 'done' }, graphs, meals] } },
    done: { ...list, chosen, many: { ...many, is: 'over', all: [{ ...wiki, is: 'left', says: WORDS.fromFile }, { ...cloud, is: 'done' }, { ...graphs, is: 'failed', says: MANY.changed }, { ...meals, is: 'not', says: 'Not done.' }] } },
    prove: { ...typed, proof: '' },
    unmatched: { ...typed, proof: UNCONFIRMED['unmatched'] ?? '' },
    saved: { ...open, ...said('Grafana is saved.') },
    limited: { ...typed, ...said(limited('60'), 'wrong') },
    unsure: { ...typed, ...said(TOLD.undecided, 'wrong', true) },
};
