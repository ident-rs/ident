import { member } from './api.ts';
import type { Refusal } from './api.ts';
import { completed, isAddress } from './form.ts';
import { isLine } from './names.ts';
import { count, flag, id, list, text } from './own.ts';
import { isGroup } from './people.ts';
import type { Me } from './people.ts';

export type Application = {
    client_id: string;
    client_name?: string;
    redirect_uris: string[];
    post_logout_redirect_uris: string[];
    token_endpoint_auth_method: string;
    id_token_signed_response_alg: string;
    pkce_optional: boolean;
    preauthorized: boolean;
    refresh: boolean;
    groups?: string[];
    resources?: unknown[];
    backchannel_logout_uri?: string;
    backchannel_logout_session_required: boolean;
    role_claim?: { name: string; roles: Role[] };
    device_grant: boolean;
    service?: string;
};
export type Role = { group: string; value: string };

/** `application` is null when the host cannot read how it is stored; `fault` says why nobody can sign in to it. */
export type Row = { id: string; declared: boolean; enters: 'groups' | 'nobody' | 'everybody' | null; application: Application | null; fault: string };

export type Ready = { application: Application; values: string[]; kept: boolean; claim: string; steps: string; tried: boolean };

/** `ready` is the `client_id` of the ready settings, no text for none, and null while nothing is picked. `rest` is kept and not shown. */
export type Draft = {
    ready: string | null;
    address: string;
    name: string;
    client_id: string;
    redirects: string;
    after: string;
    secret: boolean;
    method: string;
    alg: string;
    pkce_optional: boolean;
    preauthorized: boolean;
    refresh: boolean;
    device_grant: boolean;
    groups: string[];
    logout: string;
    logout_session: boolean;
    claim: string;
    roles: Role[];
    rest: Pick<Application, 'resources' | 'service'>;
};

export type Untold = { client_id: string; account: string; at: number; why: 'refused' | 'unreached' };

export type Known = { id: string; name: string; groups: string[]; in: boolean };

/** It is in the page's memory alone. */
export type Made = { name: string; client_id: string; secret: string; ready: Ready | null; address: string; again: boolean; closed: boolean };

export type Place = { at: 'list' | 'new' | 'application'; id: string };

export type State =
    | 'loading'
    | 'ready'
    | 'unread'
    | 'unreadable'
    | 'signed-out'
    | 'over'
    | 'forbidden'
    | 'prove'
    | 'waiting'
    | 'checking'
    | 'cancelled'
    | 'rejected'
    | 'unmatched'
    | 'unproven'
    | 'check'
    | 'refused'
    | 'working'
    | 'sure'
    | 'leave'
    | 'added'
    | 'saved'
    | 'renewed'
    | 'unchanged'
    | 'removed'
    | 'gone'
    | 'orphaned'
    | 'changed'
    | 'changed-unread'
    | 'unmade'
    | 'stale'
    | 'full'
    | 'too-large'
    | 'malformed'
    | 'busy'
    | 'limited'
    | 'unsure'
    | 'unsure-new'
    | 'unseen'
    | 'copied'
    | 'uncopied'
    | 'unreachable'
    | 'failed';

export type Fields = Readonly<Record<string, string>>;

/**
 * `theirs` is what somebody else has made of the application in sight, while what is typed differs.
 * `people` and `untold` are null while they are not known, and `counted` is whether `people` is everybody.
 */
export type Shown = {
    me: Me | null;
    listed: boolean;
    rows: readonly Row[];
    issuer: string;
    algorithms: readonly string[];
    devices: boolean;
    place: Place;
    draft: Draft;
    typed: boolean;
    theirs: Draft | null;
    known: readonly Ready[] | 'reading' | 'unread';
    made: Made | null;
    sure: 'renew' | 'remove' | null;
    leaving: boolean;
    proving: boolean;
    people: readonly Known[] | null;
    counted: boolean;
    untold: readonly Untold[] | null;
    fields: Fields;
};

export const viewOf = (state: State, { listed, proving }: Pick<Shown, 'listed' | 'proving'>): 'none' | 'again' | 'proof' | 'applications' => {
    if (state === 'signed-out' || state === 'forbidden') return 'none';
    if (proving) return 'proof';
    if (listed) return 'applications';
    return state === 'loading' ? 'none' : 'again';
};

export const GOING: readonly State[] = ['loading', 'working', 'waiting', 'checking'];
export const CALM: readonly State[] = [...GOING, 'added', 'saved', 'renewed', 'unchanged', 'removed', 'copied'];
export const KEPT: Partial<Record<Refusal['reason'], State>> = { 'step-up': 'unproven', full: 'full', 'too-large': 'too-large', malformed: 'malformed', busy: 'busy', limited: 'limited' };

export const LIST: Place = { at: 'list', id: '' };
export const NEW: Place = { at: 'new', id: '' };
export const EMPTY: Draft = { ready: null, address: '', name: '', client_id: '', redirects: '', after: '', secret: true, method: 'client_secret_basic', alg: 'RS256', pkce_optional: false, preauthorized: false, refresh: false, device_grant: false, groups: [], logout: '', logout_session: false, claim: '', roles: [], rest: {} };

/** Null for a fragment that names none, as the link that skips to the content has. */
export const placeOf = (of: string): Place | null => {
    const { hash } = new URL(of);
    if (hash === '' || hash === '#applications') return LIST;
    if (hash === '#new') return NEW;
    const named = /^#application=([A-Za-z0-9_-]{43})$/.exec(hash)?.[1];
    return named === undefined ? null : { at: 'application', id: named };
};
export const hashOf = ({ at, id: of }: Place): string => (at === 'application' ? `#application=${of}` : at === 'new' ? '#new' : '#applications');

export const nameOf = ({ client_name, client_id }: Application): string => client_name ?? client_id;
export const enteredBy = (groups: readonly string[], rows: readonly Row[]): string[] =>
    rows.flatMap(({ enters, application, fault }) => (application !== null && fault === '' && (enters === 'everybody' || application.groups?.some((group) => groups.includes(group))) ? [nameOf(application)] : []));
export const linesOf = (typed: string): string[] => typed.split('\n').map((line) => line.trim()).filter(Boolean);
export const baseOf = (typed: string): string => completed(typed).trim().replace(/\/+$/, '');
export const put = (words: string, address: string, issuer: string): string => words.replaceAll('{address}', () => address).replaceAll('{issuer}', () => issuer);
const at = (uris: readonly string[], typed: string): string => {
    const base = baseOf(typed);
    return base === '' ? '' : uris.map((uri) => put(uri, base, '')).join('\n');
};

export const entryOf = (draft: Draft): Application => {
    const roles = draft.roles.map(({ group, value }) => ({ group: group.trim(), value: value.trim() })).filter(({ group }) => group !== '');
    const [name, logout, claim] = [draft.name.trim(), draft.logout.trim(), draft.claim.trim()];
    return {
        client_id: draft.client_id.trim(),
        ...(name !== '' && { client_name: name }),
        redirect_uris: linesOf(draft.redirects),
        post_logout_redirect_uris: linesOf(draft.after),
        token_endpoint_auth_method: draft.secret ? draft.method : 'none',
        id_token_signed_response_alg: draft.alg,
        // the host takes neither for an application without a secret
        pkce_optional: draft.secret && draft.pkce_optional,
        preauthorized: draft.secret && draft.preauthorized,
        refresh: draft.refresh,
        groups: [...draft.groups].sort(),
        ...(logout !== '' && { backchannel_logout_uri: logout }),
        backchannel_logout_session_required: logout !== '' && draft.logout_session,
        ...(roles.length > 0 && { role_claim: { name: claim, roles } }),
        device_grant: draft.device_grant,
        ...draft.rest,
    };
};
export const draftOf = (one: Application): Draft => ({
    ready: '',
    address: '',
    name: one.client_name ?? '',
    client_id: one.client_id,
    redirects: one.redirect_uris.join('\n'),
    after: one.post_logout_redirect_uris.join('\n'),
    secret: one.token_endpoint_auth_method !== 'none',
    method: one.token_endpoint_auth_method === 'none' ? EMPTY.method : one.token_endpoint_auth_method,
    alg: one.id_token_signed_response_alg,
    pkce_optional: one.pkce_optional,
    preauthorized: one.preauthorized,
    refresh: one.refresh,
    device_grant: one.device_grant,
    groups: [...(one.groups ?? [])],
    logout: one.backchannel_logout_uri ?? '',
    logout_session: one.backchannel_logout_session_required,
    claim: one.role_claim?.name ?? '',
    roles: one.role_claim?.roles ?? [],
    rest: { ...(one.resources?.length && { resources: one.resources }), ...(one.service !== undefined && { service: one.service }) },
});
export const same = (one: Draft, other: Draft): boolean => JSON.stringify([entryOf(one), one.address.trim()]) === JSON.stringify([entryOf(other), other.address.trim()]);

export const freeId = (from: string, rows: readonly Row[]): string => {
    const plain = from.normalize('NFKD').toLowerCase().replace(/\p{M}/gu, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60) || 'application';
    const taken = new Set(rows.map(({ application }) => application?.client_id));
    let free = plain;
    for (let n = 2; taken.has(free); n++) free = `${plain}-${n}`;
    return free;
};
export const begun = (ready: Ready | null, rows: readonly Row[], algorithms: readonly string[]): Draft => {
    if (ready === null) return { ...EMPTY, ready: '', alg: algorithms.includes(EMPTY.alg) ? EMPTY.alg : (algorithms[0] ?? EMPTY.alg) };
    const { application, claim, values } = ready;
    return { ...draftOf(application), ready: application.client_id, client_id: freeId(application.client_id, rows), redirects: '', after: '', logout: '', claim, roles: values.map((value) => ({ group: '', value })) };
};
export const followed = (before: Draft, now: Draft, ready: Ready | null, rows: readonly Row[]): Draft => {
    if (ready === null) return before.name !== now.name && (now.client_id === '' || now.client_id === freeId(before.name, rows)) ? { ...now, client_id: now.name.trim() === '' ? '' : freeId(now.name, rows) } : now;
    const { redirect_uris, post_logout_redirect_uris, backchannel_logout_uri } = ready.application;
    const follow = (had: string, uris: readonly string[]): string => (had === at(uris, before.address) ? at(uris, now.address) : had);
    return { ...now, redirects: follow(now.redirects, redirect_uris), after: follow(now.after, post_logout_redirect_uris), logout: follow(now.logout, backchannel_logout_uri === undefined ? [] : [backchannel_logout_uri]) };
};

export const mended = (row: Row | undefined, algorithms: readonly string[]): boolean => row !== undefined && !row.declared && row.fault !== '' && row.application !== null && algorithms.includes(row.application.id_token_signed_response_alg);

/** Whether saving `draft` gives the application its first secret or takes the one it has. */
export const anew = (row: Row | undefined, draft: Draft): boolean => row !== undefined && row.application !== null && (row.application.token_endpoint_auth_method !== 'none') !== draft.secret;

export const faults = (draft: Draft, offered: readonly string[] = []): string[] => {
    const { client_name = '', client_id, redirect_uris, post_logout_redirect_uris, groups = [], backchannel_logout_uri: logout } = entryOf(draft);
    const roles = draft.roles.map(({ group, value }) => [group.trim(), value.trim()] as const);
    const given = roles.filter(([group]) => group !== '');
    const base = baseOf(draft.address);
    const checks: [string, boolean][] = [
        ['address', !draft.ready || (isAddress(base) && !/[?#]/.test(base))],
        ['name', isLine(client_name)],
        ['redirects', redirect_uris.length > 0 && redirect_uris.length <= 8 && redirect_uris.every(isAddress)],
        ['group', groups.length <= 32 && groups.every(isGroup)],
        ['client-id', /^[!-~]{1,255}$/.test(client_id)],
        ['after', post_logout_redirect_uris.length <= 8 && post_logout_redirect_uris.every(isAddress)],
        ['logout', logout === undefined || isAddress(logout)],
        ['claim', given.length === 0 || /^[!-~]{1,128}$/.test(draft.claim.trim())],
        ...roles.flatMap(([group, value], i): [string, boolean][] => [
            [`role-${i}-group`, group === '' ? value === '' || offered.includes(value) : isGroup(group) && roles.findIndex(([one]) => one === group) === i],
            [`role-${i}-value`, group === '' || (value !== '' && isLine(value))],
        ]),
    ];
    return checks.filter(([, right]) => !right).map(([field]) => field);
};
export const fieldOf = (member: string): string =>
    ({ client_id: 'client-id', client_name: 'name', redirect_uris: 'redirects', post_logout_redirect_uris: 'after', token_endpoint_auth_method: 'method', id_token_signed_response_alg: 'alg', groups: 'group', backchannel_logout_uri: 'logout', backchannel_logout_session_required: 'logout', role_claim: 'claim' })[member] ?? '';
export const partOf = (draft: Draft, field: string): unknown => {
    const [, i, part] = /^role-(\d+)-(group|value)$/.exec(field) ?? [];
    if (i !== undefined) return draft.roles[Number(i)]?.[part as keyof Role];
    if (field === 'claim') return [draft.claim, draft.roles];
    if (field === 'logout') return [draft.logout, draft.logout_session];
    return field === 'group' ? draft.groups : draft[field.replace('-', '_') as keyof Draft];
};

export const groupsOf = ({ rows, people }: Pick<Shown, 'rows' | 'people'>): string[] => [...new Set([...rows.flatMap(({ application }) => application?.groups ?? []), ...(people ?? []).flatMap(({ groups }) => groups)])].sort();
export const affected = (people: readonly Known[], groups: readonly string[]): number => people.filter((one) => one.in && one.groups.some((group) => groups.includes(group))).length;

export type Word = { text: string; code: boolean };
export const stepsOf = (steps: string, address: string, issuer: string): Word[][] =>
    steps.split(/(?<=\.) (?=[A-Z])/).map((sentence) => {
        const words: Word[] = [];
        const add = (text: string, code: boolean): void => {
            const last = words.at(-1);
            if (text === '') return;
            if (last !== undefined && last.code === code && !code) last.text += text;
            else words.push({ text, code });
        };
        let from = 0;
        for (const { 0: word, index } of sentence.matchAll(/(?:[^\s"]|"[^"]*")+/g)) {
            const [, open = '', bare = '', close = ''] = /^([(]*)(.*?)([.,:;)]*)$/s.exec(word) ?? [];
            const code = bare.length > 1 && /[{=_]|^\/./.test(bare);
            if (!code) continue;
            add(sentence.slice(from, index) + open, false);
            add(put(bare, address, issuer), true);
            from = index + word.length - close.length;
        }
        add(sentence.slice(from), false);
        return words;
    });

const texts = (json: unknown, name: string): string[] =>
    list(json, name, (one) => {
        if (typeof one !== 'string') throw new TypeError(name);
        return one;
    });
const maybe = <T>(json: unknown, name: string, read: (json: unknown, name: string) => T): { [name: string]: T } => (member(json, name) === undefined ? {} : { [name]: read(json, name) });
const applicationIn = (one: unknown): Application => {
    const flags = (name: string): boolean => member(one, name) !== undefined && flag(one, name);
    return {
        client_id: text(one, 'client_id'),
        ...maybe(one, 'client_name', text),
        redirect_uris: texts(one, 'redirect_uris'),
        post_logout_redirect_uris: texts(one, 'post_logout_redirect_uris'),
        token_endpoint_auth_method: text(one, 'token_endpoint_auth_method'),
        id_token_signed_response_alg: text(one, 'id_token_signed_response_alg'),
        pkce_optional: flags('pkce_optional'),
        preauthorized: flags('preauthorized'),
        refresh: flags('refresh'),
        ...maybe(one, 'groups', texts),
        ...maybe(one, 'resources', (json, name) => list(json, name, (one) => one)),
        ...maybe(one, 'backchannel_logout_uri', text),
        backchannel_logout_session_required: flags('backchannel_logout_session_required'),
        ...maybe(one, 'role_claim', (json, name) => {
            const claim = member(json, name);
            return { name: text(claim, 'name'), roles: list(claim, 'roles', (role) => ({ group: text(role, 'group'), value: text(role, 'value') })) };
        }),
        device_grant: flags('device_grant'),
        ...maybe(one, 'service', text),
    };
};
const orNull = <T>(read: () => T): T | null => {
    try {
        return read();
    } catch {
        return null;
    }
};
const entersIn = (one: unknown): Row['enters'] => {
    const enters = member(one, 'enters');
    if (enters !== undefined && enters !== 'groups' && enters !== 'nobody' && enters !== 'everybody') throw new TypeError('enters');
    return enters ?? null;
};

export const listOf = (json: unknown): Pick<Shown, 'rows' | 'algorithms' | 'devices' | 'issuer'> & { version: number | null } | null =>
    orNull(() => ({
        version: member(json, 'version') === undefined ? null : count(json, 'version'),
        rows: list(json, 'applications', (one) => ({
            id: id(one),
            declared: flag(one, 'declared'),
            enters: entersIn(one),
            application: member(one, 'application') === undefined ? null : applicationIn(member(one, 'application')),
            fault: member(one, 'fault') === undefined ? '' : text(member(one, 'fault'), 'detail'),
        })),
        algorithms: texts(json, 'algorithms'),
        devices: flag(json, 'device_grant'),
        issuer: text(json, 'issuer'),
    }));

export const readyOf = (json: unknown): Ready[] | null =>
    orNull(() => {
        const always = text(json, 'always');
        return list(json, 'applications', (one) => {
            const roles = member(one, 'role_claim');
            return { application: applicationIn(member(one, 'application')), claim: roles === undefined ? '' : text(roles, 'name'), values: roles === undefined ? [] : texts(roles, 'values'), kept: roles !== undefined && flag(roles, 'kept'), steps: `${text(one, 'steps')} ${always}`, tried: flag(one, 'tried') };
        });
    });

export const untoldOf = (json: unknown): Untold[] | null =>
    orNull(() => list(json, 'untold', (one) => ({ client_id: text(one, 'client_id'), account: text(one, 'account'), at: count(one, 'at'), why: text(one, 'why') === 'refused' ? 'refused' : 'unreached' })));

export const secretIn = (json: unknown): string => orNull(() => text(json, 'secret')) ?? '';
export const madeOf = (json: unknown): string | null => orNull(() => id(json));
