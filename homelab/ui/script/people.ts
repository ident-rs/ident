import { member } from './api.ts';
import type { Refusal } from './api.ts';
import type { Row as Applied } from './entry.ts';
import { count, flag, id, list, methodOf, passkeyOf, text } from './own.ts';
import type { Passkey, Session } from './own.ts';

/** `ways` is null until this one person is read. */
export type Person = {
    id: string;
    username: string;
    email: string;
    proof: 'mailed' | 'vouched' | 'none';
    name: string;
    admin: boolean;
    standing: 'pending' | 'active' | 'disabled' | 'ended';
    held: boolean;
    end: number | null;
    groups: string[];
    passkey: boolean;
    pair: boolean;
    codes: boolean;
    ways: { passkeys: Passkey[]; codes_left: number } | null;
};

export type Live = Omit<Session, 'current'>;

/** `actor` is null for the operator's command. `asked` is there when an administrator set out to do something to another. */
export type Entry = { at: number; event: string; actor: string | null; client: string; asked: { action: string; target: string } | null };

/** One that is `missing` has an entry and no account: its invitation or its deletion was cut short. */
export type Row = { id: string; username: string; person: Person | null; read: 'waiting' | 'done' | 'missing' | 'unread' };

export type Me = { id: string; name: string; username: string; admin: boolean; passkey: boolean; pair: boolean };

export type Place = { at: 'list' | 'invite' | 'person'; id: string };

export type Part = 'access' | 'sign-in' | 'history' | 'account';

export type Invitee = { username: string; email: string; vouched: boolean; name: string; admin: boolean; groups: string[] };

/** `from` is the groups that others were chosen against, and the `email` of `vouch` is the one the page showed: the host refuses others. */
export type Change =
    | { does: 'groups'; from: string[]; groups: string[] }
    | { does: 'name'; name: string }
    | { does: 'email'; email: string; vouched: boolean }
    | { does: 'vouch'; email: string }
    | { does: 'until'; end: number | null }
    | { does: 'disable' }
    | { does: 'enable' }
    | { does: 'open' }
    | { does: 'end' }
    | { does: 'delete' }
    | { does: 'link' };

export type State =
    | 'loading'
    | 'reading'
    | 'ready'
    | 'partly'
    | 'unread'
    | 'signed-out'
    | 'left'
    | 'forbidden'
    | 'prove'
    | 'waiting'
    | 'checking'
    | 'cancelled'
    | 'rejected'
    | 'unmatched'
    | 'unproven'
    | 'check'
    | 'working'
    | 'sure'
    | 'sure-all'
    | 'opening'
    | 'all-opened'
    | 'partly-opened'
    | 'stopped'
    | 'grouped'
    | 'changed'
    | 'renamed'
    | 'moved'
    | 'vouched'
    | 'readdressed'
    | 'dated'
    | 'undated'
    | 'unchanged'
    | 'disabled'
    | 'enabled'
    | 'enabled-over'
    | 'opened'
    | 'opened-over'
    | 'ended'
    | 'deleted'
    | 'gone'
    | 'linked'
    | 'invited'
    | 'mailed'
    | 'unmailed'
    | 'invite-unmailed'
    | 'unpurged'
    | 'copied'
    | 'uncopied'
    | 'lost'
    | 'link-lost'
    | 'invite-lost'
    | 'taken'
    | 'invite-taken'
    | 'capped'
    | 'last-admin'
    | 'missing'
    | 'malformed'
    | 'off'
    | 'held'
    | 'over'
    | 'busy'
    | 'limited'
    | 'unsure'
    | 'invite-unsure'
    | 'unreachable'
    | 'failed';

/**
 * `about` is the username of a person who is not in sight any more when their change is refused,
 * and `doubt` the change of the person in sight of which nobody knows whether it was done.
 */
export type Fields = Readonly<Record<string, string>>;

/**
 * `next` is the page after those that are loaded, and `older` the number that leads to the entries before `past`.
 * `named` is null when it is not known, and `left` says that the last opening of everybody did not open them all.
 */
export type Shown = {
    me: Me | null;
    listed: boolean;
    rows: readonly Row[];
    next: number | null;
    place: Place;
    part: Part;
    live: Live[] | 'reading' | 'unread';
    past: readonly Entry[] | 'reading' | 'unread';
    older: number | null;
    named: readonly string[] | null;
    applications: readonly Applied[] | 'reading' | 'unread';
    link: string | null;
    sure: boolean;
    all: boolean;
    left: boolean;
    proving: boolean;
    fields: Fields;
};

export type View = 'none' | 'again' | 'proof' | 'people';

export const viewOf = (state: State, { listed, proving }: Pick<Shown, 'listed' | 'proving'>): View => {
    if (state === 'signed-out' || state === 'left' || state === 'forbidden') return 'none';
    if (proving) return 'proof';
    if (listed) return 'people';
    return state === 'loading' || state === 'reading' ? 'none' : 'again';
};

export const GOING: readonly State[] = ['loading', 'working', 'opening', 'waiting', 'checking'];

export const CALM: readonly State[] = [...GOING, 'reading', 'partly', 'unchanged', 'grouped', 'renamed', 'moved', 'vouched', 'dated', 'undated', 'disabled', 'enabled', 'opened', 'all-opened', 'ended', 'deleted', 'gone', 'linked', 'invited', 'mailed', 'copied'];

export const KEPT: Partial<Record<Refusal['reason'], State>> = { 'step-up': 'unproven', taken: 'taken', 'last-admin': 'last-admin', malformed: 'malformed', busy: 'busy', limited: 'limited' };

export const requestOf = (change: Change): [method: string, path: string, done: State, body?: unknown] => {
    switch (change.does) {
        case 'groups':
            return ['PUT', '/groups', 'grouped', { from: change.from, groups: change.groups }];
        case 'name':
            return ['PUT', '/name', 'renamed', { name: change.name }];
        case 'email':
            return ['PUT', '/email', 'moved', { email: change.email, vouched: change.vouched }];
        case 'vouch':
            return ['POST', '/vouch', 'vouched', { email: change.email }];
        case 'until':
            return ['PUT', '/end', change.end === null ? 'undated' : 'dated', { end: change.end }];
        case 'disable':
            return ['POST', '/disable', 'disabled', {}];
        case 'enable':
            return ['POST', '/enable', 'enabled', {}];
        case 'open':
            return ['POST', '/open', 'opened', {}];
        case 'link':
            return ['POST', '/link', 'linked', {}];
        case 'end':
            return ['DELETE', '/sessions', 'ended'];
        case 'delete':
            return ['DELETE', '', 'deleted'];
    }
};

export const LIST: Place = { at: 'list', id: '' };

/** Null for a fragment that names none, as the link that skips to the content has. */
export const placeOf = (address: string): Place | null => {
    const [hash = ''] = new URL(address).hash.split('&');
    if (hash === '' || hash === '#people') return LIST;
    if (hash === '#invite') return { at: 'invite', id: '' };
    const person = /^#person=([A-Za-z0-9_-]+)$/.exec(hash)?.[1];
    return person === undefined ? null : { at: 'person', id: person };
};

export const hashOf = ({ at, id: of }: Place): string => (at === 'person' ? `#person=${of}` : at === 'invite' ? '#invite' : '#people');

export const isGroup = (typed: string): boolean => /^[a-z][a-z0-9-]{0,31}$/.test(typed);

export const knownOf = (rows: readonly Row[]): string[] => [...new Set(rows.flatMap(({ person }) => person?.groups ?? []))].sort();

export const offeredOf = ({ rows, named }: Pick<Shown, 'rows' | 'named'>): string[] => [...new Set([...knownOf(rows), ...(named ?? [])])].sort();

/** None while the services are not known. */
export const strangeOf = (chosen: Iterable<string>, shown: Pick<Shown, 'rows' | 'named'>): string[] => (shown.named === null ? [] : [...chosen].filter((one) => !offeredOf(shown).includes(one)).sort());

/** What is typed stays, unless the person is another one or the host has changed the value. */
export const anew = (before: Person | null, now: Person): { person: boolean; groups: boolean; email: boolean; end: boolean } => {
    const person = before?.id !== now.id;
    return { person, groups: person || !sameGroups(before?.groups ?? [], now.groups), email: person || before?.email !== now.email, end: person || before?.end !== now.end };
};

export const sameGroups = (one: Iterable<string>, other: Iterable<string>): boolean => [...one].sort().join(' ') === [...other].sort().join(' ');

/** The first second of the day after `day`, where the administrator is. Null for a text that is no day. */
export const endOf = (day: string): number | null => {
    const [, year, month, date] = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day) ?? [];
    const end = new Date(Number(year), Number(month) - 1, Number(date) + 1).getTime() / 1000;
    return Number.isNaN(end) ? null : end;
};

export const isOver = ({ end }: Person): boolean => end !== null && end * 1000 <= Date.now();

export const statusOf = ({ held, standing }: Person): Person['standing'] | 'held' => (held ? 'held' : standing);

export const hasJoined = ({ standing, passkey, pair }: Person): boolean => standing !== 'pending' && (pair || passkey);

export const dayOf = (end: number): string => {
    const last = new Date((end - 1) * 1000);
    return [String(last.getFullYear()).padStart(4, '0'), ...[last.getMonth() + 1, last.getDate()].map((part) => String(part).padStart(2, '0'))].join('-');
};

const orNull = <T>(read: () => T): T | null => {
    try {
        return read();
    } catch {
        return null;
    }
};
const standingOf = (json: unknown): Person['standing'] => {
    const value = text(json, 'standing');
    if (value !== 'pending' && value !== 'active' && value !== 'disabled' && value !== 'ended') throw new TypeError('standing');
    return value;
};
const proofOf = (json: unknown): Person['proof'] => {
    const value = text(json, 'email_proof');
    if (value !== 'mailed' && value !== 'vouched' && value !== 'none') throw new TypeError('email_proof');
    return value;
};
const isAdmin = (json: unknown): boolean => text(json, 'role') === 'admin';
export const groupsIn = (json: unknown): string[] =>
    list(json, 'groups', (one) => {
        if (typeof one !== 'string') throw new TypeError('groups');
        return one;
    });

export const meOf = (json: unknown): Me | null =>
    orNull(() => ({ id: id(json), name: text(json, 'name'), username: text(json, 'username'), admin: isAdmin(json), passkey: list(json, 'passkeys', passkeyOf).length > 0, pair: flag(json, 'pair') }));

const sharedOf = (json: unknown): Omit<Person, 'passkey' | 'codes' | 'ways'> => ({
    id: id(json),
    username: text(json, 'username'),
    email: text(json, 'email'),
    proof: proofOf(json),
    name: text(json, 'name'),
    admin: isAdmin(json),
    standing: standingOf(json),
    held: member(json, 'held') !== undefined && flag(json, 'held'),
    end: member(json, 'end') === undefined ? null : count(json, 'end'),
    groups: groupsIn(json),
    pair: flag(json, 'pair'),
});
const rowOf = (json: unknown): Row => {
    const named = { id: id(json), username: text(json, 'username') };
    const fault = member(json, 'fault');
    if (fault === 'missing' || fault === 'unread') return { ...named, person: null, read: fault };
    return { ...named, person: { ...sharedOf(json), passkey: flag(json, 'passkey'), codes: flag(json, 'codes'), ways: null }, read: 'done' };
};

export const pageOf = (json: unknown): { users: Row[]; next: number | null } | null =>
    orNull(() => ({ users: list(json, 'users', rowOf), next: member(json, 'next') === undefined ? null : count(json, 'next') }));

export const personOf = (json: unknown): Person | null =>
    orNull(() => {
        const ways = { passkeys: list(json, 'passkeys', passkeyOf), codes_left: count(json, 'codes_left') };
        return { ...sharedOf(json), passkey: ways.passkeys.length > 0, codes: ways.codes_left > 0, ways };
    });

export const liveOf = (json: unknown): Live[] | null =>
    orNull(() => list(json, 'sessions', (one) => ({ id: id(one), created: count(one, 'created'), last_seen: count(one, 'last_seen'), method: methodOf(one) })));

export const pastOf = (json: unknown): { entries: Entry[]; older: number | null } | null =>
    orNull(() => ({
        entries: list(json, 'entries', (one) => ({
            at: count(one, 'at'),
            event: text(one, 'event'),
            actor: member(one, 'actor') === undefined ? null : text(one, 'actor'),
            client: member(one, 'application') === undefined ? '' : text(one, 'application'),
            asked: member(one, 'action') === undefined ? null : { action: text(one, 'action'), target: text(one, 'target') },
        })),
        older: member(json, 'next') === undefined ? null : count(json, 'next'),
    }));

export const openedOf = (json: unknown): { opened: number; failed: number; next: number | null } | null =>
    orNull(() => ({ opened: count(json, 'opened'), failed: count(json, 'failed'), next: member(json, 'next') === undefined ? null : count(json, 'next') }));

export const invitedOf = (json: unknown): string | null => orNull(() => id(json));
