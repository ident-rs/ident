import { member } from './answer.ts';
import { count, flag, id, list, openedIn, passkeyOf, text } from './own.ts';
import type { Opened, Passkey } from './own.ts';

/**
 * `seen` is when they were last here, and `invited` until when their invitation opens; null where the host does not know.
 * `ways` is null until this one person is read, and `unread` if that failed.
 */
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
    seen: number | null;
    invited: number | null;
    ways: { passkeys: Passkey[]; codes_left: number; locked: number | null } | 'unread' | null;
};

export type Live = Omit<Opened, 'current'>;

/** `actor` is null for the operator's command. `asked` is there when an administrator set out to do something to another. */
export type Entry = { at: number; event: string; actor: string | null; client: string; asked: { action: string; target: string } | null };

/** One that is `missing` has an entry and no account: its invitation or its deletion was cut short. */
export type Row = { id: string; username: string; person: Person | null; read: 'done' | 'missing' | 'unread' };

export type Me = { id: string; name: string; username: string; admin: boolean; passkey: boolean; pair: boolean };

/** `at` is the second in which the last one was made, or null. */
export type Backup = { is: 'reading' | 'unread' | 'off' | 'none' | 'overdue' | 'made'; at: number | null };

export type Place = { at: 'list' | 'invite' | 'messages' | 'person'; id: string };

export type Part = 'access' | 'sign-in' | 'history' | 'account';

export const LIST: Place = { at: 'list', id: '' };

/** Null for a fragment that names none, as the link that skips to the content has. */
export const placeOf = (address: string): Place | null => {
    const [hash = ''] = new URL(address).hash.split('&');
    if (hash === '' || hash === '#people') return LIST;
    if (hash === '#invite') return { at: 'invite', id: '' };
    if (hash === '#messages') return { at: 'messages', id: '' };
    const person = /^#person=([A-Za-z0-9_-]+)$/.exec(hash)?.[1];
    return person === undefined ? null : { at: 'person', id: person };
};

export const hashOf = ({ at, id: of }: Place): string => (at === 'person' ? `#person=${of}` : at === 'list' ? '#people' : `#${at}`);

export const isGroup = (typed: string): boolean => /^[a-z][a-z0-9-]{0,31}$/.test(typed);

export const sameGroups = (one: Iterable<string>, other: Iterable<string>): boolean => [...one].sort().join(' ') === [...other].sort().join(' ');

const startOf = (day: string, after: number): number | null => {
    const [, year, month, date] = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day) ?? [];
    const start = new Date(Number(year), Number(month) - 1, Number(date) + after).getTime() / 1000;
    return Number.isNaN(start) ? null : start;
};
/** The first second of `day`, where the administrator is. Null for a text that is no day. */
export const beginOf = (day: string): number | null => startOf(day, 0);
/** That of the day after it. */
export const endOf = (day: string): number | null => startOf(day, 1);

/** What a field of a day says while it is half typed. */
export const HALF = '?';
/** Whether an end is to come, and the host takes it. */
export const isAhead = (end: number | null): end is number => end !== null && end * 1000 > Date.now() && end <= 100_000_000_000;

export const isOver = ({ end }: Person): boolean => end !== null && end * 1000 <= Date.now();

export const statusOf = ({ held, standing }: Person): Person['standing'] | 'held' => (held ? 'held' : standing);

export const hasJoined = ({ standing, passkey, pair }: Person): boolean => standing !== 'pending' && (pair || passkey);

export const dayOf = (end: number): string => {
    const last = new Date((end - 1) * 1000);
    return [String(last.getFullYear()).padStart(4, '0'), ...[last.getMonth() + 1, last.getDate()].map((part) => String(part).padStart(2, '0'))].join('-');
};

export const orNull = <T>(read: () => T): T | null => {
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
export const wordsIn = (json: unknown, name: string): string[] =>
    list(json, name, (one) => {
        if (typeof one !== 'string') throw new TypeError(name);
        return one;
    });

export const meOf = (json: unknown): Me | null =>
    orNull(() => ({ id: id(json), name: text(json, 'name'), username: text(json, 'username'), admin: isAdmin(json), passkey: list(json, 'passkeys', passkeyOf).length > 0, pair: flag(json, 'pair') }));

const orNot = (json: unknown, name: string): number | null => (member(json, name) === undefined ? null : count(json, name));
const sharedOf = (json: unknown): Omit<Person, 'passkey' | 'codes' | 'ways'> => ({
    id: id(json),
    username: text(json, 'username'),
    email: text(json, 'email'),
    proof: proofOf(json),
    name: text(json, 'name'),
    admin: isAdmin(json),
    standing: standingOf(json),
    held: member(json, 'held') !== undefined && flag(json, 'held'),
    end: orNot(json, 'end'),
    groups: wordsIn(json, 'groups'),
    pair: flag(json, 'pair'),
    seen: orNot(json, 'seen'),
    invited: orNot(json, 'invited_until'),
});
const rowOf = (json: unknown): Row => {
    const named = { id: id(json), username: text(json, 'username') };
    const fault = member(json, 'fault');
    if (fault === 'missing' || fault === 'unread') return { ...named, person: null, read: fault };
    return { ...named, person: { ...sharedOf(json), passkey: flag(json, 'passkey'), codes: flag(json, 'codes'), ways: null }, read: 'done' };
};

export const pageOf = (json: unknown): { users: Row[]; next: number | null } | null =>
    orNull(() => ({ users: list(json, 'users', rowOf), next: orNot(json, 'next') }));

export const personOf = (json: unknown): Person | null =>
    orNull(() => {
        const ways = { passkeys: list(json, 'passkeys', passkeyOf), codes_left: count(json, 'codes_left'), locked: orNot(json, 'locked_until') };
        return { ...sharedOf(json), passkey: ways.passkeys.length > 0, codes: ways.codes_left > 0, ways };
    });

export const liveOf = (json: unknown): Live[] | null =>
    orNull(() => list(json, 'sessions', openedIn));

const orNone = (json: unknown, name: string): string => (member(json, name) === undefined ? '' : text(json, name));

export const pastOf = (json: unknown): { entries: Entry[]; older: number | null } | null =>
    orNull(() => ({
        entries: list(json, 'entries', (one) => ({
            at: count(one, 'at'),
            event: text(one, 'event'),
            actor: member(one, 'actor') === undefined ? null : text(one, 'actor'),
            client: orNone(one, 'application'),
            asked: member(one, 'action') === undefined ? null : { action: text(one, 'action'), target: text(one, 'target') },
        })),
        older: orNot(json, 'next'),
    }));

export const backupOf = (json: unknown): Backup | null =>
    orNull(() => {
        const at = member(json, 'last') === null ? null : count(json, 'last');
        const overdue = flag(json, 'overdue');
        return { is: !flag(json, 'nightly') ? 'off' : at === null ? 'none' : overdue ? 'overdue' : 'made', at };
    });

export const invitedOf = (json: unknown): string | null => orNull(() => id(json));
