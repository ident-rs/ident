import { member } from './answer.ts';
import type { Confirmation } from './confirm.ts';
import type { By } from './differs.ts';
import { count, flag, list, text } from './own.ts';
import { beginOf, endOf, orNull, wordsIn } from './people.ts';
import type { Me, Person } from './people.ts';

export type Who = { kind: 'administrator' | 'person' | 'operator' | 'machine'; id: string; username: string; browser: string; client_id: string };
export type To = 'everybody' | { groups: string[]; people: string[] };
/** What is null was not there, or is not told. */
export type Change =
    | { what: 'groups'; old: string[] | null; new: string[] | null }
    | { what: 'name' | 'role'; old: string | null; new: string | null }
    | { what: 'last-day'; old: number | null; new: number | null }
    | { what: 'to'; to: To }
    | { what: 'session' }
    | { what: 'keys'; kids: string[]; leaked: boolean }
    | { what: 'backup'; at: number }
    | { what: 'setting'; name: string };
/** One without an `end` was set out, and nobody knows whether it was done. */
export type Entry = { act: string; at: number; who: Who; on: { kind: string; id: string; name: string }; reference: string; changes: Change[]; end: { at: number; why: string | null } | null };
/** A place in the log. Its entry can be gone, or be one that the host cannot read. */
export type Line = { number: number; entry: Entry } | { number: number; lost: 'missing' | 'unread' };
export type Page = { lines: Line[]; next: number | null };
/** What the log is narrowed to; a text that is empty asks for nothing. The days are those of the administrator. */
export type Filter = { person: string; kind: string; thing: string; act: string; from: string; until: string };
export const ALL: Filter = { person: '', kind: '', thing: '', act: '', from: '', until: '' };

const orNone = <T>(json: unknown, name: string, read: (json: unknown, name: string) => T): T | null => (member(json, name) === undefined ? null : read(json, name));
const word = (json: unknown, name: string): string => orNone(json, name, text) ?? '';
const WHO: readonly string[] = ['administrator', 'person', 'operator', 'machine'] satisfies Who['kind'][];
const whoIn = (json: unknown): Who => {
    const kind = text(json, 'kind');
    if (!WHO.includes(kind)) throw new TypeError('who');
    return { kind: kind as Who['kind'], id: word(json, 'id'), username: word(json, 'username'), browser: word(json, 'browser'), client_id: word(json, 'client_id') };
};
const toIn = (to: unknown): To => {
    if (to === 'everybody') return to;
    const [group, person, several] = ['group', 'person', 'several'].map((name) => member(to, name));
    if (typeof group === 'string') return { groups: [group], people: [] };
    if (typeof person === 'string') return { groups: [], people: [person] };
    return { groups: wordsIn(several, 'groups'), people: wordsIn(several, 'people') };
};
const changeIn = (json: unknown): Change => {
    const what = text(json, 'what');
    if (what === 'groups') return { what, old: orNone(json, 'old', wordsIn), new: orNone(json, 'new', wordsIn) };
    if (what === 'name' || what === 'role') return { what, old: orNone(json, 'old', text), new: orNone(json, 'new', text) };
    if (what === 'last-day') return { what, old: orNone(json, 'old', count), new: orNone(json, 'new', count) };
    if (what === 'to') return { what, to: toIn(member(json, 'to')) };
    if (what === 'session') return { what };
    if (what === 'keys') return { what, kids: wordsIn(json, 'kids'), leaked: flag(json, 'leaked') };
    if (what === 'backup') return { what, at: count(json, 'at') };
    return { what: 'setting', name: text(json, 'name') };
};
const endIn = (json: unknown): Entry['end'] => ({ at: count(json, 'at'), why: text(json, 'how') === 'done' ? null : word(json, 'why') });
const lineIn = (json: unknown): Line => {
    const number = count(json, 'number');
    const lost = member(json, 'lost');
    if (lost !== undefined) return { number, lost: lost === 'missing' ? lost : 'unread' };
    const [on, end] = [member(json, 'on'), member(json, 'end')];
    return {
        number,
        entry: {
            act: text(json, 'act'), at: count(json, 'at'), who: whoIn(member(json, 'who')), on: { kind: text(on, 'kind'), id: word(on, 'id'), name: word(on, 'name') },
            reference: word(json, 'request'), changes: member(json, 'changes') === undefined ? [] : list(json, 'changes', changeIn), end: end === undefined ? null : endIn(end),
        },
    };
};
export const pageOf = (json: unknown): Page | null => orNull(() => ({ lines: list(json, 'entries', lineIn), next: orNone(json, 'next', count) }));

/** A day, or none. One that is half typed is neither yet, and so is a year of which only the first digits stand. */
export const isWhole = (day: string): boolean => day === '' || (day.startsWith('2') && beginOf(day) !== null);
/** Where the host is asked. `before` and `since` are numbers of entries. */
export const pathOf = ({ from, until, ...filter }: Filter, { before = null, since = null }: { before?: number | null; since?: number | null } = {}): string => {
    const end = endOf(until);
    const all = Object.entries({ ...filter, from: beginOf(from), until: end === null ? null : end - 1, before, since }).filter(([, value]) => value !== null && value !== '');
    return `/api/v1/admin/history${all.length === 0 ? '' : `?${all.map(([name, value]) => `${name}=${value}`).join('&')}`}`;
};

/** Where the log is looked at. Another page leads here too, for what it shows. */
export const hashOf = (open: number | null, filter: Partial<Filter> = {}): string =>
    [open === null ? '#history' : `#entry=${open}`, ...Object.entries(filter).filter(([, value]) => value !== '').map(([name, value]) => `${name}=${value}`)].join('&');
export const historyOf = (filter: Partial<Filter>): string => `/history${hashOf(null, filter)}`;

/** Who changed a thing since the log stood at `since`, but for `me`. Null where the log does not tell, or several did. */
const changerOf = async (ask: Confirmation['ask'], thing: Partial<Filter>, since: number, { me, people }: { me: Me | null; people: readonly Person[] }): Promise<By> => {
    let other: Who | null = null;
    for (let before: number | null = null; ; ) {
        const answer = await ask('GET', pathOf({ ...ALL, ...thing }, { before, since }));
        const page = 'body' in answer ? pageOf(answer.body) : null;
        if (page === null) return null;
        for (const line of page.lines) {
            if (!('entry' in line)) continue;
            const { who, end } = line.entry;
            if (end === null || end.why !== null || who.username === '' || who.id === me?.id) continue;
            if (other !== null && other.id !== who.id) return null;
            other = who;
        }
        if (page.next === null) return other && { name: people.find(({ id }) => id === other?.id)?.name ?? other.username };
        before = page.next;
    }
};
type Ports = { ask: Confirmation['ask']; now: () => { theirs: unknown; over: unknown; by: By; me: Me | null; people: readonly Person[] }; tell: (more: { by: By }) => void };
/** To be told of each reading of what is edited, and how far the log had come by then. Once the reading shows another version, the page says whose it is. */
export const naming = ({ ask, now, tell }: Ports): ((thing: Partial<Filter>, since: number | null) => Promise<void>) => {
    let begun: number | null = null;
    return async (thing, since) => {
        const { theirs, over, by: had } = now();
        if (theirs === null) begun = since;
        if (theirs === null && over === null && had !== null) tell({ by: null });
        if (theirs === null || begun === null) return;
        const by = await changerOf(ask, thing, begun, now());
        if (now().theirs === theirs) tell({ by });
    };
};
