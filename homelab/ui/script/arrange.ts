import { hashOf, hasJoined, isGroup, isOver, statusOf } from './people.ts';
import type { Place, Row } from './people.ts';

export const WORDS = {
    status: ['held', 'active', 'pending', 'disabled', 'ended'],
    role: ['admin', 'member'],
    care: ['soon', 'codes', 'cut'],
} as const;
export type Kind = keyof typeof WORDS | 'group';
export const KINDS: readonly Kind[] = ['status', 'role', 'care', 'group'];

/** Whoever is in no group. No group has this name. */
export const NONE = '-';
/** The entries without an account. No group has this name either. */
export const GONE = '!';

export const COLUMNS = ['name', 'groups', 'status'] as const;
export type Column = (typeof COLUMNS)[number];
export const WAYS = ['group', 'status', 'role'] as const;
export type Way = (typeof WAYS)[number] | 'none';

export type Choice = Readonly<Record<Kind, readonly string[]>> & { readonly find: string; readonly by: Way; readonly sort: Column; readonly down: boolean };

export const PLAIN: Choice = { find: '', status: [], role: [], care: [], group: [], by: 'none', sort: 'name', down: false };

const SOON = 14 * 24 * 3600;

export const wordsOf = ({ person, read }: Row, kind: Kind): readonly string[] => {
    if (person === null) return kind === 'care' && read === 'missing' ? ['cut'] : [];
    if (kind === 'status') return [statusOf(person)];
    if (kind === 'role') return [person.admin ? 'admin' : 'member'];
    if (kind === 'group') return person.groups.length === 0 ? [NONE] : person.groups;
    const soon = person.end !== null && !isOver(person) && person.standing !== 'disabled' && person.end - Date.now() / 1000 < SOON;
    return [...(soon ? ['soon'] : []), ...(hasJoined(person) && !person.codes ? ['codes'] : [])];
};

const isFound = ({ username, person }: Row, find: string): boolean => {
    const part = find.trim().toLowerCase();
    return [username, person?.name ?? '', person?.email ?? '', ...(person?.groups ?? [])].some((one) => one.toLowerCase().includes(part));
};

export const isNarrow = (choice: Choice): boolean => choice.find.trim() !== '' || KINDS.some((kind) => choice[kind].length > 0);

export const narrowed = (rows: readonly Row[], choice: Choice, but?: Kind): Row[] => {
    const kinds = KINDS.filter((kind) => kind !== but && choice[kind].length > 0);
    return rows.filter((row) => isFound(row, choice.find) && kinds.every((kind) => wordsOf(row, kind).some((word) => choice[kind].includes(word))));
};

const inOrder = (kind: Kind, words: Iterable<string>): string[] => {
    const known: readonly string[] = kind === 'group' ? [] : WORDS[kind];
    const rank = (word: string): number => (word === NONE ? 1 : known.indexOf(word));
    return [...words].sort((one, other) => rank(one) - rank(other) || (one < other ? -1 : 1));
};

export const offered = (rows: readonly Row[], choice: Choice, kind: Kind): Map<string, number> => {
    const read = rows.filter((row) => row.person !== null || row.read === 'missing');
    const has = Map.groupBy(read.flatMap((row) => wordsOf(row, kind)), (word) => word);
    const words = new Set([...choice[kind], ...[...has].filter(([, all]) => all.length < read.length).map(([word]) => word)]);
    const counts = new Map(inOrder(kind, words).map((word) => [word, 0]));
    for (const row of narrowed(rows, choice, kind)) for (const word of wordsOf(row, kind)) if (counts.has(word)) counts.set(word, (counts.get(word) ?? 0) + 1);
    return counts;
};

const { compare } = new Intl.Collator([], { numeric: true });

export const sorted = (rows: readonly Row[], { sort, down }: Pick<Choice, 'sort' | 'down'>): Row[] => {
    const nameOf = ({ username, person }: Row): string => person?.name ?? username;
    const statuses: readonly string[] = WORDS.status;
    const groups = ({ person }: Row): string => [...(person?.groups ?? [])].sort().join(' ') || '\uffff';
    const status = ({ person }: Row): number => (person === null ? statuses.length : statuses.indexOf(statusOf(person)));
    const by = {
        name: (one: Row, other: Row) => compare(nameOf(one), nameOf(other)),
        groups: (one: Row, other: Row) => (groups(one) < groups(other) ? -1 : groups(one) > groups(other) ? 1 : 0),
        status: (one: Row, other: Row) => status(one) - status(other),
    }[sort];
    return [...rows].sort((one, other) => by(one, other) * (down ? -1 : 1) || compare(nameOf(one), nameOf(other)));
};

/** Somebody in two groups is under both, but only under the chosen ones while groups are chosen. */
export const sectionsOf = (rows: readonly Row[], choice: Choice): [word: string, rows: Row[]][] => {
    const { by } = choice;
    if (by === 'none') return [['', [...rows]]];
    const under = (row: Row): readonly string[] => wordsOf(row, by).filter((word) => choice[by].length === 0 || choice[by].includes(word));
    const sections: [string, Row[]][] = inOrder(by, new Set(rows.flatMap(under))).map((word) => [word, rows.filter((row) => under(row).includes(word))]);
    const others = rows.filter((row) => under(row).length === 0);
    const last: [string, Row[]][] = [
        [GONE, others.filter(({ read }) => read === 'missing')],
        ['', others.filter(({ read }) => read !== 'missing')],
    ];
    return [...sections, ...last.filter(([, of]) => of.length > 0)];
};

export const twiceIn = (sections: ReturnType<typeof sectionsOf>): number => {
    const times = Map.groupBy(sections.flatMap(([, rows]) => rows), ({ id }) => id);
    return [...times.values()].filter(({ length }) => length > 1).length;
};

export const addressOf = (place: Place, choice: Choice): string =>
    [
        hashOf(place),
        ...KINDS.filter((kind) => choice[kind].length > 0).map((kind) => `${kind}=${choice[kind].join(',')}`),
        ...(choice.by === 'none' ? [] : [`by=${choice.by}`]),
        ...(choice.sort === 'name' && !choice.down ? [] : [`sort=${choice.down ? '-' : ''}${choice.sort}`]),
        ...(choice.find === '' ? [] : [`find=${encodeURIComponent(choice.find)}`]),
    ].join('&');

export const choiceOf = (address: string): Choice => {
    const said = new URLSearchParams(new URL(address).hash.slice(1));
    const words = (kind: Kind): string[] => {
        const known: readonly string[] | null = kind === 'group' ? null : WORDS[kind];
        return [...new Set((said.get(kind) ?? '').split(','))].filter((word) => (known === null ? word === NONE || isGroup(word) : known.includes(word)));
    };
    const [, down, column] = /^(-?)(.*)$/.exec(said.get('sort') ?? '') ?? [];
    const sort = COLUMNS.find((one) => one === column);
    return {
        find: said.get('find') ?? '',
        status: words('status'),
        role: words('role'),
        care: words('care'),
        group: words('group'),
        by: WAYS.find((way) => way === said.get('by')) ?? 'none',
        sort: sort ?? 'name',
        down: sort !== undefined && down === '-',
    };
};
