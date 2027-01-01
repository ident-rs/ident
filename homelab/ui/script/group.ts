import type { Reason } from './administering.ts';
import { member } from './answer.ts';
import type { Confirmation } from './confirm.ts';
import { everyone } from './everyone.ts';
import { count, flag, id, list, text } from './own.ts';
import { isGroup, orNull, statusOf } from './people.ts';
import type { Person, Row } from './people.ts';
import { counted } from './told.ts';

export type Use = { id: string; name: string; only: boolean };
/** The group `opens` it or has a `role` in it, or both. It is `only` where no other group opens it. */
export type Application = Use & { opens: boolean; role: boolean };
/** One that is not `defined` is only a name that somebody holds. One that is `declared` stands in the applications file. */
export type Group = { name: string; defined: boolean; declared: boolean; people: number; services: Use[]; applications: Application[]; messages: number };
/** `partly` says that some people could not be read, and `version` is what the host is told of the list that a change was made on. While people are `following`, the last rename or removal has not reached all of them. */
export type World = { groups: Group[]; version: string; following: boolean; people: Person[]; partly: boolean };

export const GROUPS = '/api/v1/admin/groups';

const groupOf = (json: unknown): Group => {
    const named = (one: unknown): Use => ({ id: id(one), name: text(one, 'name'), only: flag(one, 'only') });
    return {
        name: text(json, 'name'),
        defined: flag(json, 'defined'),
        declared: flag(json, 'declared'),
        people: list(json, 'members', String).length,
        services: list(json, 'services', named),
        applications: list(json, 'applications', (one) => ({ ...named(one), opens: flag(one, 'opens'), role: flag(one, 'role') })),
        messages: count(json, 'messages'),
    };
};
/** Each page has every group, and as its members those among the people of that page. The version is that of the first, so that what changed from one page to the next is refused. */
export const groupsIn = (pages: readonly unknown[]): { version: string; following: boolean; groups: Group[] } | null =>
    orNull(() => {
        const all = new Map<string, Group>();
        for (const one of pages.flatMap((page) => list(page, 'groups', groupOf))) all.set(one.name, { ...one, people: one.people + (all.get(one.name)?.people ?? 0) });
        return { version: text(pages[0], 'version'), following: pages.some((page) => member(page, 'following') === true), groups: [...all.values()].sort((a, b) => (a.name < b.name ? -1 : 1)) };
    });

/** Every group and every person, or why they could not be read. */
export const groupsAndPeople = async (ask: Confirmation['ask']): Promise<(World & { lost: Row[] }) | Reason> => {
    const all = await everyone(ask, GROUPS);
    if ('refusal' in all) return all.refusal.reason;
    const list = groupsIn(all.pages);
    return list === null ? 'failed' : { ...list, people: all.people, lost: all.lost, partly: !all.whole };
};

export const definedOf = ({ groups }: Pick<World, 'groups'>): Group[] => groups.filter(({ defined }) => defined);
export const peopleIn = ({ people }: Pick<World, 'people'>, name: string): Person[] => people.filter(({ groups }) => groups.includes(name));
export const namesOf = (all: readonly { name: string }[]): string => all.map(({ name }) => name).join(', ');

export const STATUS = { active: 'Active', pending: 'Invited', disabled: 'Off', ended: 'Ended', held: 'Held' } as const;
export const statusWord = (one: Person): string => STATUS[statusOf(one)];

export const inside = (all: readonly Person[]): string => {
    const not = all.filter((one) => statusOf(one) !== 'active').length;
    return not === 0 ? '' : `, ${not} of them cannot sign in now`;
};
export const heldBefore = ({ groups }: Pick<World, 'groups'>, name: string): string => {
    const n = groups.find((one) => one.name === name && !one.defined)?.people ?? 0;
    return n === 0 ? '' : `${counted(n, 'account holds', 'accounts hold')} this name already and ${n === 1 ? 'is' : 'are'} in the group at once.`;
};

export const GROUP_RULE = 'Small letters, digits and -, a letter first, at most 32.';
/** With the group that is typed beside them, or null if that can be the name of none. */
export const joined = (groups: readonly string[], typed: string): string[] | null => {
    const name = typed.trim();
    return name === '' ? [...groups] : isGroup(name) ? [...new Set([...groups, name])] : null;
};
/** One that is `missing` is held by name only. A person has a `name` besides. */
export type Option = { id: string; small: string; missing?: boolean; name?: string };
/** The groups that can be picked, and those that are picked already. */
export const options = (world: Pick<World, 'groups' | 'partly'>, picked: readonly string[] = [], had: readonly string[] = []): Option[] => {
    const defined = definedOf(world).map(({ name, people }): Option => ({ id: name, small: world.partly ? '' : counted(people, 'person', 'people') }));
    const others = picked.filter((name) => !defined.some(({ id }) => id === name)).map((name): Option =>
        (had.includes(name) ? { id: name, small: 'No such group, opens nothing', missing: true } : { id: name, small: ['New. It is made when you save.', heldBefore(world, name)].filter(Boolean).join(' ') }));
    return [...defined, ...others].sort((a, b) => (a.id < b.id ? -1 : 1));
};
