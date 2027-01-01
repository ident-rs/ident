import { moved } from './access.ts';
import type { Reason } from './administering.ts';
import type { Answer } from './api.ts';
import { acting, CHANGED } from './many.ts';
import type { Acting, Chosen as Of, Outcome, Running, Step } from './many.ts';
import type { Person } from './people.ts';
import { counted } from './told.ts';
import type { Said } from './told.ts';

/** What is done to the groups of all that is chosen in a list. */
export type Turn = { how: 'add' | 'remove'; groups: string[] };
export type Many = Running & Turn;
export type Chosen = Of<Many>;

const MOST = 32;
export const MANY = { groups: 'At most 32 groups.', already: 'It was so already.', changed: CHANGED } as const;

export const turned = (groups: readonly string[], { how, groups: those }: Turn): string[] => (how === 'add' ? [...new Set([...groups, ...those])].sort() : groups.filter((one) => !those.includes(one)));
/** The first eight of many names. */
export const fewOf = (all: readonly { name: string }[]): string => `${all.slice(0, 8).map(({ name }) => name).join(', ')}${all.length > 8 ? ` and ${all.length - 8} more` : ''}`;
/** How many people lose one or more of those that have these groups, and how many come to more of them. */
export const movedBy = (people: readonly Person[], all: readonly (readonly string[])[], turn: Turn): { lost: number; won: number } => {
    const each = all.map((groups) => moved(people, groups, turned(groups, turn)));
    return { lost: new Set(each.flatMap(({ lost }) => lost)).size, won: new Set(each.flatMap(({ won }) => won)).size };
};
export const movedWords = ({ lost, won }: { lost: number; won: number }, more: string): string =>
    [...(lost > 0 ? [`${counted(lost, 'person loses', 'people lose')} one or more of them.`] : []), ...(won > 0 ? [`${counted(won, 'person', 'people')} can ${more} more of them.`] : [])].join(' ') || 'Nobody loses or gains one of them.';

/** One of them as it is now, and how the host is told of its new groups. `bare` is said where it has none any more. */
export type Found = { groups: readonly string[]; send: (groups: string[]) => Promise<Answer>; bare: string };
export const stepOf = (one: Found, turn: Turn, most = MOST): Step | Outcome => {
    const groups = turned(one.groups, turn);
    if (groups.length === one.groups.length) return { is: 'done', says: MANY.already };
    if (groups.length > most) return { is: 'left', says: `At most ${most} groups.` };
    return { send: () => one.send(groups), says: groups.length === 0 ? one.bare : '' };
};
type Ports = {
    now: () => Chosen & { working: boolean };
    tell: (more: Partial<Chosen> & { working?: boolean; said?: Said | null }) => void;
    ending: (reason: Reason) => boolean;
    /** `again` is so after a change that was overtaken or had no answer. */
    find: (id: string, again: boolean) => Promise<Found | Outcome>;
};
export type Regrouping = Omit<Acting<Many>, 'gather'> & { gather: (all: readonly { id: string; name: string }[]) => void };
export const regrouping = ({ find, ...ports }: Ports): Regrouping => {
    const many = acting<Many>({
        ...ports,
        can: ({ groups }) => groups.length > 0,
        step: async (id, turn, again) => {
            const one = await find(id, again);
            if (typeof one === 'string' || !('send' in one)) return one;
            return stepOf(one, turn);
        },
    });
    return { ...many, gather: (all) => many.gather(all, { how: 'add', groups: [] }) };
};
