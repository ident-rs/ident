import { nameOf } from './entry.ts';
import type { Row } from './entry.ts';
import { statusWord } from './group.ts';
import { ordered } from './listed.ts';
import type { Person } from './people.ts';
import { counted } from './told.ts';

/** The groups that somebody enters it through: null for who cannot enter. */
export const through = (groups: readonly string[], { application, fault }: Row): string[] | null => {
    if (application === null || fault !== '') return null;
    const own = groups.filter((group) => application.groups?.includes(group)).sort();
    return own.length === 0 ? null : own;
};
export const entering = (people: readonly Person[], row: Row): Person[] => people.filter(({ groups }) => through(groups, row) !== null);

const within = (groups: readonly string[], among: readonly string[]): boolean => groups.some((group) => among.includes(group));
/** Who can no longer enter, and who can by then, if the groups `before` become those `after`. */
export const moved = (people: readonly Person[], before: readonly string[], after: readonly string[]): { lost: Person[]; won: Person[] } => ({
    lost: people.filter(({ groups }) => within(groups, before) && !within(groups, after)),
    won: people.filter(({ groups }) => !within(groups, before) && within(groups, after)),
});
export const lostOrWon = (lost: number, won: number): string =>
    [...(lost > 0 ? [`${counted(lost, 'person', 'people')} can no longer enter.`] : []), ...(won > 0 ? [`${counted(won, 'person', 'people')} more can${lost > 0 ? '' : ' enter'}.`] : [])].join(' ');

/** A line for each person, application and group, and one for somebody who can enter nothing. */
export const accessOf = (people: readonly Person[], rows: readonly Row[]): string[][] => [
    ['name', 'username', 'email', 'status', 'application', 'group'],
    ...ordered(people, (one) => one.name, false).flatMap((one) => {
        const own = [one.name, one.username, one.email, statusWord(one)];
        const open = rows.flatMap((row): string[][] => {
            const by = through(one.groups, row);
            const name = row.application === null ? '' : nameOf(row.application);
            return by === null ? [] : by.map((group) => [...own, name, group]);
        });
        return open.length === 0 ? [[...own, '', '']] : open;
    }),
];
