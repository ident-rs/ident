import { counted } from './told.ts';

/** Every word that is asked for is somewhere in the text, in any order. */
export const found = <T>(rows: readonly T[], text: (one: T) => string, asked: string): T[] => {
    const words = asked.toLocaleLowerCase('en').split(/\s+/).filter(Boolean);
    return rows.filter((one) => words.every((word) => text(one).toLocaleLowerCase('en').includes(word)));
};
export const ordered = <T>(rows: readonly T[], by: ((one: T) => string) | undefined, down: boolean): T[] =>
    by === undefined ? [...rows] : rows.toSorted((a, b) => by(a).localeCompare(by(b), 'en', { sensitivity: 'base', numeric: true }) * (down ? -1 : 1));
export const shownOf = (shown: number, all: number, one: string, more: string): string => (shown === all ? counted(all, one, more) : `${shown} of ${counted(all, one, more)}`);

/** What is moved in a list that somebody has arranged: a row, or a section with all in it. */
export type Moved = { id: string } | { heading: string };
/** `at` counts the others of the section that a row goes into, or the other sections. */
export type Spot = { heading: string; at: number };
/** Where it goes if it is let go over a row, or over the head of a section, in the upper half or `below`. None where that is itself. */
export const spotOf = (sections: readonly (readonly [heading: string, ids: readonly string[]])[], moved: Moved, over: { heading: string; id?: string }, below: boolean): Spot | null => {
    if ('heading' in moved) {
        const at = sections.filter(([heading]) => heading !== moved.heading).findIndex(([heading]) => heading === over.heading);
        return at < 0 ? null : { heading: over.heading, at: at + Number(below) };
    }
    if (over.id === moved.id) return null;
    const rest = sections.find(([heading]) => heading === over.heading)?.[1].filter((id) => id !== moved.id) ?? [];
    return { heading: over.heading, at: over.id === undefined ? 0 : rest.indexOf(over.id) + Number(below) };
};
