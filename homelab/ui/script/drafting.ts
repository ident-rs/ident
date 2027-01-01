import { differing, merged } from './differs.ts';
import type { By, Difference, Field, Value } from './differs.ts';
import { GROUP_RULE, joined } from './group.ts';
import type { Said } from './told.ts';

/** Something that is edited. `from` is what the editing began with. */
export type Drafted<T> = {
    from: T;
    draft: T;
    /** The name of a new group that is typed and not added yet. */
    adding: string;
    /** What is wrong, by the field. */
    wrong: Readonly<Record<string, string>>;
    /** What somebody else has saved since, until one of the two is chosen, and how often a press has met it. */
    theirs: T | null;
    /** Who that was. */
    by: By;
    met: number;
    /** What they had saved, where the own version goes on. */
    over: { theirs: T; took: Difference[] } | null;
};
export const begunWith = <T>(from: T): Drafted<T> => ({ from, draft: from, adding: '', wrong: {}, theirs: null, by: null, met: 0, over: null });

/** What is typed stays. Where somebody else has saved meanwhile, it waits for a choice. */
export const metBy = <T>(same: (one: T, other: T) => boolean, { from, draft }: Pick<Drafted<T>, 'from' | 'draft'>, own: T): Partial<Drafted<T>> =>
    (same(draft, from) || same(own, draft) ? { from: own, draft: own, theirs: null, over: null } : { from, draft, theirs: same(own, from) ? null : own });

const THEIRS: Said = { text: 'Their version is loaded. Yours is discarded.', is: 'done', again: false };
type Edited<T extends { groups: string[] }> = Drafted<T> & { working: boolean };
type Ports<T extends { groups: string[] }> = {
    now: () => Edited<T>;
    tell: (more: Partial<Drafted<T>> & { said?: Said | null }) => void;
    fields: () => readonly Field<T, Value>[];
    /** What one of the names in `wrong` stands for. */
    partOf: (draft: T, field: string) => unknown;
};
export type Drafting<T> = {
    type: (to: T) => void;
    naming: (name: string) => void;
    /** False for a name that is no group. What is typed stays then. */
    add: () => boolean;
    /** Back to what is saved now, which is theirs where somebody else has saved since. */
    undo: () => void;
    keep: () => void;
    discard: () => void;
};
export const drafting = <T extends { groups: string[] }>({ now, tell, fields, partOf }: Ports<T>): Drafting<T> => ({
    type: (to) => {
        const { draft, wrong } = now();
        const changed = (field: string): boolean => JSON.stringify(partOf(to, field)) !== JSON.stringify(partOf(draft, field));
        tell({ draft: to, wrong: Object.fromEntries(Object.entries(wrong).filter(([field]) => !changed(field))) });
    },
    naming: (adding) => {
        const { 'new-group': _, ...wrong } = now().wrong;
        tell({ adding, wrong });
    },
    add: () => {
        const { adding, draft, wrong } = now();
        const groups = joined(draft.groups, adding);
        const { 'new-group': _, ...left } = wrong;
        tell(groups === null ? { wrong: { ...wrong, 'new-group': GROUP_RULE } } : { adding: '', wrong: left, draft: { ...draft, groups } });
        return groups !== null;
    },
    undo: () => {
        const { working, from, theirs } = now();
        if (!working) tell({ ...begunWith(theirs ?? from), said: theirs === null ? null : THEIRS });
    },
    keep: () => {
        const { working, from, draft, theirs } = now();
        if (working || theirs === null) return;
        tell({ draft: merged(fields(), from, draft, theirs), from: theirs, theirs: null, over: { theirs, took: differing(fields(), from, draft, theirs) }, said: null, wrong: {} });
    },
    discard: () => {
        const { working, theirs } = now();
        if (!working && theirs !== null) tell({ ...begunWith(theirs), said: THEIRS });
    },
});
