/** What a field says, one line or several. A `picture` is drawn beside its text. */
export type Value = string | { text: string; picture: string };
/** A field of something that two people may edit at once. `keys` are what it takes from one version into another. */
export type Field<T, V extends Value = string> = { name: string; keys: readonly (keyof T)[]; of: (one: T) => V | readonly V[] };
export type Line = { text: string; only: boolean; picture?: string };
export type Difference = { name: string; by: 'mine' | 'theirs' | 'both'; mine: Line[]; theirs: Line[] };

const linesOf = (value: Value | readonly Value[]): Value[] => [value].flat().filter((one) => one !== '');
const like = <T>({ of }: Field<T, Value>, one: T, other: T): boolean => JSON.stringify(of(one)) === JSON.stringify(of(other));
const beside = (own: readonly Value[], other: readonly Value[]): Line[] => {
    const there = new Set(other.map((one) => JSON.stringify(one)));
    return own.map((one) => ({ ...(typeof one === 'string' ? { text: one } : one), only: !there.has(JSON.stringify(one)) }));
};

/** The fields in which the two versions differ, and who changed each since `from`. */
export const differing = <T>(fields: readonly Field<T, Value>[], from: T, mine: T, theirs: T): Difference[] =>
    fields.filter((field) => !like(field, mine, theirs)).map((field) => {
        const [own, other] = [linesOf(field.of(mine)), linesOf(field.of(theirs))];
        return { name: field.name, by: like(field, from, theirs) ? 'mine' : like(field, from, mine) ? 'theirs' : 'both', mine: beside(own, other), theirs: beside(other, own) };
    });

/** `mine`, with each field that only the other person changed as they have it. */
export const merged = <T>(fields: readonly Field<T, Value>[], from: T, mine: T, theirs: T): T =>
    fields.filter((field) => like(field, from, mine) && !like(field, from, theirs)).reduce((one, { keys }) => ({ ...one, ...Object.fromEntries(keys.map((key) => [key, theirs[key]])) }), mine);

/** Who changed it, as far as the host tells. */
export type By = { name: string } | null;
export const WHO = {
    title: (by: By): string => by?.name ?? 'Another administrator',
    whose: (by: By): string => (by === null ? 'theirs' : `${by.name}'s`),
    their: (by: By): string => (by === null ? 'Their' : `${by.name}'s`),
} as const;
export const changedBy = (by: By, one: Difference['by']): string => (one === 'both' ? 'Both of you changed this' : one === 'mine' ? 'You changed this' : `${WHO.title(by)} changed this`);
/** What was taken over, one sentence for each field. */
export const taken = (by: By, all: readonly Difference[]): string[] => {
    const those = all.filter((one) => one.by === 'theirs');
    if (those.length === 0) return ['Nothing is taken over.'];
    return those.map(({ name, theirs }) => `${name} is taken over from ${WHO.title(by).replace(/^A/, 'a')}, since you had not changed it: ${theirs.map(({ text }) => text).join(', ') || 'nothing'}.`);
};
