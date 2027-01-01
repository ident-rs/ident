import type { Answer } from './api.ts';
import type { Way } from './ceremony.ts';

export type Fields = Readonly<Record<string, string>>;

/** What a page without a bar says of a state, made anew each time, or nothing where `is` is null. Its words are the screen's. */
export type Saying<S extends string> = { state: S; is: 'done' | 'wrong' | 'working' | null; fields: Fields };

export const sayingOf = <S extends string>(state: S, fields: Fields, calm: readonly string[], silent: readonly string[]): Saying<S> => ({ state, fields, is: silent.includes(state) ? null : state === 'loading' ? 'working' : calm.includes(state) ? 'done' : 'wrong' });

/** What the script of a page has of the browser. */
export type Browser<S> = {
    request: (method: string, path: string, body?: unknown, account?: string) => Promise<Answer>;
    created: (options: unknown) => Promise<unknown>;
    asserted: (options: unknown) => Promise<unknown>;
    way: Way;
    draw: (seen: S) => void;
    /** In the place of this page. */
    go: (to: string) => void;
    /** From this page, which then stands behind the next one. */
    lead: (to: string) => void;
    copy: (text: string) => Promise<void>;
};
