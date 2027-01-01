import { doubtful } from './administering.ts';
import type { Reason } from './administering.ts';
import type { Answer } from './api.ts';
import { referred, TOLD } from './told.ts';
import type { Said } from './told.ts';

/** What became of one of many. One that is `left` was none to change, and one that is `not` was not reached. */
export type Did = { id: string; name: string; is: 'waits' | 'now' | 'done' | 'left' | 'failed' | 'not'; says: string };
/** `again` is after how many seconds it can be tried once more, and `over` ends all. */
export type Outcome = { is: 'done' | 'left' | 'failed'; says: string } | { again: number } | 'over';

export type Run = { run: (all: readonly Did[], on: (id: string) => Promise<Outcome>, tell: (all: Did[], waits: number) => void) => Promise<Did[]>; stop: () => void };

/** One after the other. What was done before stays as it is, so the rest can be tried again. */
export const running = (): Run => {
    let stopped = false;
    let wake = (): void => undefined;
    const pause = (seconds: number): Promise<void> =>
        new Promise((resolve) => {
            const timer = setTimeout(resolve, seconds * 1000);
            wake = () => {
                clearTimeout(timer);
                resolve();
            };
        });
    return {
        stop: () => {
            stopped = true;
            wake();
        },
        run: async (from, on, tell) => {
            stopped = false;
            const all = from.map((one): Did => (one.is === 'failed' || one.is === 'not' ? { ...one, is: 'waits', says: '' } : one));
            const mark = (n: number, more: Partial<Did>, waits = 0): void => {
                all[n] = { ...(all[n] as Did), ...more };
                tell([...all], waits);
            };
            for (const [n, { id, is }] of all.entries()) {
                if (is !== 'waits') continue;
                for (let waiting = true; waiting && !stopped; ) {
                    mark(n, { is: 'now' });
                    const outcome = await on(id);
                    waiting = typeof outcome === 'object' && 'again' in outcome;
                    if (outcome === 'over') stopped = true;
                    else if ('again' in outcome) {
                        mark(n, { is: 'waits' }, outcome.again);
                        await pause(outcome.again);
                    } else mark(n, outcome);
                }
            }
            const end = all.map((one): Did => (one.is === 'waits' || one.is === 'now' ? { ...one, is: 'not', says: 'Not done.' } : one));
            tell(end, 0);
            return end;
        },
    };
};

/** One act on all that is chosen in a list, from the question to what became of each. */
export type Running = { is: 'asking' | 'going' | 'over'; all: Did[]; waits: number };
/** How one of them is changed, and what is said of it once that is done. */
export type Step = { send: () => Promise<Answer>; says: string };

/** How long a host that is busy and does not say how long is left alone. */
const BUSY = 5;
export const CHANGED = 'Somebody else changed this, so it is not done.';

/** What becomes of one that could not be read. */
export const unfound = (reason: Reason, again: boolean, ending: (reason: Reason) => boolean): Outcome => {
    if (reason === 'limited' || reason === 'busy') return { again: BUSY };
    return ending(reason) || again ? 'over' : { is: 'failed', says: TOLD.unread };
};
/** What was overtaken, or had no answer, is looked at once more: one that is as wanted is done. `again` is so then. */
const stepped = async (looked: boolean, look: (again: boolean) => Promise<Step | Outcome>, ending: (reason: Reason) => boolean, refused: (reason: Reason) => string | undefined): Promise<Outcome> => {
    for (let again = looked; ; again = true) {
        const step = await look(again);
        if (typeof step === 'string' || !('send' in step)) return step;
        const answer = await step.send();
        if ('body' in answer) return { is: 'done', says: step.says };
        const { refusal } = answer;
        if (ending(refusal.reason) || refusal.reason === 'step-up') return 'over';
        if (refusal.reason === 'limited' || refusal.reason === 'busy' || (refusal.reason === 'unavailable' && refusal.why === undefined)) return { again: Number(refusal.seconds) || BUSY };
        if (!again && (refusal.reason === 'changed' || doubtful(refusal))) continue;
        if (refusal.reason === 'spent') return { is: 'failed', says: TOLD.spent };
        return { is: 'failed', says: refused(refusal.reason) ?? refusal.why?.detail ?? (refusal.reason === 'changed' ? CHANGED : referred(TOLD.failed, refusal.reference)) };
    }
};

type Act<M extends Running> = Omit<M, keyof Running>;
export type Chosen<M extends Running> = { chosen: readonly string[]; many: M | null };
type Ports<M extends Running> = {
    now: () => Chosen<M> & { working: boolean };
    tell: (more: Partial<Chosen<M>> & { working?: boolean; said?: Said | null }) => void;
    ending: (reason: Reason) => boolean;
    /** Whether all that the act needs is given. */
    can: (many: M) => boolean;
    step: (id: string, many: M, again: boolean) => Promise<Step | Outcome>;
    /** The words of a page for what the host refuses it. */
    refused?: (reason: Reason) => string | undefined;
};
export type Acting<M extends Running> = {
    choose: (ids: readonly string[]) => void;
    gather: (all: readonly { id: string; name: string }[], act: Act<M>) => void;
    change: (more: Partial<Act<M>>) => void;
    start: () => Promise<void>;
    stop: () => void;
    close: () => void;
};
export const acting = <M extends Running>({ now, tell, ending, can, step, refused = () => undefined }: Ports<M>): Acting<M> => {
    const { run, stop } = running();
    // those that were sent once without a clear end, also when they have to wait
    const doubted = new Set<string>();
    return {
        choose: (chosen) => {
            if (!now().working) tell({ chosen });
        },
        gather: (named, act) => {
            const all = named.map(({ id, name }): Did => ({ id, name, is: 'waits', says: '' }));
            if (!now().working) doubted.clear();
            if (!now().working && all.length > 0) tell({ many: { ...act, is: 'asking', all, waits: 0 } as unknown as M, said: null });
        },
        change: (more) => {
            const { many } = now();
            if (many?.is === 'asking') tell({ many: { ...many, ...more } });
        },
        start: async () => {
            const { many } = now();
            if (many === null || !can(many)) return;
            tell({ working: true, many: { ...many, is: 'going' } });
            const look = (id: string) => (again: boolean): Promise<Step | Outcome> => {
                if (again) doubted.add(id);
                return step(id, many, again);
            };
            const all = await run(many.all, (id) => stepped(doubted.has(id), look(id), ending, refused), (all, waits) => tell({ many: { ...many, is: 'going', all, waits } }));
            tell({ many: { ...many, is: 'over', all, waits: 0 } });
        },
        stop,
        close: () => {
            const { many } = now();
            if (many !== null) tell({ many: null, ...(many.is === 'over' && { chosen: [] }) });
        },
    };
};
