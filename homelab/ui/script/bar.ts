import { referred } from './answer.ts';
import type { Answer } from './api.ts';
import { list } from './own.ts';
import { tileOf } from './tiles.ts';
import type { Tile } from './tiles.ts';
import { toldOf } from './told.ts';
import type { Says, Told } from './told.ts';

type State = 'going-out' | 'out' | 'not-out' | 'signed-out';
export type Ports = {
    request: (method: string, path: string, body: unknown, account: string) => Promise<Answer>;
    show: (state: State, fields?: { reference?: string }) => void;
    go: (to: string) => void;
    again: () => void;
};

/** When another account has signed in here meanwhile, nothing of it is changed and the page is loaded again. */
export const signingOut = ({ request, show, go, again }: Ports): ((account: string) => Promise<void>) => {
    let working = false;
    return async (account) => {
        if (working) return;
        working = true;
        show('going-out');
        const answer = await request('POST', '/api/v1/logout', {}, account);
        working = false;
        if ('refusal' in answer) {
            const over = answer.refusal.reason === 'anonymous';
            show(over ? 'signed-out' : 'not-out', referred(answer.refusal));
            if (over) again();
            return;
        }
        show('out');
        go('/login?out');
    };
};

const SAYS: Record<State, Says> = {
    'going-out': 'Signing out.',
    out: 'Signed out.',
    'not-out': { text: 'There was no answer. You may still be signed in. Try again.', refers: true },
    'signed-out': { text: 'You are signed out.', link: { name: 'Sign in', to: '/login' } },
};
export const saidOut = (state: State, fields: { reference?: string } = {}): Told => toldOf(SAYS[state], state === 'going-out' || state === 'out' ? 'done' : 'wrong', fields);

/** The services that the bar names, or null where they could not be read. */
export const mineOf = (answer: Answer): Tile[] | null => {
    try {
        return 'body' in answer ? list(answer.body, 'services', tileOf) : null;
    } catch {
        return null;
    }
};
