import { refused } from './api.ts';
import { faults, tidy } from './names.ts';
import type { Names } from './names.ts';
import { STEPS, stepping } from './steps.ts';
import type { Ports, Presses as StepPresses, Step, View } from './steps.ts';

export type State = Step | 'names' | 'inside' | 'password-only' | 'unsupported' | 'unlinked' | 'malformed' | 'gone';

export const VIEWS: Partial<Record<State, View | 'names'>> = {
    ...STEPS,
    names: 'names',
    inside: 'names',
    'password-only': 'names',
    unsupported: 'none',
    malformed: 'names',
    unlinked: 'none',
    gone: 'over',
};

export const tokenOf = (address: string): string | null => /^#([A-Za-z0-9_-]{43})$/.exec(new URL(address).hash)?.[1] ?? null;

export type Presses = StepPresses & { found: (names: Names) => Promise<void> };

/** The token is in the first request alone, and is forgotten once that has founded. */
export const founding = (token: string | null, ports: Ports<State>): Presses => {
    let held = token;
    const { opened, founded, ...steps } = stepping(ports);
    return {
        ...steps,
        found: (typed) => {
            const names = tidy(typed);
            return opened(faults(names), async () => {
                if (held === null) return ['unlinked'];
                ports.show('sending');
                const answer = await ports.request('/api/v1/setup', { token: held, ...names });
                if ('refusal' in answer) return refused<State>(answer.refusal, { gone: 'gone', malformed: 'malformed' });
                held = null;
                return founded(answer.body);
            });
        },
    };
};
