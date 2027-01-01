import { refused } from './answer.ts';
import { faults, tidy } from './names.ts';
import type { Names } from './names.ts';
import { taken } from './resume.ts';
import type { Browser, Fields } from './saying.ts';
import { enrolling, STEPS, stepping } from './steps.ts';
import type { Acts, Ports, Presses as StepPresses, Seen, Step, View } from './steps.ts';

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

export type Setup = Acts & { load: () => Promise<void>; open: (address: string) => void; show: (state: State, fields?: Fields) => void; found: (names: Names) => void };

export const settingUp = (browser: Browser<Seen<State>>): Setup => {
    const { way } = browser;
    const token = tokenOf(location.href);
    const { known, show, presses, acts } = enrolling<State, Presses>(browser, {
        views: VIEWS,
        linkOf: tokenOf,
        // the link leaves the address once its names are taken
        through: (put) => (state, fields) => {
            put(state, fields);
            if (state === 'founded') taken(location, history);
        },
        steps: (ports) => founding(token, ports),
    });
    return {
        ...acts,
        show,
        load: async () => show(token === null ? (known === '' ? 'unlinked' : 'founded') : way === 'ready' ? 'names' : way),
        // the link pasted into a tab that has the page open changes the fragment and loads nothing
        open: (address) => { if (![null, token].includes(tokenOf(address))) location.reload(); },
        found: (names) => void presses.found(names),
    };
};
