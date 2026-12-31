import { refused } from './api.ts';
import { isEmail } from './names.ts';
import { address } from './proof.ts';
import { STEPS, stepping } from './steps.ts';
import type { Ports, Presses as StepPresses, Step, View } from './steps.ts';

export type State = Step | 'ready' | 'inside' | 'password-only' | 'unsupported' | 'unmatched' | 'mailed';

export const VIEWS: Partial<Record<State, View | 'start' | 'mailed'>> = {
    ...STEPS,
    ready: 'start',
    inside: 'start',
    'password-only': 'start',
    unsupported: 'none',
    unmatched: 'start',
    mailed: 'mailed',
};

/** The 24 symbols of a recovery code (crates/ident-factor/src/recovery.rs), however they are grouped, or no text. */
export const recoveryCodeOf = (typed: string): string => {
    const symbols = typed.trim().replace(/[ -]/g, '');
    return /^[0-9A-TV-Z]{24}$/i.test(symbols) ? symbols : '';
};

export type Presses = StepPresses & { regain: (identifier: string, code: string) => Promise<void>; mail: (email: string) => Promise<void> };

export const regaining = (ports: Ports<State>): Presses => {
    const { opened, founded, ...steps } = stepping(ports);
    return {
        ...steps,
        regain: (who, typed) => {
            const [identifier, code] = [address(who), recoveryCodeOf(typed)];
            return opened([...(identifier === '' ? ['identifier'] : []), ...(code === '' ? ['recovery-code'] : [])], async () => {
                ports.show('sending');
                const answer = await ports.request('/api/v1/recover/code', { identifier, code });
                return 'refusal' in answer ? refused<State>(answer.refusal, { rejected: 'unmatched', malformed: 'unmatched' }) : founded(answer.body);
            });
        },
        mail: (typed) => {
            const email = address(typed);
            return opened(isEmail(email) ? [] : ['email'], async () => {
                ports.show('sending');
                const answer = await ports.request('/api/v1/recover/email', { email });
                return 'refusal' in answer ? refused<State>(answer.refusal, {}) : ['mailed'];
            });
        },
    };
};
