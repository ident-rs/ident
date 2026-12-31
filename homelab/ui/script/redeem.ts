import { refused } from './api.ts';
import { STEPS, stepping } from './steps.ts';
import type { Ports, Presses as StepPresses, Step, View } from './steps.ts';

export type State = Step | 'ready' | 'inside' | 'password-only' | 'unsupported' | 'unlinked' | 'gone';

export const VIEWS: Partial<Record<State, View>> = { ...STEPS, ready: 'passkey', inside: 'passkey', 'password-only': 'passkey', unsupported: 'none', unlinked: 'none', gone: 'over' };

/** The account's id, a dot and the secret. */
export const linkOf = (address: string): string | null => /^#([A-Za-z0-9_-]{22}[.][A-Za-z0-9_-]{43})$/.exec(new URL(address).hash)?.[1] ?? null;

export type Presses = StepPresses & { redeem: () => Promise<void> };

// an enrolment lives 15 minutes (`ENROL_SECS` of ident-accounts)
const LASTS = 14 * 60_000;

/** Redeeming spends nothing: a link is good until an enrolment ends. */
export const redeeming = (link: string | null, ports: Ports<State>): Presses => {
    const { opened, founded, ...steps } = stepping(ports);
    let until = 0;
    let under: Promise<void> | null = null;
    const redeem = (): Promise<void> =>
        (under ??= opened([], async () => {
            const answer = await ports.request('/api/v1/links/redeem', { token: link });
            if ('refusal' in answer) return refused<State>(answer.refusal, { gone: 'gone', malformed: 'gone' });
            const end = founded(answer.body);
            if (end[0] === 'founded') until = Date.now() + LASTS;
            return end;
        }).finally(() => (under = null)));
    const open = (press: (typed: string) => Promise<void>) => async (typed: string): Promise<void> => {
        if (link !== null && Date.now() >= until) {
            const asked = ports.asked();
            ports.show('sending');
            await redeem();
            // a question that came only now is there to be answered, before anything is removed by the next press
            if (Date.now() >= until || (!asked && ports.asked())) return;
        }
        await press(typed);
    };
    return { ...steps, passkey: open(steps.passkey), password: open(steps.password), redeem };
};
