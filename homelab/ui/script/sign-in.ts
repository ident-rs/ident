import { refused } from './api.ts';
import { lacking, matched, pairOf, proven } from './proof.ts';
import type { Pair } from './proof.ts';
import { resume } from './resume.ts';
import type { ResumePorts } from './resume.ts';

export type State =
    | 'ready'
    | 'out'
    | 'new'
    | 'device'
    | 'check'
    | 'waiting'
    | 'checking'
    | 'signed-in'
    | 'cancelled'
    | 'rejected'
    | 'cookieless'
    | 'unmatched'
    | 'gone'
    | 'busy'
    | 'limited'
    | 'unreachable'
    | 'inside'
    | 'password-only'
    | 'unsupported'
    | 'failed';

export type Fields = Readonly<Record<string, string>>;

export type Ports = ResumePorts & {
    ticket: string | null;
    home: '/' | '/device';
    credentials: (options: unknown) => Promise<unknown>;
    mark: (wrong: readonly string[]) => void;
    show: (state: State, fields?: Fields) => void;
};

export const ticketOf = (address: string): string | null => /^#ticket=([A-Za-z0-9_-]{43})$/.exec(new URL(address).hash)?.[1] ?? null;

/** WebAuthn Level 3, 5.1.8 and 5.1.9. */
export const supported = (type: unknown): boolean => typeof type === 'function' && 'parseRequestOptionsFromJSON' in type && 'toJSON' in type.prototype;

type End = [State, Fields?] | 'gone';

const attempt = async (ports: Ports, pair?: Pair): Promise<End> => {
    const { ticket, home, go, show } = ports;
    const stopped = pair === undefined ? await proven('/api/v1/login/passkey', ports, { cookieless: 'cookieless' as const }) : await matched('/api/v1/login/pair', pair, ports);
    if (stopped !== null) return stopped;
    show('signed-in');
    if (ticket === null) {
        go(home);
        return 'gone';
    }
    const refusal = await resume(ticket, ports);
    return refusal === null ? 'gone' : refused<State>(refusal, { rejected: 'rejected', gone: 'gone' });
};

/** True when a sign-in was tried and the person is still here. */
export const signIn = (ports: Ports): ((typed?: Pair) => Promise<boolean>) => {
    let working = false;
    return async (typed) => {
        if (working) return false;
        const pair = typed && pairOf(typed);
        const wrong = pair ? lacking(pair) : [];
        ports.mark(wrong);
        if (wrong.length > 0) {
            ports.show('check');
            return false;
        }
        working = true;
        const end = await attempt(ports, pair).catch((): End => ['failed']);
        if (end === 'gone') return false;
        working = false;
        ports.show(...end);
        return true;
    };
};
