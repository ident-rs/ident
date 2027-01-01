import { member, posting, refused } from './answer.ts';
import type { Answer } from './api.ts';
import { lacking, matched, pairOf, proven } from './proof.ts';
import type { Pair } from './proof.ts';
import { called, isName, resume, taken } from './resume.ts';
import type { ResumePorts } from './resume.ts';
import { sayingOf } from './saying.ts';
import type { Browser, Fields, Saying } from './saying.ts';

export type State =
    | 'ready'
    | 'out'
    | 'new'
    | 'device'
    | 'check'
    | 'passkey'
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

export type Ports = ResumePorts & {
    ticket: string | null;
    home: '/' | '/device';
    credentials: (options: unknown) => Promise<unknown>;
    mark: (wrong: readonly string[]) => void;
    show: (state: State, fields?: Fields) => void;
};

export const ticketOf = (address: string): string | null => /^#ticket=([A-Za-z0-9_-]{43})$/.exec(new URL(address).hash)?.[1] ?? null;

/** The application that sent somebody here. Without a name it is not named, and any other answer tells nothing. */
export const askedBy = (answer: Answer): Fields => {
    const told = 'body' in answer ? answer.body : null;
    const name = member(told, 'client_name');
    return { client: typeof name === 'string' && isName(name) ? called('', name).client : '', passkey: member(told, 'passkey_only') === true ? 'yes' : '' };
};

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
    return refusal === null ? 'gone' : refused<State>(refusal, { rejected: 'rejected', gone: 'gone', ...(pair !== undefined && { 'step-up': 'passkey' }) });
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

/** What the sign-in page shows. */
export type Seen = {
    said: Saying<State>;
    /** The application that sent somebody here, if it is known, and whether it takes a passkey `only`. */
    client: string;
    only: boolean;
    /** Whether somebody came from `/device`, where the application is not known yet. */
    device: boolean;
    /** Whether the browser has passkeys, and whether a password is offered at once. */
    able: boolean;
    open: boolean;
    wrong: readonly string[];
    going: boolean;
    /** What of a typed password and code goes: a code works once, and what was typed stays whichever of it was wrong. */
    drops: 'code' | 'both' | null;
    /** What has to be typed again, once that was tried. */
    next: 'password' | 'code' | null;
};
const GOING: readonly State[] = ['waiting', 'checking', 'signed-in'];
const CALM: readonly State[] = [...GOING, 'out', 'new', 'device', 'passkey'];

export const FIRST: Seen = { said: sayingOf('ready', {}, [], ['ready']), client: '', only: false, device: false, able: true, open: false, wrong: [], going: false, drops: null, next: null };

export const seenOf = (before: Seen, state: State, fields: Fields = {}): Seen => {
    const going = GOING.includes(state);
    return {
        ...before,
        said: sayingOf(state, fields, CALM, ['ready']),
        client: fields['client'] || before.client,
        only: before.only || state === 'passkey',
        device: before.device || state === 'device',
        able: before.able && state !== 'password-only' && state !== 'unsupported',
        open: before.open || state === 'password-only',
        going,
        drops: state === 'unmatched' ? 'code' : (going && state !== 'signed-in') || state === 'check' ? null : 'both',
        next: null,
    };
};

export type Presses = { load: () => Promise<void>; open: (address: string) => void; show: (state: State, fields?: Fields) => void; press: (typed?: Pair) => Promise<void>; forget: () => void };

export const entering = ({ draw, request, asserted, way, go, lead }: Browser<Seen>): Presses => {
    let seen = FIRST;
    const put = (now: Seen): void => draw((seen = now));
    const show = (state: State, fields?: Fields): void => put(seenOf(seen, state, fields));
    const post = posting(request);
    const ticket = ticketOf(taken(location, history));
    const strict = (): void => {
        put({ ...seen, only: true });
        if (way === 'password-only') show('unsupported');
    };
    const { search } = location;
    // one word and never an address, so nobody can be led elsewhere
    const home = search === '?device' ? '/device' : '/';
    const press = signIn({ request: post, credentials: asserted, ticket, home, here: () => location.href, go: lead, mark: (wrong) => { seen = { ...seen, wrong }; }, show: (state, fields) => (state === 'passkey' && way === 'password-only' ? strict() : show(state, fields)) });
    return {
        show,
        load: async () => {
            show(way);
            if (home === '/device' && ticket === null) put({ ...seen, device: true });
            if (search === '?out') show('out');
            else if (way === 'ready' && (search === '?new' || home === '/device')) show(home === '/device' ? 'device' : 'new');
            if (search !== '' && home === '/') history.replaceState(history.state, '', location.pathname);
            if (ticket !== null) {
                const { client = '', passkey } = askedBy(await post('/api/v1/login/application', { ticket }));
                put({ ...seen, client });
                if (passkey) strict();
            } else if ((search === '' || home === '/device') && 'body' in (await request('GET', '/api/v1/account'))) go(home);
        },
        // a new ticket for a tab that has the page open changes the fragment and loads nothing
        open: (address) => { if (ticketOf(address) !== null) location.reload(); },
        press: async (typed) => {
            if ((await press(typed)) && typed !== undefined) put({ ...seen, next: seen.drops === 'code' ? 'code' : 'password' });
        },
        forget: () => put({ ...seen, drops: 'both' }),
    };
};
