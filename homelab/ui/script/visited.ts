import type { Answer } from './api.ts';
import { hashOf, isSeeing, seeing } from './seeing.ts';
import { placeOf, UNWRITTEN, visiting } from './tiles.ts';
import type { As, Me, Shown, State, Tile } from './tiles.ts';
import { provedBy, toldOf } from './told.ts';
import type { Says, Told } from './told.ts';

export type View = 'none' | 'again' | 'list' | 'empty' | 'guide' | 'as';

/** What the home page shows. `of` is what its `view` is drawn from: both stay while the next is read, and under the question for a fresh sign-in. */
export type Seen = {
    view: View;
    of: Shown;
    me: Me | null;
    /** The own services, or undefined where the page shows those of somebody else. */
    mine: readonly Tile[] | undefined;
    /** The service whose guide is open or on its way. */
    open: { id: string; name: string } | null;
    prover: As['prover'];
    told: Told | null;
    wrong: 'password' | 'code' | undefined;
    going: boolean;
    /** Whether a password or a code that is typed stays. */
    keeps: boolean;
    /** Whether somebody has gone somewhere on the page, so that the focus goes along. */
    moved: boolean;
};

const SAYS: Partial<Record<State, Says>> = {
    loading: 'Reading.',
    reading: 'Reading.',
    waiting: 'Waiting for your passkey.',
    checking: 'Checking.',
    check: 'Fill in the marked field.',
    cancelled: 'No passkey was used. Try again.',
    rejected: 'That passkey did not work. Try again.',
    unmatched: 'That did not work. Type your password again, and wait for the next code. After several wrong tries, wait an hour.',
    'signed-out': { text: 'You are signed out.', link: { name: 'Sign in', to: '/login' } },
    missing: { text: 'No such service.', link: { name: 'All services', to: '#' } },
    nobody: { text: 'No such person or group.', link: { name: 'Choose another', to: '#as' } },
    busy: 'The service is busy. Try again in a moment.',
    limited: 'Too many requests. Try again in {seconds} seconds.',
    unreachable: { text: 'No answer. Check your connection.', refers: true },
    failed: { text: 'Something went wrong here. Try again later.', refers: true },
};
const GOING: readonly State[] = ['loading', 'reading', 'waiting', 'checking'];
const LATE: readonly State[] = ['loading', 'reading'];

const viewOf = (state: State, { tiles, kept, as }: Shown): View => {
    const some = (as?.one?.tiles ?? tiles).length > 0;
    if (kept || state === 'seen' || (state === 'loading' && some)) return some ? 'list' : 'empty';
    if (as !== null && as.prover !== null) return 'none';
    if (state === 'list' || state === 'empty' || state === 'guide' || state === 'as') return state;
    return ['busy', 'limited', 'unreachable', 'failed'].includes(state) ? 'again' : 'none';
};

export const seenOf = (before: Seen | null, state: State, shown: Shown): Seen => {
    const { me, tiles, guide, as, fields } = shown;
    const prover = as?.prover ?? null;
    const stands = before !== null && (state === 'reading' || prover !== null) && me !== null && before.view !== 'none' && before.view !== 'again';
    const says = SAYS[state];
    return {
        view: stands ? before.view : viewOf(state, shown),
        of: stands ? before.of : shown,
        me,
        mine: as === null ? tiles : undefined,
        open: guide,
        prover,
        told: says === undefined ? null : toldOf(says, LATE.includes(state) ? 'working' : GOING.includes(state) ? 'done' : 'wrong', fields),
        wrong: state === 'check' ? provedBy(fields['at']) : undefined,
        going: GOING.includes(state),
        keeps: GOING.includes(state) || state === 'check',
        moved: (before?.moved ?? false) || prover !== null,
    };
};

/** The link of the bar that is the page now. */
export const hereOf = ({ view, mine, open }: Seen): string => (open !== null ? `/#${open.id}` : mine !== undefined && (view === 'list' || view === 'empty') ? '#' : '');
/** Where the page is, as its links say it, or null where nothing is in sight that could have the focus. */
export const standingAt = ({ view, of: { guide, as } }: Seen): string | null => {
    if (view === 'none' || view === 'again') return null;
    return view === 'guide' && guide !== null ? `#${guide.id}` : view === 'as' ? '#as' : as?.one ? hashOf(as.one) : '#';
};

export type Ports = {
    request: (method: string, path: string, body?: unknown, account?: string) => Promise<Answer>;
    asserted: (options: unknown) => Promise<unknown>;
    draw: (seen: Seen) => void;
    go: (to: string) => void;
};
export type Presses = {
    show: (state: State, shown: Shown) => void;
    load: () => Promise<void>;
    open: (address: string) => void;
    again: () => void;
    dismiss: (id: string) => void;
    prove: (typed?: { password: string; code: string }) => void;
    no: () => void;
};

/** The own home page, and the same as somebody else sees it. */
export const homing = ({ request, asserted, draw, go }: Ports): Presses => {
    let seen: Seen | null = null;
    let at: string | null = null;
    const put = (now: Seen): void => draw((seen = now));
    const show = (state: State, shown: Shown): void => put(seenOf(seen, state, shown));
    const own = visiting({ request, show, go });
    const other = seeing({
        request,
        asserted,
        go,
        show: (state, shown) => show(state, { tiles: [], texts: UNWRITTEN, reminders: [], guide: null, kept: false, ...shown }),
        back: () => {
            // the question has to be gone before the page goes elsewhere
            if (seen !== null) put({ ...seen, prover: null, told: null });
            go('#');
        },
    });
    const visit = (address: string, again = false): void => {
        const { hash } = new URL(address);
        // as the one of the link to the content
        const to = isSeeing(hash) ? hash : (placeOf(address) ?? (at === null ? '' : null));
        if (to === null || (to === at && !again)) return;
        if (seen !== null) seen = { ...seen, moved: true };
        at = to;
        const me = own.leave();
        if (isSeeing(to)) return void other.see(to, me);
        other.leave();
        void own.open(to);
    };
    let here = '';
    return {
        show,
        load: async () => {},
        open: (address) => visit((here = address)),
        again: () => visit(here, true),
        dismiss: (id) => void own.dismiss(id),
        prove: (typed) => void other.prove(typed),
        no: other.no,
    };
};
