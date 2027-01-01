import { changing } from './change.ts';
import type { Ports as Changing, Presses as Changes } from './change.ts';
import { CALM, GOING, OVER, viewOf } from './own.ts';
import type { Action, Own, Shown, State, View } from './own.ts';
import { meOf } from './tiles.ts';
import type { Me } from './tiles.ts';
import { toldOf } from './told.ts';
import type { Says, Told } from './told.ts';

/** What is shown only once. It is here as long as its view is, and gone with it. */
export type Once = { key: string; uri: string; link: string; codes: readonly string[] };
const NONE: Once = { key: '', uri: '', link: '', codes: [] };

/** A field that is wrong. */
export type Wrong = 'name' | 'label' | 'to' | 'password' | 'otp' | 'own-password' | 'own-code';

/** What the account page shows. The account stays in sight `under` what lies over it, also where that is told without it. */
export type Seen = {
    state: State;
    view: View;
    under: 'none' | 'again' | 'account';
    me: Me | null;
    own: Own | null;
    asked: Action | null;
    once: Once;
    told: Told | null;
    wrong: Wrong | undefined;
    going: boolean;
    /** Whether a password or a code that is typed stays. */
    keeps: boolean;
};

const SAYS: Partial<Record<State, Says>> = {
    loading: 'Reading.',
    'signed-out': { text: 'This account is signed out here.', link: { name: 'Sign in', to: '/login' } },
    check: 'Change the marked field.',
    working: 'Working.',
    waiting: 'Waiting for your passkey.',
    checking: 'Checking.',
    added: 'Passkey added.',
    breached: 'This password is on a list of stolen ones. Choose another.',
    unchecked: { text: 'This password could not be checked against the list of leaked passwords, so it was not set. Try again later.', refers: true },
    'key-copied': 'Key copied.',
    'key-uncopied': 'Copying did not work. Type the key into your app.',
    miscoded: 'This code does not fit. Type the newest one, and check the clock of the device it is on.',
    paired: 'Password set.',
    named: 'Name saved.',
    renamed: 'Passkey renamed.',
    removed: 'Passkey removed.',
    unpaired: 'Password removed.',
    ended: 'Signed out there.',
    some: { text: 'Sessions that could not be ended: {count}. Try again.', refers: true },
    left: 'You are signed out.',
    revoked: 'Withdrawn.',
    'codes-lost': { text: 'No answer came. Make new recovery codes now: those you have may not work.', refers: true },
    'link-copied': 'Link copied.',
    'link-uncopied': 'Copying did not work. Select the link and copy it.',
    copied: 'Codes copied.',
    uncopied: 'Copying did not work. Print the codes, or write them down.',
    cancelled: 'No passkey was used. Try again.',
    rejected: 'That passkey did not work. Try again.',
    unmatched: 'That did not work. Type your password again, and wait for the next code. After several wrong tries, wait an hour.',
    over: 'That took too long. Try again.',
    known: 'This device has a passkey for you already.',
    'last-method': 'This is your only way to sign in. Add a passkey first.',
    missing: 'It was gone already.',
    full: 'You have no room for another passkey. Remove one first.',
    busy: 'The service is busy. Try again in a moment.',
    limited: 'Too many tries. Wait {seconds} seconds.',
    unreachable: { text: 'No answer came. Check your connection, then look here again.', refers: true },
    unsupported: 'This browser cannot use passkeys. Try another one.',
    failed: { text: 'Something went wrong here. Try again later, or tell the person who runs this service.', refers: true },
};
const LATE: readonly State[] = ['loading', 'working'];
const ABOUT: Partial<Record<State, Wrong>> = { breached: 'password', miscoded: 'otp', unmatched: 'own-password' };

export const seenOf = (before: Seen | null, state: State, { own, asked, fields }: Shown): Seen => {
    const view = viewOf(state, { own, asked });
    const under = view === 'none' || view === 'again' || view === 'account' ? view : own !== null ? 'account' : (before?.under ?? 'none');
    const says = SAYS[state];
    const { key = '', uri = '', link = '', codes = '' } = fields;
    return {
        state,
        view,
        under,
        me: own ?? (state === 'signed-out' || state === 'left' ? null : (before?.me ?? null)),
        own: own ?? (under === 'account' ? (before?.own ?? null) : null),
        asked: asked?.action ?? null,
        once: state === 'key' ? { ...NONE, key, uri } : state === 'device' ? { ...NONE, link } : state === 'codes' ? { ...NONE, codes: codes.split(' ') } : OVER.includes(view) && view === before?.view ? before.once : NONE,
        told: says === undefined ? null : toldOf(says, LATE.includes(state) ? 'working' : CALM.includes(state) ? 'done' : 'wrong', fields),
        wrong: state === 'check' ? ((fields['at'] as Wrong | undefined) ?? (view === 'ask' ? 'to' : 'label')) : ABOUT[state],
        going: GOING.includes(state),
        keeps: GOING.includes(state) || state === 'check',
    };
};

export type Ports = Omit<Changing, 'met' | 'show'> & { draw: (seen: Seen) => void; copy: (text: string) => Promise<void> };
export type Presses = Omit<Changes, 'open'> & {
    show: (state: State, shown: Shown) => void;
    open: (address: string) => void;
    act: (action: Action) => void;
    copy: (what: 'key' | 'link' | 'codes', text: string) => void;
    /** Drops what is shown only once, and what is typed. */
    forget: () => void;
};

const COPIED = { key: ['key-copied', 'key-uncopied'], link: ['link-copied', 'link-uncopied'], codes: ['copied', 'uncopied'] } as const;

export const owning = ({ draw, copy, ...ports }: Ports): Presses => {
    let seen: Seen | null = null;
    const put = (now: Seen): void => draw((seen = now));
    const show = (state: State, shown: Shown): void => put(seenOf(seen, state, shown));
    const { open, ...presses } = changing({ ...ports, show, met: (body) => seen !== null && put({ ...seen, me: meOf(body) }) });
    return {
        ...presses,
        show,
        open: () => {},
        act: (action) => void open(action),
        copy: (what, text) => {
            const [done, not] = COPIED[what];
            const say = (state: State) => (): void => show(state, { own: null, asked: null, fields: {} });
            void copy(text).then(say(done), say(not));
        },
        forget: () => { if (seen !== null) put({ ...seen, once: NONE, keeps: false }); },
    };
};
