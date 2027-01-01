import { member, posting } from './answer.ts';
import type { Answer } from './api.ts';
import { enrol, labelOf } from './ceremony.ts';
import type { Way } from './ceremony.ts';
import { isLine } from './names.ts';
import { confirmed, isPassword, offered } from './offer.ts';
import { codeOf } from './proof.ts';
import { sayingOf } from './saying.ts';
import type { Browser, Fields, Saying } from './saying.ts';
import { time } from './when.ts';

/** `founded` is an enrolment that is open, and `unkept` one that was over when the device had made its passkey. */
export type Step =
    | 'check'
    | 'sending'
    | 'founded'
    | 'waiting'
    | 'checking'
    | 'cancelled'
    | 'rejected'
    | 'cookieless'
    | 'full'
    | 'spent'
    | 'ended'
    | 'unkept'
    | 'replaced'
    | 'known'
    | 'breached'
    | 'unchecked'
    | 'key'
    | 'key-copied'
    | 'key-uncopied'
    | 'miscoded'
    | 'codes'
    | 'copied'
    | 'uncopied'
    | 'done'
    | 'unmailed'
    | 'lost'
    | 'unseen'
    | 'busy'
    | 'limited'
    | 'unreachable'
    | 'failed';

export type View = 'passkey' | 'key' | 'codes' | 'over' | 'none';

export const STEPS: Partial<Record<Step, View>> = {
    founded: 'passkey',
    waiting: 'passkey',
    cancelled: 'passkey',
    rejected: 'passkey',
    cookieless: 'none',
    full: 'passkey',
    ended: 'over',
    unkept: 'over',
    replaced: 'over',
    known: 'over',
    breached: 'passkey',
    unchecked: 'passkey',
    key: 'key',
    'key-copied': 'key',
    'key-uncopied': 'key',
    miscoded: 'key',
    codes: 'codes',
    copied: 'codes',
    uncopied: 'codes',
    done: 'over',
    unmailed: 'over',
    unseen: 'over',
};

const GOING: readonly string[] = ['sending', 'waiting', 'checking'];
const CALM: readonly string[] = [...GOING, 'key-copied', 'codes', 'copied', 'done'];
const SILENT: readonly string[] = ['ready', 'names', 'founded', 'key', 'mailed'];
// the ends of an enrolment that is done: a page loaded again then has no link, and no name
const DONE: readonly string[] = ['codes', 'done', 'unmailed'];

export type Ports<S> = {
    known: string;
    request: (path: string, body: unknown) => Promise<Answer>;
    credentials: (options: unknown) => Promise<unknown>;
    mark: (wrong: readonly string[]) => void;
    asked: () => boolean;
    keep: () => boolean;
    show: (state: S | Step, fields?: Fields) => void;
};

export type End<S> = [S | Step, Fields?];

export type Presses = Record<'passkey' | 'password' | 'code', (typed: string) => Promise<void>>;

// an end whose notice could not be queued: the way to sign in is there, and the new recovery codes are lost with the answer
const ENDS = { unavailable: 'unmailed' as const, full: 'full' as const, spent: 'spent' as const, cookieless: 'cookieless' as const };
const ABOUT: Readonly<Record<string, string>> = { breached: 'password', miscoded: 'otp' };

/**
 * A last step whose answer is `lost` may be done, and an enrolment that is over at the next press is then `unseen`: nobody saw its recovery codes.
 * The browser holds one enrolment, so a start for another account than the page has named ends the steps.
 */
export const stepping = <S extends string>(ports: Ports<S>): Presses & { opened: (wrong: readonly string[], work: () => Promise<End<S>>) => Promise<void>; founded: (body: unknown) => End<S> } => {
    let working = false;
    let whose = ports.known;
    let lost = false;
    const judge = (state: 'waiting' | 'checking') => (username: unknown): 'replaced' | 'failed' | null => {
        if (typeof username !== 'string' || username === '') return 'failed';
        if (whose !== '') return username === whose ? null : 'replaced';
        whose = username;
        ports.show(state, { username });
        return null;
    };
    const alone = async (wrong: readonly string[], work: () => Promise<End<S>>): Promise<void> => {
        if (working) return;
        ports.mark(wrong);
        if (wrong.length > 0) return ports.show('check');
        working = true;
        const [end, fields] = await work().catch((): End<S> => ['failed']);
        working = false;
        lost ||= end === 'lost';
        const state = lost && end === 'ended' ? 'unseen' : end;
        const about = ABOUT[state];
        if (about !== undefined) ports.mark([about]);
        ports.show(state, fields);
    };
    return {
        opened: alone,
        founded: (body) => {
            const username = member(body, 'username');
            if (typeof username !== 'string' || username === '') return ['failed'];
            [whose, lost] = [username, false];
            const until = member(body, 'until');
            return ['founded', { username, ...(typeof until === 'number' && { until: time(until) }), ...(member(body, 'recovery') === true && { recovery: 'yes' }), ...(member(body, 'device') === true && { device: 'yes' }) }];
        },
        passkey: (typed) => {
            const label = typed.trim();
            return alone(isLine(label) ? [] : ['label'], async () => {
                let made = false;
                const credentials = async (options: unknown): Promise<unknown> => {
                    const response = await ports.credentials(options);
                    made = response !== null;
                    return response;
                };
                const end = await enrol({ ...ports, credentials }, label, ENDS, judge('waiting'), ports.keep);
                return end[0] === 'ended' && made ? ['unkept'] : end;
            });
        },
        password: (typed) =>
            alone(isPassword(typed) ? [] : ['password'], () => {
                ports.show('checking');
                return offered(ports.request, typed, judge('checking'), { cookieless: 'cookieless' as const });
            }),
        code: (typed) => {
            const code = codeOf(typed);
            return alone(code === '' ? ['otp'] : [], () => {
                ports.show('checking');
                return confirmed(ports.request, code, ENDS, ports.keep());
            });
        },
    };
};

/** What is shown only once. It is here as long as its view is, and gone with it. `past` is what became of the older `ways` to sign in. */
export type Once = { key: string; uri: string; codes: readonly string[]; past: string; ways: string };
const NONE: Once = { key: '', uri: '', codes: [], past: '', ways: '' };

/** What a page shows on which a way to sign in is set up. */
export type Seen<S extends string> = {
    said: Saying<S | Step>;
    view: string;
    /** Whether somebody has come here from another view, so that the focus goes along. */
    moved: boolean;
    way: Way;
    whose: string;
    until: string;
    /** A link for another device sets no password and gives no recovery codes. */
    device: boolean;
    /** Whether the older ways to sign in are asked about, and whether they are kept. */
    older: boolean;
    keep: boolean;
    once: Once;
    wrong: readonly string[];
    going: boolean;
    /** Whether a password or a code that is typed stays. */
    keeps: boolean;
};

type Views<S extends string> = Partial<Record<S | Step, string>>;

/** The page before its script knows more. */
export const begun = <S extends string>(state: S, view: string, way: Way = 'ready'): Seen<S> => ({ said: sayingOf<S | Step>(state, {}, [], [state]), view, moved: false, way, whose: '', until: '', device: false, older: false, keep: false, once: NONE, wrong: [], going: false, keeps: true });

export const seenOf = <S extends string>(before: Seen<S>, views: Views<S>, state: S | Step, fields: Fields = {}): Seen<S> => {
    const view = views[state] ?? before.view;
    // what is shown only once stands in `once` alone
    const { key = '', uri = '', codes = '', ...told } = fields;
    const said = sayingOf(state, told, CALM, SILENT);
    const going = GOING.includes(state);
    const { username = '', until = '', past = '', ways = '' } = told;
    return {
        ...before,
        said,
        view,
        moved: said.is !== 'wrong' && before.view !== '' && view !== before.view,
        ...(username !== '' && { whose: username, until, device: fields['device'] === 'yes', older: fields['recovery'] === 'yes' }),
        once: state === 'key' ? { ...NONE, key, uri } : state === 'codes' ? { ...NONE, codes: codes.split(' '), past, ways } : view === before.view ? before.once : NONE,
        going,
        keeps: going || state === 'check',
    };
};

/** What the buttons of the steps do. */
export type Acts = {
    passkey: () => void;
    password: (typed: string) => void;
    code: (typed: string) => void;
    /** Whether the older ways to sign in stay. */
    keep: (yes: boolean) => void;
    back: () => void;
    copy: (what: 'key' | 'codes', text: string) => void;
    kept: () => void;
    /** Drops what is shown only once, and what is typed. */
    forget: () => void;
};
type Setting<S extends string, P> = {
    views: Views<S>;
    linkOf?: (address: string) => string | null;
    /** What the page does with a state before it shows it. */
    through?: (show: Ports<S>['show']) => Ports<S>['show'];
    steps: (ports: Ports<S>) => P;
};

/** The steps on a page. The name and the choice stand in the tab's own history, so that the page still has them when it is loaded again. */
export const enrolling = <S extends string, P extends Presses>({ draw, request, created, copy, lead, way }: Browser<Seen<S>>, { views, linkOf = () => null, through = (show) => show, steps }: Setting<S, P>): { known: string; show: Ports<S>['show']; presses: P; acts: Acts } => {
    const noted = (name: string): unknown => member(history.state, name);
    const keeps = (username: string): boolean => noted('username') === username && noted('keep') === true;
    const told = noted('username');
    const known = typeof told === 'string' ? told : '';
    let seen: Seen<S> = { ...begun('' as S, '', way), whose: known, older: known !== '' && noted('recovery') === true, keep: keeps(known) };
    const note = (): void => history.replaceState({ username: seen.whose, recovery: seen.older, keep: seen.keep }, '');
    const put = (now: Seen<S>): void => draw((seen = now));
    const show = through((state, fields = {}) => {
        seen = seenOf(seen, views, state, fields);
        if (fields['username']) {
            seen = { ...seen, keep: keeps(seen.whose) };
            note();
        }
        if (DONE.includes(state)) history.replaceState(null, '', location.pathname);
        // no cookie comes back by itself, so without a link the page is opened anew when it is loaded again
        if (state === 'cookieless' && linkOf(location.href) === null) {
            history.replaceState(null, '');
            seen = { ...seen, whose: '' };
        }
        put(seen);
    });
    if (known !== '') note();
    // the link that skips to the content, and the way back from it, show an entry of the history that does not have the name
    addEventListener('popstate', () => { if (seen.whose !== '' && linkOf(location.href) === null) note(); });
    const presses = steps({ known, request: posting(request), credentials: created, mark: (wrong) => { seen = { ...seen, wrong }; }, asked: () => seen.older, keep: () => seen.older && seen.keep, show });
    return {
        known,
        show,
        presses,
        acts: {
            passkey: () => void presses.passkey(labelOf(navigator)),
            password: (typed) => void presses.password(typed),
            code: (typed) => void presses.code(typed),
            keep: (keep) => {
                put({ ...seen, keep });
                note();
            },
            back: () => show('founded'),
            copy: (what, text) => void copy(text).then(() => show(what === 'key' ? 'key-copied' : 'copied'), () => show(what === 'key' ? 'key-uncopied' : 'uncopied')),
            kept: () => lead('/login?new'),
            forget: () => put({ ...seen, once: NONE, keeps: false }),
        },
    };
};
