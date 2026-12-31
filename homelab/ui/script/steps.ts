import { member, post } from './api.ts';
import type { Answer } from './api.ts';
import { created, enrol, labelOf } from './ceremony.ts';
import type { standing } from './ceremony.ts';
import { keeping, list } from './codes.ts';
import { carrying, holding } from './key.ts';
import { isLine } from './names.ts';
import { confirmed, isPassword, offered } from './offer.ts';
import { codeOf } from './proof.ts';
import { byId, emptied, filled, headed, hush, only, say, time } from './say.ts';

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
    | 'ended'
    | 'unkept'
    | 'replaced'
    | 'known'
    | 'breached'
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

export type Fields = Readonly<Record<string, string>>;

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

export const GOING: readonly string[] = ['sending', 'waiting', 'checking'];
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
const ENDS = { unavailable: 'unmailed' as const, full: 'full' as const, cookieless: 'cookieless' as const };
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

export const entered = (id: string): string => (byId(id) as HTMLInputElement).value;

const mark = (wrong: readonly string[]): void => {
    for (const input of document.querySelectorAll('main input')) input.setAttribute('aria-invalid', String(wrong.includes(input.id)));
};

const whose = (): string => byId('whose').querySelector('[data-field]')?.textContent ?? '';

const box = (): HTMLInputElement => byId('remove') as HTMLInputElement;

// in the tab's own history, so that the page still has it when it is loaded again
const named = (username: string, recovery: boolean, keep: boolean): void => {
    history.replaceState({ username, recovery, keep }, '');
    filled(byId('whose'), { username });
    byId('whose').hidden = false;
    byId('older').hidden = !recovery;
    box().checked = !keep;
};

const keeps = (username: string): boolean => member(history.state, 'username') === username && member(history.state, 'keep') === true;

export const showing = <S extends string>(views: Partial<Record<S | Step, string>>, linkOf: (address: string) => string | null = () => null) => (state: S | Step, fields: Fields = {}): void => {
    if (fields['username']) {
        // a link for another device sets no password and gives no recovery codes
        const device = fields['device'] === 'yes';
        byId('by-password').hidden = device;
        for (const within of [document, ...Array.from(document.querySelectorAll('template'), ({ content }) => content)]) only(within, 'cause', device ? 'device' : 'other');
        if (device) headed(byId('adding'));
        filled(byId('until'), fields);
        byId('until').hidden = !fields['until'];
        named(fields['username'], fields['recovery'] === 'yes', keeps(fields['username']));
    }
    const main = byId('main');
    const view = views[state];
    const opens = view !== undefined && main.dataset['view'] !== undefined && main.dataset['view'] !== view;
    if (view !== undefined) {
        main.dataset['view'] = view;
        for (const part of document.querySelectorAll<HTMLElement>('[data-part]')) part.hidden = part.dataset['part'] !== view;
    }
    for (const button of document.querySelectorAll('main button[type="submit"]')) button.setAttribute('aria-disabled', String(GOING.includes(state)));
    if (!GOING.includes(state) && state !== 'check') emptied();
    if (DONE.includes(state)) history.replaceState(null, '', location.pathname);
    // no cookie comes back by itself, so without a link the page is opened anew when it is loaded again
    if (state === 'cookieless' && linkOf(location.href) === null) {
        history.replaceState(null, '');
        filled(byId('whose'), {});
    }
    if (state === 'key') holding(fields);
    else if (main.dataset['view'] !== 'key') holding({});
    if (state === 'codes') {
        list(fields['codes'] ?? '', whose());
        only(document, 'past', fields['past'] ?? '');
        only(document, 'ways', ...(fields['ways'] ?? '').split(' '));
    }
    if (opens) document.getElementById(`${view}-heading`)?.focus();
    if (SILENT.includes(state)) hush();
    else say(CALM.includes(state) ? 'status' : 'alert', state, fields);
};

export const world = <S extends string>(show: Ports<S>['show'], linkOf: (address: string) => string | null = () => null): Ports<S> => {
    const told = member(history.state, 'username');
    const known = typeof told === 'string' ? told : '';
    if (known !== '') named(known, member(history.state, 'recovery') === true, keeps(known));
    box().addEventListener('change', () => named(whose(), true, !box().checked));
    // the link that skips to the content, and the way back from it, show an entry of the history that does not have the name
    addEventListener('popstate', () => {
        const username = whose();
        if (username !== '' && linkOf(location.href) === null) named(username, !byId('older').hidden, !box().checked);
    });
    return { known, request: post, credentials: created, mark, asked: () => !byId('older').hidden, keep: () => !byId('older').hidden && !box().checked, show };
};

export const without = (way: ReturnType<typeof standing>): void => {
    byId('passkey').hidden = way === 'password-only' || way === 'unsupported';
    (byId('by-password') as HTMLDetailsElement).open = way === 'password-only';
};

export const sent = (form: string, press: () => Promise<void>): void =>
    byId(form).addEventListener('submit', (event) => {
        event.preventDefault();
        void press().then(() => document.querySelector<HTMLElement>('main [aria-invalid="true"]')?.focus());
    });

export const driven = ({ passkey, password, code }: Presses, show: (state: Step) => void): void => {
    sent('passkey', () => passkey(labelOf(navigator)));
    sent('pair', () => password(entered('password')));
    sent('confirming', () => code(entered('otp')));
    byId('no-key').addEventListener('click', () => show('founded'));
    carrying(show);
    // the browser may keep the page, but not the key in it
    addEventListener('pageshow', (event) => event.persisted && byId('main').dataset['view'] === 'key' && location.reload());
    keeping(show, () => location.assign('/login?new'));
};
