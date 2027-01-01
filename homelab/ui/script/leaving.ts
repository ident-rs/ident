import { member, posting, refused } from './answer.ts';
import type { Refusal } from './api.ts';
import { called, decoded, isName, onward, taken } from './resume.ts';
import type { ResumePorts } from './resume.ts';
import { sayingOf } from './saying.ts';
import type { Browser, Fields, Saying } from './saying.ts';

export type State = 'ready' | 'sending' | 'leaving' | 'signed-out' | 'kept' | 'missing' | 'refused' | 'busy' | 'limited' | 'unreachable' | 'failed';

/** The page hands `request` back unread. */
export type Leave = { request: string; client: string; name: string };

const WHOLE = /^#request=([A-Za-z0-9._~%-]*)(?:&client_id=([A-Za-z0-9._~%-]+)(?:&client_name=([A-Za-z0-9._~%-]+))?)?$/;
const REASONS: Partial<Record<Refusal['reason'], State>> = { rejected: 'refused', malformed: 'refused' };

export const leaveOf = (address: string): Leave | null => {
    const [whole, fields = '', id = '', spelt = ''] = WHOLE.exec(new URL(address).hash) ?? [];
    const [request, client, name] = [decoded(fields), decoded(id), decoded(spelt)];
    const read = (from: string, to: string): boolean => (from === '') === (to === '') && /^[!-~]*$/.test(to);
    return whole !== undefined && read(fields, request) && read(id, client) && (spelt === '' || isName(name)) ? { request, client, name } : null;
};

/** One answer at a time, and only the `location` of a yes leads anywhere. */
export const leaving = (asked: string, { request, here, go, show }: ResumePorts & { show: (state: State, fields?: Fields) => void }): ((confirm: boolean) => Promise<void>) => {
    let working = false;
    return async (confirm) => {
        if (working) return;
        working = true;
        show('sending');
        const answer = await request('/api/v1/sign-out', { request: asked, confirm });
        if ('refusal' in answer || member(answer.body, 'signed_out') !== confirm) {
            working = false;
            return show(...refused('refusal' in answer ? answer.refusal : { reason: 'failed', seconds: '' }, REASONS));
        }
        if (!confirm) return show('kept');
        const to = onward(member(answer.body, 'location'), here());
        if (to === null) return show('signed-out');
        show('leaving');
        try {
            go(to);
        } catch {
            show('signed-out');
        }
    };
};

/** What the page shows. An application without a name or an id is not known. */
export type Seen = { said: Saying<State>; of: { client: string; beside: string }; view: 'question' | 'over'; moved: boolean; going: boolean };
const DONE: readonly State[] = ['leaving', 'signed-out', 'kept'];
const OVER: readonly State[] = [...DONE, 'missing', 'refused'];

export const seenOf = (before: Seen | null, state: State, fields: Fields = {}): Seen => {
    const { client, name = '' } = fields;
    return {
        said: sayingOf(state, fields, ['sending', ...DONE], ['ready']),
        of: client === undefined ? (before?.of ?? { client: '', beside: '' }) : called(client, name),
        view: OVER.includes(state) ? 'over' : 'question',
        moved: DONE.includes(state),
        going: state === 'sending',
    };
};
/** The heading and the title, once there is no question any more. */
export const headingOf = ({ said: { state }, view }: Seen): string | undefined => (view === 'question' ? undefined : state === 'leaving' || state === 'signed-out' ? 'Signed out' : 'Not signed out');

export type Presses = { load: () => Promise<void>; open: (address: string) => void; show: (state: State, fields?: Fields) => void; press: (confirm: boolean) => void };

export const askedOut = ({ draw, request, go }: Browser<Seen>): Presses => {
    const leave = leaveOf(taken(location, history));
    let seen: Seen | null = null;
    const show = (state: State, fields?: Fields): void => draw((seen = seenOf(seen, state, fields)));
    const press = leave === null ? null : leaving(leave.request, { request: posting(request), here: () => location.href, go, show });
    return {
        show,
        load: async () => (leave === null ? show('missing') : show('ready', { client: leave.client, name: leave.name })),
        // a new request for a tab that has the page open changes the fragment and loads nothing
        open: (address) => { if (leaveOf(address) !== null) location.reload(); },
        press: (confirm) => void press?.(confirm),
    };
};
