import { member, refused } from './api.ts';
import type { Refusal } from './api.ts';
import { decoded, isName, onward } from './resume.ts';
import type { ResumePorts } from './resume.ts';

export type State = 'ready' | 'sending' | 'leaving' | 'signed-out' | 'kept' | 'missing' | 'refused' | 'busy' | 'limited' | 'unreachable' | 'failed';

export type Fields = Readonly<Record<string, string>>;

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
