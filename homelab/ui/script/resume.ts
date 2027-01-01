import { member } from './answer.ts';
import type { Answer, Refusal } from './api.ts';

export type ResumePorts = { request: (path: string, body: unknown) => Promise<Answer>; here: () => string; go: (to: string) => void };

const FAILED: Refusal = { reason: 'failed', seconds: '' };
const bare = (url: string): string | undefined => url.split('#', 1)[0];

export const decoded = (value: string): string => {
    try {
        return decodeURIComponent(value);
    } catch {
        return '';
    }
};

export const isName = (name: string): boolean => /^[^\p{Cc}]{1,64}$/u.test(name);

/** Anybody could choose a name, so the `client_id` stands beside it. A character that sets a direction could end the `bdi` around the name and turn the `client_id` around. */
export const called = (client: string, name: string): { client: string; beside: string } => {
    const plain = name.replace(/\p{Bidi_Control}/gu, '');
    return plain === '' || plain === client ? { client, beside: '' } : { client: plain, beside: `(${client})` };
};

/**
 * A client's own scheme leads there too (RFC 8252, 7.1), but never one that runs or holds a document of its own,
 * and never this document again, whatever its fragment: the browser would stay where it is.
 */
export const onward = (location: unknown, at: string): string | null => {
    const to = typeof location === 'string' ? URL.parse(location, at) : null;
    return to === null || ['javascript', 'data', 'blob'].includes(to.protocol.slice(0, -1)) || bare(to.href) === bare(at) ? null : to.href;
};

/** `gone` for a ticket that is spent or too old. */
export const spend = async (path: string, body: { ticket: string }, { request, here, go }: ResumePorts): Promise<Refusal | null> => {
    const answer = await request(path, body);
    if ('refusal' in answer) return answer.refusal.reason === 'rejected' ? { reason: 'gone', seconds: '' } : answer.refusal;
    const to = onward(member(answer.body, 'location'), here());
    if (to === null) return FAILED;
    go(to);
    return null;
};

export const resume = (ticket: string, ports: ResumePorts): Promise<Refusal | null> => spend('/login/resume', { ticket }, ports);

/** A secret in the fragment is then out of the address bar and the tab's history, and in the page's memory alone. */
export const taken = (location: Location, history: History): string => {
    const address = location.href;
    if (address.includes('#')) history.replaceState(history.state, '', location.pathname + location.search);
    return address;
};
