import type { Answer, Refusal } from './api.ts';

export const member = (json: unknown, name: string): unknown =>
    typeof json === 'object' && json !== null && Object.hasOwn(json, name) ? (json as Record<string, unknown>)[name] : undefined;

/** Whether the host may have done what it did not say it did. */
export const unclear = ({ reason }: Refusal): boolean => reason === 'unreachable' || reason === 'failed';

export const referred = ({ reference }: Refusal): { reference?: string } => (reference === undefined ? {} : { reference });

export const refused = <S = never>(refusal: Refusal, own: Partial<Record<Refusal['reason'], S>>): [S | 'busy' | 'limited' | 'unreachable' | 'failed', { seconds: string; reference?: string }] => {
    const { reason, seconds } = refusal;
    return [own[reason] ?? (reason === 'unavailable' ? 'busy' : reason === 'busy' || reason === 'limited' || reason === 'unreachable' ? reason : 'failed'), { seconds, ...referred(refusal) }];
};

/** Sends what wants an answer with a body. */
export const posting = (request: (method: string, path: string, body: unknown) => Promise<Answer>) => async (path: string, body: unknown): Promise<Answer> => {
    const answer = await request('POST', path, body);
    return 'body' in answer && answer.body === null ? { refusal: { reason: 'failed', seconds: '' } } : answer;
};
