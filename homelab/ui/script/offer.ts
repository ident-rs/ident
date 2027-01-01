import { member, refused, unclear } from './answer.ts';
import type { Answer, Refusal } from './api.ts';
import { completed } from './ceremony.ts';

type Fields = Readonly<Record<string, string>>;
type Request = (path: string, body: unknown) => Promise<Answer>;
type Way = 'ended' | 'busy' | 'limited' | 'unreachable' | 'failed';

export const isPassword = (text: string): boolean => {
    const { length } = [...text];
    return length >= 12 && length <= 128;
};

export const keyOf = (uri: unknown): { key: string; uri: string } | null => {
    const at = typeof uri === 'string' ? URL.parse(uri) : null;
    const secret = at?.searchParams.get('secret') ?? '';
    if (at === null || at.protocol.slice(0, -1) !== 'otpauth' || at.host !== 'totp' || !/^[A-Z2-7]{16,}$/.test(secret)) return null;
    return { key: secret.replace(/.{4}(?=.)/g, '$& '), uri: at.href };
};

const userOf = (uri: string): string | undefined => new URL(uri).pathname.split(':')[1];

export const offered = async <S = never>(
    request: Request,
    password: string,
    judge: (username: unknown) => S | null = () => null,
    own: Partial<Record<Refusal['reason'], S>> = {},
): Promise<['key' | 'breached' | 'unchecked' | Way | S, Fields?]> => {
    const start = await request('/api/v1/enrol/pair/start', { password });
    if ('refusal' in start) {
        const unchecked = start.refusal.reason === 'unavailable' && start.refusal.why?.reason === 'unchecked';
        return refused<'breached' | 'unchecked' | Way | S>(start.refusal, {
            gone: 'ended',
            breached: 'breached',
            ...(unchecked && { unavailable: 'unchecked' }),
            ...own,
        });
    }
    const key = keyOf(member(start.body, 'uri'));
    if (key === null) return ['failed'];
    const other = judge(userOf(key.uri));
    return other === null ? ['key', key] : [other];
};

export const confirmed = async <S = never>(request: Request, code: string, own: Partial<Record<Refusal['reason'], S>> = {}, keep = false): Promise<['codes' | 'done' | 'lost' | 'miscoded' | Way | S, Fields?]> => {
    const finish = await request('/api/v1/enrol/pair/finish', { code, ...(keep && { keep: true }) });
    return 'refusal' in finish && !unclear(finish.refusal) ? refused<'miscoded' | Way | S>(finish.refusal, { gone: 'ended', rejected: 'miscoded', ...own }) : completed(finish);
};
