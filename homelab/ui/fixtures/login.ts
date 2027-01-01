import type { Fields } from '../script/saying.ts';
import type { State } from '../script/sign-in.ts';

export const fixtures = {
    ready: { client: 'The family notes' },
    out: {},
    new: {},
    device: {},
    check: {},
    passkey: { client: 'The family notes' },
    waiting: {},
    checking: {},
    'signed-in': {},
    cancelled: {},
    rejected: {},
    cookieless: {},
    unmatched: {},
    gone: {},
    busy: {},
    limited: { seconds: '60' },
    unreachable: {},
    inside: {},
    'password-only': {},
    unsupported: {},
    failed: { reference: 'abcdefghijkl' },
} satisfies Record<State, Fields>;
