import type { Fields, State } from '../script/sign-in.ts';

export const fixtures = {
    ready: {},
    out: {},
    new: {},
    device: {},
    check: {},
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
    failed: {},
} satisfies Record<State, Fields>;
