import type { Action, Own, Shown, State } from '../script/own.ts';

export const own: Own = {
    id: 'x',
    username: 'ada',
    email: 'ada@id.example',
    name: 'Ada Lovelace',
    admin: true,
    end: null,
    passkeys: [
        { id: 'cGhvbmU', label: 'Phone', added: 1_790_000_000 },
        { id: 'a2V5', label: 'Key in the drawer', added: 1_791_000_000 },
    ],
    pair: true,
    codes_left: 8,
    codes_made: 1_790_000_000,
    sessions: [
        { id: 'b25l', created: 1_792_000_000, last_seen: 1_792_100_000, method: 'passkey', current: true, browser: 'Firefox on Linux', passkey: 'a2V5' },
        { id: 'dHdv', created: 1_792_050_000, last_seen: 1_792_060_000, method: 'pair', current: false, browser: 'Safari on iPhone', passkey: '' },
        { id: 'dHJl', created: 1_791_050_000, last_seen: 1_792_060_000, method: 'passkey', current: false, browser: 'A browser', passkey: '' },
        { id: 'Zm91', created: 1_791_050_000, last_seen: 1_792_060_000, method: 'passkey', current: false, browser: 'Edge on Windows', passkey: 'b2xk' },
    ],
    consents: [
        { id: 'bm90ZXM', client_id: 'notes-app', client_name: 'The family notes', resource: '', expires: 1_795_000_000 },
        { id: 'Zm9ydW0', client_id: 'forum-app', client_name: '', resource: 'https://forum.example/api', expires: 1_796_000_000 },
    ],
};

const remove: Action = { does: 'remove', id: 'cGhvbmU', label: 'Phone' };
const open: Shown = { own, asked: null, fields: {} };
const none: Shown = { own: null, asked: null, fields: {} };
const asking: Shown = { own, asked: { action: remove, proof: false }, fields: {} };
const proving: Shown = { own, asked: { action: remove, proof: true }, fields: {} };
const confirming: Shown = { own, asked: { action: { does: 'confirm' }, proof: false }, fields: {} };

export const fixtures = {
    loading: none,
    ready: { ...open, own: { ...own, end: 1_800_000_000 } },
    'signed-out': none,
    ask: asking,
    prove: proving,
    check: { ...open, asked: { action: { does: 'rename', id: 'cGhvbmU', label: 'Phone', to: '' }, proof: false } },
    working: asking,
    waiting: proving,
    checking: proving,
    added: open,
    breached: open,
    unchecked: open,
    key: { ...confirming, fields: { key: 'JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP', uri: 'otpauth://totp/Example:ada?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example' } },
    'key-copied': confirming,
    'key-uncopied': confirming,
    miscoded: confirming,
    paired: open,
    named: open,
    renamed: open,
    removed: open,
    unpaired: { ...open, own: { ...own, pair: false } },
    ended: { ...open, own: { ...own, sessions: own.sessions.slice(0, 1) } },
    some: { ...open, fields: { count: '1' } },
    left: none,
    revoked: { ...open, own: { ...own, consents: [] } },
    codes: { ...open, fields: { codes: 'AAAAAA-BBBBBB-CCCCCC-DDDDDD EEEEEE-FFFFFF-GGGGGG-HHHHHH' } },
    'codes-lost': open,
    device: { ...open, fields: { link: '/link#AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' } },
    'link-copied': none,
    'link-uncopied': none,
    copied: open,
    uncopied: open,
    cancelled: proving,
    rejected: proving,
    unmatched: proving,
    over: open,
    known: open,
    'last-method': open,
    missing: open,
    full: open,
    busy: open,
    limited: { ...open, fields: { seconds: '60' } },
    unreachable: none,
    unsupported: open,
    failed: open,
} satisfies Record<State, Shown>;
