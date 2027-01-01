import type { State } from '../script/decision.ts';
import type { Fields } from '../script/saying.ts';

export const asked = { username: 'ben', client: 'notes-app', name: 'The family notes', scope: 'openid profile email groups offline_access notes.read', resource: 'https://notes.example/api' };

export const fixtures = {
    loading: {},
    ready: asked,
    closed: { ...asked, scope: '' },
    sending: asked,
    sent: asked,
    missing: {},
    gone: {},
    'signed-out': {},
    busy: { ...asked, alike: 'yes' },
    limited: { ...asked, seconds: '60' },
    unreachable: asked,
    failed: { ...asked, name: '', reference: 'abcdefghijkl' },
} satisfies Record<State, Fields>;
