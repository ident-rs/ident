import type { State } from '../script/leaving.ts';
import type { Fields } from '../script/saying.ts';

export const asked = { client: 'notes-app', name: 'The family notes' };

export const fixtures = {
    loading: {},
    ready: asked,
    sending: asked,
    leaving: {},
    'signed-out': {},
    kept: {},
    missing: {},
    refused: {},
    busy: asked,
    limited: { ...asked, seconds: '60' },
    unreachable: { client: '' },
    failed: { client: 'notes-app' },
} satisfies Record<State, Fields>;
