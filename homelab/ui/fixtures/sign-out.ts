import type { Fields, State } from '../script/leaving.ts';

export const asked = { client: 'notes-app', name: 'The family notes' };

export const fixtures = {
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
