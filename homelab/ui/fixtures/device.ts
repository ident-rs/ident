import type { Question, Shown, State } from '../script/user-code.ts';
import { me } from './admin.ts';

const started = Math.floor(Date.now() / 1000) - 130;
const asked: Question = { ticket: 'A'.repeat(43), client: 'notes-cli', name: 'Notes on the command line', scope: 'openid profile groups offline_access notes', resource: 'https://notes.example', started, expires: started + 600 };
const none: Shown = { me: null, question: null, proving: false, passkey: false, fields: {} };
const code: Shown = { ...none, me };
const question: Shown = { ...code, question: asked };
const proof: Shown = { ...question, proving: true };

export const fixtures = {
    loading: none,
    unread: none,
    ready: code,
    sending: question,
    question,
    allowed: code,
    denied: code,
    mistyped: code,
    missing: code,
    forbidden: code,
    over: code,
    lost: question,
    stranger: code,
    'signed-out': none,
    prove: proof,
    passkey: { ...proof, passkey: true },
    'no-passkey': code,
    waiting: proof,
    checking: proof,
    check: { ...proof, fields: { at: 'own-password' } },
    cancelled: proof,
    rejected: proof,
    unmatched: proof,
    unproven: question,
    busy: question,
    limited: { ...code, fields: { seconds: '60' } },
    unreachable: code,
    failed: { ...code, fields: { reference: 'abcdefghijkl' } },
} satisfies Record<State, Shown>;
