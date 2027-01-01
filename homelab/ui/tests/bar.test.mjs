import assert from 'node:assert/strict';
import { test } from 'node:test';
import { signingOut } from '../script/bar.ts';

const page = (answer) => {
    const seen = [];
    const press = signingOut({ request: async (...asked) => (seen.push(asked), answer), show: (region, state, fields = {}) => seen.push([region, state, ...Object.values(fields)].join(' ')), go: (to) => seen.push(to), again: () => seen.push('again') });
    return { press, seen };
};
const SENT = ['POST', '/api/v1/logout', {}, 'id-ada'];

test('Sign out ends the session once, for the account in sight, and leads to the sign-in', async () => {
    const { press, seen } = page({ body: null });
    await Promise.all([press('id-ada'), press('id-ada')]);
    assert.deepEqual(seen, ['status going-out', SENT, 'status out', '/login?out']);
});

test('a sign-out refused because another account is signed in here loads the page again', async () => {
    const { press, seen } = page({ refusal: { reason: 'anonymous', seconds: '' } });
    await press('id-ada');
    assert.deepEqual(seen, ['status going-out', SENT, 'alert signed-out', 'again']);
});

for (const reason of ['busy', 'unreachable']) {
    test(`a sign-out answered ${reason} leads nowhere and can be tried again`, async () => {
        const { press, seen } = page({ refusal: { reason, seconds: '' } });
        await press('id-ada');
        await press('id-ada');
        assert.deepEqual(seen, ['status going-out', SENT, 'alert not-out', 'status going-out', SENT, 'alert not-out']);
    });
}

test('a sign-out that failed shows the reference of the answer', async () => {
    const { press, seen } = page({ refusal: { reason: 'failed', seconds: '', reference: 'abcdefghijkl' } });
    await press('id-ada');
    assert.equal(seen.at(-1), 'alert not-out abcdefghijkl');
});
