import { standing, supported } from './ceremony.ts';
import { founding, tokenOf, VIEWS } from './found.ts';
import type { State } from './found.ts';
import { taken } from './resume.ts';
import { passwords } from './say.ts';
import { driven, entered, sent, showing, without, world } from './steps.ts';
import type { Fields } from './steps.ts';

const put = showing<State>(VIEWS);
/** The link leaves the address once its names are taken. */
export const show = (state: State, fields?: Fields): void => {
    put(state, fields);
    if (state === 'founded') taken(location, history);
};

const token = tokenOf(location.href);
// the link pasted into a tab that has the page open changes the fragment and loads nothing
addEventListener('hashchange', () => ![null, token].includes(tokenOf(location.href)) && location.reload());

const way = standing(supported(globalThis.PublicKeyCredential), passwords(), navigator);
without(way);
const ports = world<State>(show, tokenOf);
const { found, ...steps } = founding(token, ports);
sent('names', () => found({ username: entered('username'), email: entered('email'), name: entered('name') }));
driven(steps, show);
if (token === null) show(ports.known === '' ? 'unlinked' : 'founded');
else show(way === 'ready' ? 'names' : way);
