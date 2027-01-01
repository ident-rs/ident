import { standing, supported } from './ceremony.ts';
import { regaining, VIEWS } from './regain.ts';
import type { State } from './regain.ts';
import { passwords } from './say.ts';
import { driven, entered, sent, showing, without, world } from './steps.ts';

export const show = showing<State>(VIEWS);

const way = standing(supported(globalThis.PublicKeyCredential), passwords(), navigator);
without(way);
const ports = world<State>(show);
const { regain, mail, ...steps } = regaining(ports);
sent('by-code', () => regain(entered('identifier'), entered('recovery-code')));
sent('by-mail', () => mail(entered('email')));
driven(steps, show);
// the code that opened the steps is spent, so a page that is loaded again goes on with them
show(ports.known === '' ? way : 'founded');
