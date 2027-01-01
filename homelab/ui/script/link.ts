import { standing, supported } from './ceremony.ts';
import { linkOf, redeeming, VIEWS } from './redeem.ts';
import type { State } from './redeem.ts';
import { passwords } from './say.ts';
import { driven, showing, without, world } from './steps.ts';
import type { Fields } from './steps.ts';

const way = standing(supported(globalThis.PublicKeyCredential), passwords(), navigator);
const put = showing<State>(VIEWS, linkOf);
export const show = (state: State, fields?: Fields): void => put(state !== 'founded' ? state : way === 'password-only' && fields?.['device'] ? 'unsupported' : way, fields);

// the link stays in the address until it is spent, so that the page can be loaded again or opened in another browser
const link = linkOf(location.href);
// another link pasted into a tab that has the page open changes the fragment and loads nothing
addEventListener('hashchange', () => ![null, link].includes(linkOf(location.href)) && location.reload());

without(way);
const ports = world<State>(show, linkOf);
const { redeem, ...steps } = redeeming(link, ports);
driven(steps, show);
show(link === null && ports.known === '' ? 'unlinked' : way);
if (link !== null && way !== 'unsupported' && way !== 'cookieless') void redeem();
