import { Enrolment, headingOf } from '../components/enrolment.tsx';
import type { Own } from '../components/enrolment.tsx';
import { Link } from '../components/link.tsx';
import { Places } from '../components/place.tsx';
import type { Page } from '../components/single.tsx';
import { linked } from '../script/redeem.ts';
import type { Linked, State } from '../script/redeem.ts';
import { begun } from '../script/steps.ts';
import type { Seen } from '../script/steps.ts';

const SAYS = {
    inside: 'Passkeys may not work inside another app. Copy the link from your message into your usual browser.',
    'password-only': 'This browser cannot make passkeys. Copy the link from your message into another browser, or use a password.',
    unsupported: 'This browser cannot make passkeys. Copy the link from your message into another browser.',
    cookieless: 'This page needs cookies, and this browser did not keep them. Allow cookies here and load the page again, or open your link in another browser.',
    unlinked: <>This page needs the whole link. Copy all of it from your message, or ask for a new one. Already set up? <Link to="/login">Sign in</Link>.</>,
    sending: 'Opening your link.',
    gone: 'This link was used, replaced or is too old. Sign in, or ask for a new one.',
    cancelled: 'No passkey was made. Check that this device has a screen lock and try again, or open the link on your phone.',
    ended: 'This took too long, or was finished elsewhere. Open your newest link again, or sign in.',
    unkept: 'This took too long, or was finished elsewhere. Delete the new passkey on your device, then open your newest link again, or sign in.',
    replaced: 'Another account was opened in this browser meanwhile, so nothing was set here. Open your link again.',
} satisfies Own<State, 'ready' | 'unseen'>;
/** A device that is added has no recovery codes. */
const unseen = (device: boolean) => <>Try to sign in{!device && ', then make new recovery codes under Your account'}. If you cannot, ask for a new link.</>;

const Invited = ({ seen, acts }: { seen: Seen<State>; acts: Linked }) => <Places at={seen.view} moved={seen.moved}><Enrolment seen={seen} words={{ ...SAYS, unseen: unseen(seen.device) }} acts={acts} /></Places>;

export const page: Page<Seen<State>, Linked> = { first: begun('ready', 'passkey'), acts: linked, heading: headingOf, draw: (seen, acts) => <Invited seen={seen} acts={acts} /> };
