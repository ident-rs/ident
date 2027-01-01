import type { Entry } from './people.ts';
import { time } from './when.ts';

/** What the history of a person says of each event of the host. `{}` is the application. */
export const EVENTS: Readonly<Record<string, string>> = {
    'logged-in': 'Signed in',
    'login-refused': 'A sign-in was refused',
    'stepped-up': 'Confirmed their sign-in',
    'logged-out': 'Signed out',
    'session-revoked': 'Signed out in one place',
    'sessions-revoked': 'Signed out everywhere',
    invited: 'Invited',
    founded: 'Made as the first administrator',
    'passkey-added': 'Added a passkey',
    'passkey-renamed': 'Renamed a passkey',
    'passkey-removed': 'Removed a passkey',
    'pair-set': 'Set a password and code',
    'pair-removed': 'Removed the password and code',
    'codes-renewed': 'Made new recovery codes',
    'recovery-code-used': 'Used a recovery code',
    'recovery-mailed': 'A recovery link was mailed',
    'admin-link-issued': 'A link was made for them',
    'device-link-issued': 'Made a link for another device',
    recovered: 'Set up a new way to sign in',
    'email-changed': 'The email address was changed',
    'email-vouched': 'An administrator confirmed the email address',
    'groups-changed': 'The groups were changed',
    'name-changed': 'The name was changed',
    'end-changed': 'The last day of access was changed',
    disabled: 'Sign-in was turned off',
    enabled: 'Sign-in was turned on',
    opened: 'The account was opened after a restore',
    'all-opened': 'Asked to open every account that a restore held',
    deleted: 'The account was deleted',
    witnessed: 'Said yes to {} on another device',
    'application-added': 'Asked to add the application {}',
    'application-changed': 'Asked to change the application {}',
    'application-secret-renewed': 'Asked to make a new secret for {}',
    'application-removed': 'Asked to remove the application {}',
    'services-changed': 'Asked to change the services or a message',
    other: 'Something else',
};
/** What an administrator set out to do to another person. */
export const ACTIONS: Readonly<Record<string, string>> = {
    invited: 'invite {}',
    'admin-link-issued': 'make a link for {}',
    disabled: 'turn off sign-in for {}',
    enabled: 'turn on sign-in for {}',
    opened: 'open the account of {}',
    deleted: 'delete {}',
    'groups-changed': 'change the groups of {}',
    'name-changed': 'change the name of {}',
    'end-changed': 'change the last day of {}',
    'email-changed': 'change the email address of {}',
    'email-vouched': 'confirm the email address of {}',
    'sessions-revoked': 'sign out {}',
    other: 'do something else to {}',
};
const wordOf = (words: Readonly<Record<string, string>>, one: string): string => (Object.hasOwn(words, one) ? words[one] : words['other']) ?? '';

export type Told = { text: string; small: string };
/** `called` names an account as far as it is known. */
export const toldOf = ({ at, event, actor, client, asked }: Entry, own: string, called: (id: string) => string): Told => ({
    text: asked === null ? wordOf(EVENTS, event).replace('{}', () => client) : `Asked to ${wordOf(ACTIONS, asked.action).replace('{}', () => called(asked.target))}`,
    small: `${time(at)}${actor === null ? ", by the operator's command" : actor === own ? '' : `, by ${called(actor)}`}`,
});
