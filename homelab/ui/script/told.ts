/** What a page of the administrators says in every case alike. */
export type Said = { text: string; is: 'done' | 'wrong' | 'working'; again: boolean };

export const counted = (n: number, one: string, more: string): string => `${n} ${n === 1 ? one : more}`;

export const TOLD = {
    loading: 'Reading.',
    working: 'Working.',
    waiting: 'Waiting for your passkey.',
    checking: 'Checking.',
    check: 'Look at the marked fields.',
    unread: 'This could not be read.',
    partly: 'Some people could not be read, so this list is not complete.',
    'signed-out': 'You are signed out.',
    over: 'You are signed out. What you typed is still here. Sign in on another tab, then go on here.',
    forbidden: 'Only an administrator can see this page.',
    unproven: 'Not confirmed, so nothing is changed.',
    busy: 'The server is busy, and nothing is changed. Try again in a moment.',
    undecided: 'There was no answer, so this may or may not be done.',
    unsure: 'There was no answer. The page shows what is saved now.',
    changed: 'Somebody else changed this, so it is not done. Look again before you repeat it.',
    uncopied: 'This browser did not copy it. Select it and copy it by hand.',
    stale: 'It is done, but the page could not be read again.',
    spent: 'The history takes no more of your changes today, and nothing is changed. Try again after midnight UTC, or ask another administrator.',
    failed: 'Something went wrong here. Look at what the page shows before you try again.',
} as const;

/** The same reference stands in the log of the host. */
export const referred = (text: string, reference = ''): string => (reference === '' ? text : `${text} Reference: ${reference}`);
export const limited = (seconds: string): string => `Too many tries, and nothing is changed. Try again in ${seconds} seconds.`;

/** What is wrong with a confirmation, which can be tried once more; nothing is changed by it. */
export const UNCONFIRMED: Readonly<Record<string, string>> = {
    check: 'Type your password and the six digits.',
    cancelled: 'No passkey was used. Try again.',
    rejected: 'That passkey did not work. Try again.',
    unmatched: 'That did not work. Type your password again, and wait for the next code. After several wrong tries, wait an hour.',
    busy: 'The server is busy. Try again in a moment.',
    limited: 'Too many tries. Wait a minute, then try again.',
    unreachable: 'There was no answer. Check your connection, then try again.',
    failed: 'Something went wrong here. Try again.',
};

/** What a page says of a state: a text in which `{seconds}` is a field of the state, and where to go from there. One that `refers` shows the reference, if an answer came. */
export type Says = string | { text: string; link?: { name: string; to: string }; refers?: boolean };
export type Told = { is: Said['is']; text: string; link?: { name: string; to: string }; reference?: string };
export const toldOf = (says: Says, is: Told['is'], fields: Readonly<Record<string, string>>): Told => {
    const { text, link, refers = false } = typeof says === 'string' ? { text: says } : says;
    const { reference = '' } = fields;
    return { is, text: text.replace(/\{(\w+)\}/g, (_, name: string) => fields[name] ?? ''), ...(link && { link }), ...(refers && reference !== '' && { reference }) };
};
/** The field of a confirmation that is wrong. */
export const provedBy = (at: string | undefined): 'password' | 'code' | undefined => (at === 'own-password' ? 'password' : at === 'own-code' ? 'code' : undefined);
