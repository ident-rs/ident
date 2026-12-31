import { address } from './proof.ts';

export type Names = { username: string; email: string; name: string };

const LOCAL = /^[A-Za-z0-9!#$%&'*+=?^_`{|}~/-]+(?:[.][A-Za-z0-9!#$%&'*+=?^_`{|}~/-]+)*$/;
const DOMAIN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:[.][a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

export const isLine = (text: string): boolean => {
    const points = [...text].map((c) => c.codePointAt(0) ?? 0);
    return points.length > 0 && points.length <= 64 && points.every((p) => p >= 32 && !(p >= 127 && p < 160));
};

export const isEmail = (text: string): boolean => {
    const [local = '', domain = '', ...more] = text.split('@');
    return more.length === 0 && text.length <= 254 && local.length <= 64 && LOCAL.test(local) && DOMAIN.test(domain);
};

export const tidy = ({ username, email, name }: Names): Names => ({ username: username.trim(), email: address(email), name: name.trim() });

/** The host's own refusal does not say which it was. */
export const faults = ({ username, email, name }: Names): (keyof Names)[] => {
    const wrong: (keyof Names)[] = [];
    if (!/^(?!.*[.]{2})[a-z](?:[a-z0-9._-]{0,30}[a-z0-9_-])?$/.test(username)) wrong.push('username');
    if (!isEmail(email)) wrong.push('email');
    if (!isLine(name)) wrong.push('name');
    return wrong;
};
