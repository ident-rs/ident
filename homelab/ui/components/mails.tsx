/** @jsxImportSource react */
import type { ReactNode } from 'react';

/** What needs a deployment that sends mail, and what stands there where it sends none. */
export const Mails = ({ children, none = null }: { children: ReactNode; none?: ReactNode }) => <>{'document' in globalThis && document.documentElement.dataset['mails'] === undefined ? none : children}</>;
/** What needs a deployment where people can have a password. */
export const Passwords = ({ children }: { children: ReactNode }) => <>{'document' in globalThis && document.documentElement.dataset['passwords'] === undefined ? null : children}</>;
