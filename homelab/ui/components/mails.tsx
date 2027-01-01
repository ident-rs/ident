/** @jsxImportSource react */
import type { ReactNode } from 'react';

/** What needs a deployment that sends mail, and what stands there where it sends none. */
export const Mails = ({ children, none = null }: { children: ReactNode; none?: ReactNode }) => <>{'document' in globalThis && document.documentElement.dataset['mails'] === undefined ? none : children}</>;
