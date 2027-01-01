/** @jsxImportSource react */
import type { ReactNode } from 'react';

const BUILT = !('document' in globalThis);
// the build does not know the deployment, so base.css hides there what does not go with the root of the page
/** What needs a deployment that sends mail, and what stands there where it sends none. */
export const Mails = ({ children, none = null }: { children: ReactNode; none?: ReactNode }) => (BUILT ? <span data-mail="">{children}</span> : <>{document.documentElement.dataset['mails'] === undefined ? none : children}</>);
/** What needs a deployment where people can have a password. */
export const Passwords = ({ children }: { children: ReactNode }) => (BUILT ? <span data-password="">{children}</span> : <>{document.documentElement.dataset['passwords'] !== undefined && children}</>);
