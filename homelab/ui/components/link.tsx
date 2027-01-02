/** @jsxImportSource react */
import { Fragment } from 'react';
import type { ReactNode } from 'react';

/** `here` marks the one that is open. One that is the main act of a page looks as a `button`, another act as a plain one, and one beside the matter as a quiet one. One that `comes` takes the focus of whoever goes there. One that is `fast` goes along when its row is dragged. `about` says which of several alike it is. */
export const Link = ({ to, here = false, button = false, fast = false, comes = false, about, children }: { to: string; here?: boolean; comes?: boolean; button?: boolean | 'plain' | 'quiet'; fast?: boolean; about?: ReactNode; children: ReactNode }) => <a id={comes ? 'comes' : undefined} href={to} className={button === 'quiet' ? 'quiet' : button === 'plain' ? 'button plain' : button ? 'button' : undefined} draggable={fast ? false : undefined} aria-current={here ? 'true' : undefined}>{children}{about !== undefined && <span className="unseen"> {about}</span>}</a>;
/** The groups by name, each with its page. They stand over the link of the row that they are in. */
export const Groups = ({ names }: { names: readonly string[] }) => <>{names.map((name, n) => <Fragment key={name}>{n > 0 && ', '}<a className="in-row" href={`/groups#group=${name}`}>{name}</a></Fragment>)}</>;
