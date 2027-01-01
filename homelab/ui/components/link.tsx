/** @jsxImportSource react */
import { Fragment } from 'react';
import type { ReactNode } from 'react';

/** `here` marks the one that is open. One that is the main act of a page looks as a `button`, and another act as a plain one. One that is `fast` goes along when its row is dragged. */
export const Link = ({ to, here = false, button = false, fast = false, children }: { to: string; here?: boolean; button?: boolean | 'plain'; fast?: boolean; children: ReactNode }) => <a href={to} className={button === 'plain' ? 'button plain' : button ? 'button' : undefined} draggable={fast ? false : undefined} aria-current={here ? 'true' : undefined}>{children}</a>;
/** The groups by name, each with its page. They stand over the link of the row that they are in. */
export const Groups = ({ names }: { names: readonly string[] }) => <>{names.map((name, n) => <Fragment key={name}>{n > 0 && ', '}<a className="in-row" href={`/groups#group=${name}`}>{name}</a></Fragment>)}</>;
