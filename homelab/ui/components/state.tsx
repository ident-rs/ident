/** @jsxImportSource react */
import type { ReactNode } from 'react';
import { referred, TOLD } from '../script/told.ts';
import { Button } from './button.tsx';
import { Link } from './link.tsx';

type Is = { is: 'empty'; children: ReactNode } | { is: 'reading' | 'signed-out' | 'forbidden' | 'unread' | 'unproven'; again: () => void; reference?: string };

/** What stands in the place of something that is not there: nothing yet, still on its way, or not to be had. */
export const State = (now: Is) => {
    if (now.is === 'empty') return <div className="state">{now.children}</div>;
    if (now.is === 'reading') return <p className="state late" role="status">{TOLD.loading}</p>;
    if (now.is === 'signed-out') return <p className="state" role="alert">{TOLD['signed-out']} <Link to="/login">Sign in</Link></p>;
    if (now.is === 'forbidden') return <p className="state" role="alert">{TOLD.forbidden} <Link to="/">Services</Link></p>;
    return <div className="state"><p role="alert">{now.is === 'unproven' ? TOLD.unproven : referred(TOLD.unread, now.reference)}</p><Button does={now.again}>Read again</Button></div>;
};
