/** @jsxImportSource react */
import { Button as Base } from '@base-ui/react/button';
import type { ReactNode, Ref } from 'react';

type Look = 'main' | 'plain' | 'away' | 'quiet' | 'quiet away' | 'picture';
const LOOKS: Record<Look, string> = { 'main': '', 'plain': 'plain', 'away': 'away', 'quiet': 'quiet', 'quiet away': 'quiet away', 'picture': 'picture' };

/** One that is `busy`, or `off` as there is nothing to do, keeps the focus and does nothing. `opens` says that a question follows, `pressed` that it stands for what is so now, `unfolds` whether more stands beside it now, and `about` which of several alike it is. One that mends what is `wrong` takes the focus as a field does. */
export const Button = ({ does, look = 'plain', busy = false, off = false, opens = false, pressed, unfolds, about, wrong = false, ref, children }: { does: () => void; look?: Look; busy?: boolean; off?: boolean; opens?: boolean; pressed?: boolean; unfolds?: boolean; about?: ReactNode; wrong?: boolean; ref?: Ref<HTMLButtonElement>; children: ReactNode }) => (
    <Base ref={ref} className={LOOKS[look]} disabled={busy || off} focusableWhenDisabled aria-haspopup={opens ? 'dialog' : undefined} aria-pressed={pressed} aria-expanded={unfolds} data-wrong={wrong || undefined} onClick={does}>{children}{about !== undefined && <span className="unseen"> {about}</span>}</Base>
);
/** Sends the form that it stands in. */
export const Send = ({ look = 'main', busy = false, children }: { look?: Look; busy?: boolean; children: ReactNode }) => <Base type="submit" className={LOOKS[look]} disabled={busy} focusableWhenDisabled>{children}</Base>;
export const Choice = ({ children }: { children: ReactNode }) => <div className="choice">{children}</div>;
