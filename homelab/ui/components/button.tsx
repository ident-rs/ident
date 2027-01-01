/** @jsxImportSource react */
import { Button as Base } from '@base-ui/react/button';
import { useId } from 'react';
import type { ReactNode, Ref } from 'react';

type Look = 'main' | 'plain' | 'away' | 'quiet' | 'quiet away' | 'picture';
const LOOKS: Record<Look, string> = { 'main': '', 'plain': 'plain', 'away': 'away', 'quiet': 'quiet', 'quiet away': 'quiet away', 'picture': 'picture' };

/** One that is `busy`, or `off` as there is nothing to do, keeps the focus and does nothing. `opens` says that a question follows, `pressed` that it stands for what is so now, `unfolds` whether more stands beside it now, and `about` which of several alike it is. One that mends what is `wrong` takes the focus as a field does, and one that `rests` takes it where what had it is gone. What is `said` above it goes for it, and is read out with it. */
export const Button = ({ does, look = 'plain', busy = false, off = false, opens = false, pressed, unfolds, about, wrong = false, rests = false, said, ref, children }: { does: () => void; look?: Look; busy?: boolean; off?: boolean; opens?: boolean; pressed?: boolean; unfolds?: boolean; about?: ReactNode; wrong?: boolean; rests?: boolean; said?: ReactNode; ref?: Ref<HTMLButtonElement>; children: ReactNode }) => {
    const id = useId();
    const button = <Base ref={ref} className={LOOKS[look]} disabled={busy || off} focusableWhenDisabled aria-haspopup={opens ? 'dialog' : undefined} aria-pressed={pressed} aria-expanded={unfolds} aria-describedby={said === undefined ? undefined : id} data-wrong={wrong || undefined} data-rests={rests || undefined} onClick={does}>{children}{about !== undefined && <span className="unseen"> {about}</span>}</Base>;
    return said === undefined ? button : <><p id={id}>{said}</p>{button}</>;
};
/** Sends the form that it stands in. */
export const Send = ({ look = 'main', busy = false, children }: { look?: Look; busy?: boolean; children: ReactNode }) => <Base type="submit" className={LOOKS[look]} disabled={busy} focusableWhenDisabled>{children}</Base>;
export const Choice = ({ children }: { children: ReactNode }) => <div className="choice">{children}</div>;
