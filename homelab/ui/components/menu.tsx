/** @jsxImportSource react */
import { Menu as Base } from '@base-ui/react/menu';
import { useEffect, useRef } from 'react';

/** One that `stays` leaves the menu open, so that it can be pressed again. */
export type Item = { name: string; does: () => void; off?: boolean; stays?: boolean };
/** One of a few, the one that is so now marked. */
export type Pick = { label: string; options: readonly { id: string; name: string }[]; value: string; does: (id: string) => void };

let awaited = '';
/** The focus goes to the button of this name once it is drawn anew, since what was done moved it. */
export const returning = (name: string): void => void (awaited = name);

/** What can be done with one thing of a list, behind one button. */
export const Menu = ({ name, first, pick, last }: { name: string; first: readonly Item[]; pick?: Pick; last: readonly Item[] }) => {
    const items = (all: readonly Item[]) => all.map(({ name, does, off = false, stays = false }) => <Base.Item key={name} className="item" disabled={off} closeOnClick={!stays} onClick={does}>{name}</Base.Item>);
    const button = useRef<HTMLButtonElement>(null);
    useEffect(() => {
        if (awaited !== name) return;
        awaited = '';
        setTimeout(() => { if (document.activeElement === document.body) button.current?.focus(); });
    }, []);
    return (
        <Base.Root modal={false}>
            <Base.Trigger ref={button} className="quiet dotted"><span className="dots" aria-hidden="true" /><span className="unseen">{name}</span></Base.Trigger>
            <Base.Portal>
                <Base.Positioner className="floats" align="end" sideOffset={4}>
                    <Base.Popup className="items">
                        {items(first)}
                        {pick !== undefined && (
                            <Base.RadioGroup className="choices" value={pick.value} onValueChange={(to) => { returning(name); pick.does(String(to)); }}>
                                <Base.GroupLabel className="note">{pick.label}</Base.GroupLabel>
                                {pick.options.map(({ id, name }) => <Base.RadioItem key={id} className="item" value={id} closeOnClick>{name}<Base.RadioItemIndicator className="ticked" /></Base.RadioItem>)}
                            </Base.RadioGroup>
                        )}
                        {items(last)}
                    </Base.Popup>
                </Base.Positioner>
            </Base.Portal>
        </Base.Root>
    );
};
