/** @jsxImportSource react */
import { Tabs as Base } from '@base-ui/react/tabs';
import type { ReactNode } from 'react';

/** The parts of what is open, one at a time. Whoever gives the `value` may leave it as it is at a press. */
export const Tabs = <T extends string>({ label, all, value, turn, children }: { label: string; all: readonly { id: T; name: string }[]; value: T; turn: (to: T) => void; children: ReactNode }) => (
    <Base.Root value={value} onValueChange={(to) => turn(to as T)}>
        <Base.List className="tabs" aria-label={label}>{all.map(({ id, name }) => <Base.Tab key={id} value={id}>{name}</Base.Tab>)}</Base.List>
        <Base.Panel key={value} value={value}>{children}</Base.Panel>
    </Base.Root>
);
