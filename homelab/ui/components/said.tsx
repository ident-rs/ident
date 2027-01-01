/** @jsxImportSource react */
import { Toast } from '@base-ui/react/toast';
import { useEffect } from 'react';
import type { ReactNode } from 'react';
import type { Said as What } from '../script/told.ts';

const All = () =>
    Toast.useToastManager().toasts.map((one) => (
        <Toast.Root key={one.id} toast={one} swipeDirection={[]} className="told">
            <Toast.Content><Toast.Title render={<p />} /><Toast.Action className="plain" />{one.type !== 'working' && <Toast.Close className="quiet">Close</Toast.Close>}</Toast.Content>
        </Toast.Root>
    ));

/** Where what was done is said, beside the title of the page, until the next act. */
export const Telling = ({ children }: { children: ReactNode }) => (
    <Toast.Provider timeout={0} limit={1}>
        {children}
        <Toast.Viewport className="telling" aria-label="Messages"><All /></Toast.Viewport>
    </Toast.Provider>
);
export const Said = ({ said, again }: { said: What | null; again: () => void }) => {
    const { add, close } = Toast.useToastManager();
    useEffect(() => {
        if (said === null) return undefined;
        const id = add({ title: said.text, type: said.is, priority: said.is === 'wrong' ? 'high' : 'low', ...(said.again && { actionProps: { children: 'Read again', onClick: again } }) });
        return () => close(id);
    }, [said]);
    return null;
};
