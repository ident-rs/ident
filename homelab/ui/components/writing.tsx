/** @jsxImportSource react */
import { useEffect, useState } from 'react';
import type { ComponentType } from 'react';
import type { Given } from './editor.tsx';

let ready: ComponentType<Given> | null = null;
/** A text that an administrator writes for people. The editor is loaded once there is one to edit; until then, and where that fails, the text stays as it is. */
export const Writing = (given: Given) => {
    const [Editor, set] = useState<{ is: ComponentType<Given> | null }>({ is: ready });
    const [failed, fail] = useState(false);
    useEffect(() => {
        if (Editor.is !== null) return;
        void import('./editor.tsx').then(({ Editor: made }) => set({ is: (ready = made) }), () => fail(true));
    }, []);
    const { id, label } = given;
    return (
        <div className="one">
            <label id={`${id}-label`} onClick={() => document.getElementById(id)?.focus()}>{label}</label>
            {Editor.is !== null ? <Editor.is {...given} /> : failed ? <p className="wrong" role="alert">The editor could not be loaded. Load the page again.</p> : <p className="note" role="status">Loading the editor.</p>}
        </div>
    );
};
