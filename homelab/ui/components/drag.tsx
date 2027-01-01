/** @jsxImportSource react */
import { useRef, useState } from 'react';
import type { DragEvent } from 'react';
import { spotOf } from '../script/listed.ts';
import type { Moved, Spot } from '../script/listed.ts';

type Over = { heading: string; id?: string };
const like = (one: Over, other: Over): boolean => one.heading === other.heading && one.id === other.id;

/** Drags rows and sections among each other. A section goes before or after the whole of another. */
export const useDrag = (sections: readonly (readonly [heading: string, ids: readonly string[]])[], drop: (moved: Moved, to: Spot) => void) => {
    const moved = useRef<Moved | null>(null);
    const [aim, take] = useState<{ over: Over; side: 'before' | 'after'; to: Spot } | null>(null);
    const end = (): void => {
        moved.current = null;
        take(null);
    };
    return {
        from: (what: Moved, name: string) => ({
            draggable: true,
            onDragStart: ({ dataTransfer }: DragEvent): void => {
                moved.current = what;
                dataTransfer.effectAllowed = 'move';
                dataTransfer.setData('text/plain', name);
            },
            onDragEnd: end,
        }),
        to: (over: Over, whole = false) => ({
            'data-drop': aim !== null && like(aim.over, over) && ('heading' in (moved.current ?? {})) === whole ? aim.side : undefined,
            onDragOver: (event: DragEvent<HTMLElement>): void => {
                const what = moved.current;
                if (what === null || 'heading' in what !== whole) return;
                event.preventDefault();
                event.stopPropagation();
                const { top, height } = event.currentTarget.getBoundingClientRect();
                const below = (over.id === undefined && !whole) || event.clientY > top + height / 2;
                const to = spotOf(sections, what, over, below);
                const next = to && { over, side: below ? 'after' as const : 'before' as const, to };
                if (JSON.stringify(next) !== JSON.stringify(aim)) take(next);
            },
            onDrop: (event: DragEvent): void => {
                const what = moved.current;
                if (what === null || 'heading' in what !== whole) return;
                event.preventDefault();
                event.stopPropagation();
                if (aim !== null) drop(what, aim.to);
                end();
            },
        }),
    };
};

type Dropped = globalThis.DragEvent;
/** Lets a place take the files that are dropped on it. */
export const dropping = (place: HTMLElement, take: (files: FileList, event: Dropped) => void): void => {
    const has = ({ dataTransfer }: Dropped): boolean => dataTransfer?.types.includes('Files') === true;
    place.addEventListener('dragover', (event) => {
        if (!has(event)) return;
        event.preventDefault();
        place.dataset['over'] = '';
    });
    place.addEventListener('dragleave', ({ relatedTarget }) => {
        if (!(relatedTarget instanceof Node && place.contains(relatedTarget))) delete place.dataset['over'];
    });
    place.addEventListener('drop', (event) => {
        delete place.dataset['over'];
        if (!has(event) || event.dataTransfer === null) return;
        event.preventDefault();
        take(event.dataTransfer.files, event);
    });
};
