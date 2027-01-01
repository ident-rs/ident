import { MOST_PICTURES } from './form.ts';
import type { Made } from './picture.ts';
import type { Picture } from './prose.ts';

export type Pictures = { all: Readonly<Record<string, Picture>>; drawn: (drawing: Promise<Made | null>) => Promise<Made | null | undefined>; named: () => readonly string[] };
type Calls = {
    pictures: () => Pictures | undefined;
    draw: (file: File) => Promise<Made | null>;
    /** The block that the next picture comes after. */
    place: () => string | null;
    /** Gives the block that the picture is. */
    put: (id: string, after: string | null) => string;
    say: (says: string) => void;
};
export type Adding = {
    /** `first` is told the block of the first picture of these. */
    take: (files: readonly File[], first?: (block: string) => void) => void;
    /** Waits for what is still drawn. It is false where that brought a message. */
    done: () => Promise<boolean>;
};

const NO_PICTURES = 'There are no pictures in this text.';
const NO_ROOM = `There can be no more than ${MOST_PICTURES} pictures, with the banner and the logos of apps.`;
const unread = ({ name }: File): string => `${name} is no picture this browser can read.`;

/** Pictures given to a text come into it one after the other, at the place it had for them when they were given. */
export const adding = ({ pictures, draw, place, put, say }: Calls): Adding => {
    let drawing = Promise.resolve();
    let faults: string[] = [];
    let [waiting, missed] = [0, 0];
    const tell = (): void => say([...new Set(faults), ...(waiting > 0 ? ['Reading the picture.'] : [])].join(' '));
    return {
        take: (files, first) => {
            const at = pictures();
            if (at === undefined) return say(NO_PICTURES);
            const found = files.filter(({ type }) => type.startsWith('image/'));
            const room = found.slice(0, Math.max(0, MOST_PICTURES - at.named().length - waiting));
            faults = [...files.filter((file) => !found.includes(file)).map(unread), ...(room.length < found.length ? [NO_ROOM] : [])];
            waiting += room.length;
            tell();
            let after = place();
            let told = first;
            for (const file of room) {
                const made = at.drawn(drawing.then(() => draw(file)));
                drawing = made.then((one) => {
                    waiting--;
                    if (one === null) {
                        faults.push(unread(file));
                        missed++;
                    } else if (one !== undefined) {
                        after = put(one.id, after);
                        told?.(after);
                        told = undefined;
                    }
                    tell();
                });
            }
        },
        done: async () => {
            const before = missed;
            await drawing;
            if (missed !== before) return false;
            faults = [];
            tell();
            return true;
        },
    };
};
