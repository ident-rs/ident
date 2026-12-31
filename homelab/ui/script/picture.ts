import { bare, drawing, SIDE, small, written } from './logo.ts';

export type Made = { id: string; pieces: string[]; at: string; width: number; height: number };

const [WIDEST, HIGHEST, MOST_BYTES] = [1600, 4800, 163_835];
// the most bytes of one text that the host reads as base64url
const PIECE = 48_000;

/** The `APP` segments and the comments of a JPEG hold what a browser writes beside the drawing. */
export const plain = (jpeg: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer>[] => {
    const parts = [jpeg.subarray(0, 2)];
    const view = new DataView(jpeg.buffer, jpeg.byteOffset, jpeg.byteLength);
    for (let at = 2; ; ) {
        const [marker, end] = [view.getUint8(at + 1), at + 2 + view.getUint16(at + 2)];
        if (marker === 0xda) return [...parts, jpeg.subarray(at)];
        if ((marker & 0xf0) !== 0xe0 && marker !== 0xfe) parts.push(jpeg.subarray(at, end));
        at = end;
    }
};

const encoded = async (canvas: HTMLCanvasElement, type: string, quality?: number): Promise<Blob> => {
    const made = await new Promise<Blob | null>((done) => canvas.toBlob(done, type, quality));
    if (made?.type !== type) throw new TypeError(type);
    return new Blob((type === 'image/png' ? bare : plain)(new Uint8Array(await made.arrayBuffer())), { type });
};

export const sizeOf = (width: number, height: number, lines: boolean): [number, number] => {
    const by = Math.min(WIDEST / width, HIGHEST / height, lines ? Infinity : 1);
    return [Math.max(1, Math.round(width * by)), Math.max(1, Math.round(height * by))];
};

const madeOf = async (drawn: Blob, width: number, height: number): Promise<Made> => {
    const bytes = new Uint8Array(await drawn.arrayBuffer());
    const id = written(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)).subarray(0, 16));
    const pieces = Array.from({ length: Math.ceil(bytes.length / PIECE) }, (_, i) => written(bytes.subarray(i * PIECE, (i + 1) * PIECE)));
    return { id, pieces, at: URL.createObjectURL(drawn), width, height };
};

export const badge = async (file: Blob): Promise<Made | null> => {
    const png = await small(file);
    return png && madeOf(png, SIDE, SIDE);
};

/** Flat colours stay exact as a PNG. Where that is much larger than a JPEG, as of a photo, it is a JPEG. */
export const pictured = (file: Blob): Promise<Made | null> =>
    drawing(file, async (image) => {
        const canvas = document.createElement('canvas');
        const pen = canvas.getContext('2d', { alpha: false });
        if (pen === null) return null;
        const fitting = async (): Promise<Blob | null> => {
            const [png, jpeg] = [await encoded(canvas, 'image/png'), await encoded(canvas, 'image/jpeg', 0.9)];
            if (png.size <= Math.min(MOST_BYTES, 2 * jpeg.size)) return png;
            if (jpeg.size <= MOST_BYTES) return jpeg;
            for (const quality of [0.8, 0.7]) {
                const less = await encoded(canvas, 'image/jpeg', quality);
                if (less.size <= MOST_BYTES) return less;
            }
            return null;
        };
        // an SVG may say no size of its own
        const [width, height] = sizeOf(image.naturalWidth || WIDEST, image.naturalHeight || WIDEST, file.type === 'image/svg+xml');
        for (const by of [1, 0.8, 0.6, 0.45, 0.3]) {
            [canvas.width, canvas.height] = [Math.max(1, Math.round(width * by)), Math.max(1, Math.round(height * by))];
            pen.fillStyle = '#fff';
            pen.fillRect(0, 0, canvas.width, canvas.height);
            pen.imageSmoothingQuality = 'high';
            pen.drawImage(image, 0, 0, canvas.width, canvas.height);
            const made = await fitting();
            if (made === null) continue;
            return madeOf(made, canvas.width, canvas.height);
        }
        return null;
    });
