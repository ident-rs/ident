export type Drawn = { png: string; url: string };

export const SIDE = 192;
const MOST_BYTES = 32_767;
// a browser may add other chunks to a PNG, such as a colour profile
const DRAWS = ['IHDR', 'IDAT', 'IEND'];

export const bare = (png: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer>[] => {
    const parts = [png.subarray(0, 8)];
    const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
    for (let at = 8; at < png.length; ) {
        const end = at + 12 + view.getUint32(at);
        if (DRAWS.includes(String.fromCharCode(...png.subarray(at + 4, at + 8)))) parts.push(png.subarray(at, end));
        at = end;
    }
    return parts;
};

export const written = (bytes: Uint8Array): string => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join('')).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

/** The file is only ever the source of an image, so an SVG runs no script and loads nothing. */
export const drawing = async <T>(file: Blob, use: (image: HTMLImageElement) => Promise<T | null>): Promise<T | null> => {
    const from = URL.createObjectURL(file);
    try {
        const image = new Image();
        image.src = from;
        await image.decode();
        return await use(image);
    } catch {
        return null;
    } finally {
        URL.revokeObjectURL(from);
    }
};

export const small = (file: Blob): Promise<Blob | null> =>
    drawing(file, async (image) => {
        // an SVG may say no size of its own
        const [width, height] = [image.naturalWidth || SIDE, image.naturalHeight || SIDE];
        const by = SIDE / Math.max(width, height);
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = SIDE;
        const pen = canvas.getContext('2d');
        if (pen === null) return null;
        pen.imageSmoothingQuality = 'high';
        pen.drawImage(image, (SIDE - width * by) / 2, (SIDE - height * by) / 2, width * by, height * by);
        for (const step of [1, 8, 16, 32, 64, 128]) {
            if (step > 1) {
                const pixels = pen.getImageData(0, 0, SIDE, SIDE);
                pixels.data.forEach((value, i) => (pixels.data[i] = Math.round(value / step) * step));
                pen.putImageData(pixels, 0, 0);
            }
            const made = await new Promise<Blob | null>((done) => canvas.toBlob(done, 'image/png'));
            if (made === null) return null;
            const png = new Blob(bare(new Uint8Array(await made.arrayBuffer())), { type: 'image/png' });
            if (png.size <= MOST_BYTES) return png;
        }
        return null;
    });

export const drawn = async (file: Blob): Promise<Drawn | null> => {
    const png = await small(file);
    return png && { png: written(new Uint8Array(await png.arrayBuffer())), url: URL.createObjectURL(png) };
};
