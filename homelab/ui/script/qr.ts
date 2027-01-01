// QR codes as ISO/IEC 18004:2015 has them: byte mode, error correction level L, versions 5 to 21.
// An `otpauth` address has 898 characters at the most (homelab/ident-accounts/src/password.rs), and version 21 holds 929.

const FIRST = 5;
// table 9: the error correction codewords of a block, and the blocks
const BLOCKS = [[26, 1], [18, 2], [20, 2], [24, 2], [30, 2], [18, 4], [20, 4], [24, 4], [26, 4], [30, 4], [22, 6], [24, 6], [28, 6], [30, 6], [28, 7], [28, 8], [28, 8]] as const;
// table 10
const MASKS: readonly ((y: number, x: number) => boolean)[] = [
    (y, x) => (y + x) % 2 === 0,
    (y) => y % 2 === 0,
    (_, x) => x % 3 === 0,
    (y, x) => (y + x) % 3 === 0,
    (y, x) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0,
    (y, x) => ((y * x) % 2) + ((y * x) % 3) === 0,
    (y, x) => (((y * x) % 2) + ((y * x) % 3)) % 2 === 0,
    (y, x) => (((y + x) % 2) + ((y * x) % 3)) % 2 === 0,
];

type Grid = (number | undefined)[][];

const put = (grid: Grid, y: number, x: number, dark: boolean | number): void => {
    const row = grid[y];
    if (row !== undefined && x >= 0 && x < grid.length) row[x] = Number(dark);
};

// annexes C and D
const checked = (value: number, by: number): number => {
    const width = 31 - Math.clz32(by);
    let rest = value << width;
    while (rest >= 1 << width) rest ^= by << (Math.clz32(by) - Math.clz32(rest));
    return (value << width) | rest;
};

// 6.3, 7.10
const framed = (version: number): Grid => {
    const size = 17 + 4 * version;
    const grid: Grid = Array.from({ length: size }, () => Array.from({ length: size }, () => undefined));
    for (let at = 0; at < size; at++) {
        put(grid, 6, at, at % 2 === 0);
        put(grid, at, 6, at % 2 === 0);
    }
    const square = (y: number, x: number, reach: number, light: readonly number[]): void => {
        for (let dy = -reach; dy <= reach; dy++) for (let dx = -reach; dx <= reach; dx++) put(grid, y + dy, x + dx, !light.includes(Math.max(Math.abs(dy), Math.abs(dx))));
    };
    for (const [y, x] of [[3, 3], [3, size - 4], [size - 4, 3]] as const) square(y, x, 4, [2, 4]);
    // annex E
    const gaps = Math.floor(version / 7) + 1;
    const step = 2 * Math.ceil((size - 13) / (2 * gaps));
    const centres = [6, ...Array.from({ length: gaps }, (_, n) => size - 7 - n * step)];
    for (const y of centres) for (const x of centres) if (!((y === 6 && (x === 6 || x === size - 7)) || (x === 6 && y === size - 7))) square(y, x, 2, [1]);
    if (version >= 7) {
        const bits = checked(version, 0x1f25);
        for (let n = 0; n < 18; n++) {
            put(grid, Math.floor(n / 3), size - 11 + (n % 3), (bits >> n) & 1);
            put(grid, size - 11 + (n % 3), Math.floor(n / 3), (bits >> n) & 1);
        }
    }
    return grid;
};

// 7.9
const formatted = (grid: Grid, mask: number): void => {
    const size = grid.length;
    const bits = checked(0b01000 | mask, 0x537) ^ 0x5412;
    for (let n = 0; n < 15; n++) {
        const dark = (bits >> n) & 1;
        if (n < 8) put(grid, n < 6 ? n : n + 1, 8, dark);
        else put(grid, 8, n === 8 ? 7 : 14 - n, dark);
        if (n < 8) put(grid, 8, size - 1 - n, dark);
        else put(grid, size - 15 + n, 8, dark);
    }
    put(grid, size - 8, 8, 1);
};

// GF(256) by x^8 + x^4 + x^3 + x^2 + 1
const times = (a: number, b: number): number => {
    let product = 0;
    for (let [left, right] = [a, b]; right > 0; right >>= 1) {
        if (right & 1) product ^= left;
        left = (left << 1) ^ ((left >> 7) * 0x11d);
    }
    return product;
};

// 7.5.2, annex A
const corrected = (block: readonly number[], count: number): number[] => {
    let divisor = [1];
    for (let n = 0, root = 1; n < count; n++, root = times(root, 2)) divisor = [...divisor, 0].map((one, at) => one ^ times(divisor[at - 1] ?? 0, root));
    const rest = [...block, ...Array<number>(count).fill(0)];
    for (let at = 0; at < block.length; at++) {
        const lead = rest[at] ?? 0;
        divisor.forEach((one, n) => (rest[at + n] = (rest[at + n] ?? 0) ^ times(one, lead)));
    }
    return rest.slice(block.length);
};

// 7.6
const woven = (blocks: readonly (readonly number[])[]): number[] =>
    Array.from({ length: Math.max(...blocks.map(({ length }) => length)) }, (_, at) => blocks.flatMap((block) => block[at] ?? [])).flat();

// 7.4
const written = (text: string, version: number, room: number): number[] | null => {
    const bytes = new TextEncoder().encode(text);
    const byte = (value: number): string => value.toString(2).padStart(8, '0');
    const bits = `0100${bytes.length.toString(2).padStart(version < 10 ? 8 : 16, '0')}${Array.from(bytes, byte).join('')}`;
    if (bits.length > room * 8) return null;
    const ended = bits + '0'.repeat(Math.min(4, room * 8 - bits.length));
    const words = ended.padEnd(Math.ceil(ended.length / 8) * 8, '0').match(/.{8}/g) ?? [];
    return Array.from({ length: room }, (_, at) => (at < words.length ? parseInt(words[at] ?? '', 2) : (at - words.length) % 2 === 0 ? 0xec : 0x11));
};

// 7.8.3
const penalty = (rows: readonly string[]): number => {
    const columns = Array.from(rows, (_, x) => rows.map((row) => row[x]).join(''));
    let sum = 0;
    for (const line of [...rows, ...columns]) {
        for (const [run] of line.matchAll(/0{5,}|1{5,}/g)) sum += run.length - 2;
        sum += 40 * [...line.matchAll(/(?=10111010000)|(?<=0000)(?=1011101)/g)].length;
    }
    rows.slice(1).forEach((row, y) => {
        for (let x = 1; x < row.length; x++) if (new Set([row[x], row[x - 1], rows[y]?.[x], rows[y]?.[x - 1]]).size === 1) sum += 3;
    });
    const dark = rows.join('').replaceAll('0', '').length / rows.length ** 2;
    return sum + 10 * Math.floor(Math.abs(dark * 100 - 50) / 5);
};

export const symbolOf = (text: string): string[] | null => {
    for (const [at, [count, blocks]] of BLOCKS.entries()) {
        const version = FIRST + at;
        const grid = framed(version);
        const size = grid.length;
        formatted(grid, 0);
        // 7.7.3
        const free: [number, number][] = [];
        for (let right = size - 1, up = true; right > 0; right -= right === 8 ? 3 : 2, up = !up)
            for (let n = 0; n < size; n++) for (const x of [right, right - 1]) if (grid[up ? size - 1 - n : n]?.[x] === undefined) free.push([up ? size - 1 - n : n, x]);
        const room = Math.floor(free.length / 8) - count * blocks;
        const words = written(text, version, room);
        if (words === null) continue;
        const start = (n: number): number => n * Math.floor(room / blocks) + Math.max(0, n - (blocks - (room % blocks)));
        const parts = Array.from({ length: blocks }, (_, n) => words.slice(start(n), start(n + 1)));
        const stream = [...woven(parts), ...woven(parts.map((part) => corrected(part, count)))];
        const masked = MASKS.map((turns, mask) => {
            formatted(grid, mask);
            free.forEach(([y, x], n) => put(grid, y, x, (((stream[n >> 3] ?? 0) >> (7 - (n % 8))) & 1) ^ Number(turns(y, x))));
            return grid.map((row) => row.join(''));
        });
        const scores = masked.map(penalty);
        return masked[scores.indexOf(Math.min(...scores))] ?? null;
    }
    return null;
};

/** What is drawn of a symbol, with four light modules around it (ISO/IEC 18004, 6.3.8) and each module a whole number of pixels. */
export const tracedOf = (rows: readonly string[]): { size: number; width: number; path: string } => {
    const size = rows.length + 8;
    return { size, width: size * Math.ceil(200 / size), path: rows.flatMap((row, y) => Array.from(row.matchAll(/1+/g), ({ 0: run, index }) => `M${index + 4} ${y + 4}h${run.length}v1h-${run.length}z`)).join('') };
};
