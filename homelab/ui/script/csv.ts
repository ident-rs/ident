// a spreadsheet takes a cell that begins so for a formula; the tab stands inside the quotes
const cell = (text: string): string => `"${/^[=+\-@\t\r\n＝＋－＠]/.test(text) ? '\t' : ''}${text.replaceAll('"', '""')}"`;
/** For a spreadsheet, which knows by the first sign that it is UTF-8. */
export const csv = (lines: readonly (readonly string[])[]): string => `\uFEFF${lines.map((line) => line.map(cell).join(',')).join('\r\n')}\r\n`;

const two = (n: number): string => String(n).padStart(2, '0');
/** The day where the browser is. */
export const dated = (name: string, now = new Date()): string => `${name}-${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}.csv`;
