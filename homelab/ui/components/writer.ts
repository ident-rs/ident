import { $createListItemNode, $createListNode, $isListItemNode, $isListNode, ListItemNode, ListNode, registerList } from '@lexical/list';
import { createEmptyHistoryState, registerHistory } from '@lexical/history';
import { $createHeadingNode, $isHeadingNode, HeadingNode, registerRichText } from '@lexical/rich-text';
import {
    $createLineBreakNode, $createParagraphNode, $createRangeSelection, $createTextNode, $getNearestNodeFromDOMNode, $getNodeByKey, $getRoot, $getSelection, $isDecoratorNode, $isElementNode, $isEventFromEmbeddedInput, $isLineBreakNode, $isNodeSelection,
    $isParagraphNode, $isRangeSelection, $isTextNode, $setSelection, CLEAR_HISTORY_COMMAND, COMMAND_PRIORITY_CRITICAL, CONTROLLED_TEXT_INSERTION_COMMAND, COPY_COMMAND, createEditor, CUT_COMMAND, DecoratorNode, DRAGSTART_COMMAND,
    DROP_COMMAND, FORMAT_TEXT_COMMAND, HISTORY_MERGE_TAG, INSERT_LINE_BREAK_COMMAND, INSERT_PARAGRAPH_COMMAND, IS_BOLD, IS_CODE, KEY_DOWN_COMMAND, KEY_ENTER_COMMAND, KEY_ESCAPE_COMMAND, LineBreakNode, mergeRegister, ParagraphNode,
    PASTE_COMMAND, RootNode, SKIP_DOM_SELECTION_TAG, SKIP_SCROLL_INTO_VIEW_TAG, TabNode, TextNode,
} from 'lexical';
import type { ElementNode, LexicalEditor, LexicalNode, NodeKey, PointType, RangeSelection } from 'lexical';
import { lineOf, misread, written } from '../script/marks.ts';
import { blocksIn } from '../script/pasted.ts';
import { blocksOf, piecesOf } from '../script/prose.ts';
import type { Block, Heading, Piece } from '../script/prose.ts';

export type Kind = 'heading' | 'list' | 'steps' | 'strong' | 'code';
export type Form = 'text' | 'line';
/** A picture of the text as it stands now, in the place that the text has for it. */
export type Stands = { key: NodeKey; id: string; says: string; first: boolean; last: boolean; place: HTMLElement | null };
export type Seen = { pressed: readonly Kind[]; pictures: readonly Stands[] };
type Calls = {
    changed: (text: string) => void;
    seen: (seen: Seen) => void;
    linking: () => void;
    files: (files: readonly File[]) => void;
    /** Whether there is such a picture, so that no text names one that is not to be had. */
    has: (id: string) => boolean;
};
export type Writer = {
    editor: LexicalEditor;
    text: () => string;
    put: (text: string) => void;
    focus: () => void;
    press: (kind: Kind) => void;
    /** Whether readers get a link of it. */
    link: (address: string) => boolean;
    /** The block that holds the caret, or else the last one. */
    place: () => NodeKey | null;
    /** Puts a picture after this block, or after the one with the caret where it is gone. */
    picture: (id: string, after: NodeKey | null) => NodeKey;
    say: (key: NodeKey, says: string) => void;
    move: (key: NodeKey, by: 1 | -1) => void;
    remove: (key: NodeKey) => void;
    gone: () => void;
};

const OWN = 'application/x-ident-text';
const STARTS = /^(##|-|\d{1,3}\.) /;
const MAIN = /Mac|iP(?:hone|ad)/.test(navigator.userAgent) ? 'metaKey' : 'ctrlKey';
const OURS = IS_BOLD | IS_CODE;
/** As another program takes what is copied. */
const lookOf = (blocks: readonly Block[]): HTMLElement[] => {
    const made = (tag: string, line: readonly Piece[]): HTMLElement => {
        const one = document.createElement(tag);
        one.append(...line.map(({ kind, text }) => {
            if (kind === 'text') return text;
            const piece = document.createElement(kind);
            piece.textContent = text;
            if (kind === 'a') piece.setAttribute('href', text);
            return piece;
        }));
        return one;
    };
    return blocks.map((of) => {
        if (of.kind === 'img') return made('p', [{ kind: 'text', text: of.says }]);
        if (of.kind === 'h2' || of.kind === 'p') return made(of.kind, of.items.flat());
        const list = made(of.kind, []);
        if (of.kind === 'ol') list.setAttribute('start', `${of.start}`);
        list.append(...of.items.map((line) => made('li', line)));
        return list;
    });
};
const QUIET = [HISTORY_MERGE_TAG, SKIP_DOM_SELECTION_TAG, SKIP_SCROLL_INTO_VIEW_TAG];

/** A picture has no more in the text than its place, in which components/editor.tsx draws it. */
export class PictureNode extends DecoratorNode<object> {
    __id: string;
    __says: string;
    constructor(id: string, says: string, key?: NodeKey) {
        super(key);
        [this.__id, this.__says] = [id, says];
    }
    static override getType(): string { return 'picture'; }
    static override clone(of: PictureNode): PictureNode { return new PictureNode(of.__id, of.__says, of.__key); }
    override createDOM(): HTMLElement {
        const place = document.createElement('figure');
        place.className = 'in-text';
        // what is typed in its field is not typed in the text
        for (const type of ['keydown', 'beforeinput', 'input', 'compositionstart', 'compositionend', 'copy', 'cut', 'paste']) place.addEventListener(type, (event) => { if (!(event instanceof KeyboardEvent && ['Escape', 'Tab'].includes(event.key)) && event.target !== place) event.stopPropagation(); });
        return place;
    }
    override updateDOM(): false { return false; }
    override decorate(): object { return {}; }
    override isInline(): false { return false; }
}
const $isPicture = (node: LexicalNode | null | undefined): node is PictureNode => node instanceof PictureNode;

// from the marks to the editor

const $inline = (pieces: readonly Piece[]): LexicalNode[] =>
    pieces.flatMap(({ kind, text }) => text.split('\n').flatMap((line, n) => [...(n > 0 ? [$createLineBreakNode()] : []), ...(line === '' ? [] : [$createTextNode(line).setFormat(kind === 'strong' ? IS_BOLD : kind === 'code' ? IS_CODE : 0)])]));
const $blocks = (blocks: readonly Block[], heading: Heading): LexicalNode[] =>
    blocks.flatMap((block, n): LexicalNode[] => {
        if (block.kind === 'img') return [new PictureNode(block.id, block.says)];
        const { kind, start, items } = block;
        if (kind === 'p') return [$createParagraphNode().append(...$inline(items.flat()))];
        if (kind === 'h2') return [$createHeadingNode(heading).append(...$inline(items.flat()))];
        const list = $createListNode(kind === 'ul' ? 'bullet' : 'number', start).append(...items.map((one) => $createListItemNode().append(...$inline(one))));
        // two lists of one kind would grow together without something between them
        return blocks[n - 1]?.kind === kind ? [$createParagraphNode(), list] : [list];
    });

// and back

type Cut = (node: TextNode) => string;
const whole: Cut = (node) => node.getTextContent();
const $pieces = (block: ElementNode, cut: Cut): Piece[] =>
    block.getChildren().flatMap((node): Piece[] => ($isLineBreakNode(node) ? [{ kind: 'text', text: '\n' }] : $isTextNode(node) ? [{ kind: node.hasFormat('code') ? 'code' : node.hasFormat('bold') ? 'strong' : 'text', text: cut(node) }] : []));
const $read = (nodes: readonly LexicalNode[], cut: Cut = whole, chosen: (node: LexicalNode) => boolean = () => true): Block[] =>
    nodes.flatMap((node): Block[] => {
        if ($isPicture(node)) return [{ kind: 'img', id: node.__id, says: node.__says }];
        if ($isListNode(node)) {
            const items = node.getChildren().filter((one): one is ListItemNode => $isListItemNode(one) && chosen(one));
            const before = node.getChildren().findIndex((one) => one.is(items[0] ?? null));
            return [{ kind: node.getListType() === 'number' ? 'ol' : 'ul', start: node.getStart() + Math.max(before, 0), items: items.map((one) => $pieces(one, cut)) }];
        }
        return $isElementNode(node) ? [{ kind: $isHeadingNode(node) ? 'h2' : 'p', start: 1, items: [$pieces(node, cut)] }] : [];
    });
const $marked = (form: Form): string => (form === 'line' ? lineOf($getRoot().getChildren().flatMap((node) => ($isElementNode(node) ? $pieces(node, whole) : []))) : written($read($getRoot().getChildren())));
/** What is chosen, as blocks. A part of one block is only its words. */
const $chosen = (): Block[] => {
    const selection = $getSelection();
    if ($isNodeSelection(selection)) return $read(selection.getNodes());
    if (!$isRangeSelection(selection) || selection.isCollapsed()) return [];
    const [start, end] = selection.isBackward() ? [selection.focus, selection.anchor] : [selection.anchor, selection.focus];
    const nodes = new Set(selection.getNodes());
    const cut: Cut = (node) => (nodes.has(node) ? node.getTextContent().slice(start.key === node.getKey() ? start.offset : 0, end.key === node.getKey() ? end.offset : undefined) : '');
    const blocks = [...new Set([...nodes].flatMap((node) => node.getTopLevelElement() ?? []))];
    const has = (node: LexicalNode): boolean => nodes.has(node) || ($isElementNode(node) && node.getChildren().some((one) => nodes.has(one)));
    const read = $read(blocks, cut, has);
    const [only] = read;
    return read.length === 1 && only !== undefined && only.kind !== 'img' && only.items.length === 1 ? [{ ...only, kind: 'p' }] : read;
};

// only our marks: whatever a key, a paste or a script brings, the text has nothing else in it

const $plain = (node: ElementNode): void => {
    if (node.getFormatType() !== '') node.setFormat('');
    if (node.getStyle() !== '') node.setStyle('');
    if (node.getTextStyle() !== '') node.setTextStyle('');
    if ((node.getTextFormat() & ~OURS) !== 0) node.setTextFormat(node.getTextFormat() & OURS);
    if (!$isListItemNode(node) && node.getIndent() !== 0) node.setIndent(0);
};
/** An entry, a heading and a paragraph hold words and nothing below them. */
const $flat = (block: ElementNode): void => {
    for (const child of block.getChildren()) {
        if ($isPicture(child)) (block.getTopLevelElement() ?? block).insertAfter(child);
        else if ($isListNode(child) && $isListItemNode(block)) {
            let last: LexicalNode = block;
            for (const item of child.getChildren()) last = last.insertAfter(item);
            child.remove();
            if (block.isEmpty()) block.remove();
        } else if ($isElementNode(child)) {
            if (child.getPreviousSibling() !== null) child.insertBefore($createLineBreakNode());
            for (const one of child.getChildren()) child.insertBefore(one);
            child.remove();
        }
    }
};
const $places = (selection: RangeSelection, block: ElementNode, starts: readonly number[], end: number): { point: PointType; at: number }[] =>
    [selection.anchor, selection.focus].flatMap((point) => {
        if (point.key === block.getKey()) return [{ point, at: starts[point.offset] ?? end }];
        const n = block.getChildren().findIndex((one) => one.getKey() === point.key);
        return n < 0 ? [] : [{ point, at: (starts[n] ?? 0) + point.offset }];
    });
/** Draws the words of a block as readers will see them, and keeps the place of who writes. */
const $agree = (block: ElementNode): void => {
    const other = misread($pieces(block, whole));
    if (other === null) return;
    const selection = $getSelection();
    const { text, starts, read } = other;
    const places = $isRangeSelection(selection) ? $places(selection, block, starts, text.length) : [];
    const parts = read.flatMap(({ piece, at }) => $inline([piece]).map((node) => {
        const part = { node, at };
        at += node.getTextContentSize();
        return part;
    }));
    block.splice(0, block.getChildrenSize(), parts.map(({ node }) => node));
    for (const { point, at } of places) {
        const to = parts.find(({ node, at: from }) => $isTextNode(node) && at <= from + node.getTextContentSize()) ?? parts.findLast(({ node }) => $isTextNode(node));
        if (to === undefined) continue;
        const size = to.node.getTextContentSize();
        point.set(to.node.getKey(), Math.min(Math.max(at - to.at, 0), size), 'text');
        // behind the last sign the mark is over
        if ($isRangeSelection(selection)) selection.setFormat(at > to.at + size || !$isTextNode(to.node) ? 0 : to.node.getFormat());
    }
};
/** A mark cannot hold its own sign, which would end it. So the sign stands beside it. */
const $signless = (node: TextNode): void => {
    const sign = node.hasFormat('code') ? '`' : '*';
    const text = node.getTextContent();
    if ((node.getFormat() & OURS) === 0 || !text.includes(sign)) return;
    const cuts = [...text].flatMap((_, n) => (n > 0 && (text[n] === sign) !== (text[n - 1] === sign) ? [n] : []));
    for (const part of node.splitText(...cuts)) if (part.getTextContent().startsWith(sign)) part.setFormat(0);
};
/** `## `, `- ` and `1. ` at the start of a paragraph begin what they stand for, once they are typed. */
const $starts = (node: TextNode, block: ElementNode, heading: Heading): void => {
    const selection = $getSelection();
    const [typed, mark = ''] = (node.getPreviousSibling() === null && $isParagraphNode(block) && node.getFormat() === 0 && STARTS.exec(node.getTextContent())) || [];
    if (typed === undefined || !$isRangeSelection(selection) || !selection.isCollapsed() || selection.anchor.key !== node.getKey() || selection.anchor.offset !== typed.length) return;
    node.setTextContent(node.getTextContent().slice(typed.length));
    const made = mark === '##' ? $createHeadingNode(heading) : $createListItemNode();
    made.append(...block.getChildren());
    block.replace($isListItemNode(made) ? $createListNode(mark === '-' ? 'bullet' : 'number', Number.parseInt(mark, 10) || 0).append(made) : made);
    if (node.getTextContent() === '') node.remove();
    made.selectStart();
};

const ours = (editor: LexicalEditor, form: Form, heading: Heading): (() => void) => {
    const $settle = (block: LexicalNode | null): void => {
        // a word that is still being composed is the browser's
        if ($isElementNode(block) && !editor.isComposing()) $agree(block);
    };
    return mergeRegister(
        editor.registerNodeTransform(TextNode, (node) => {
            const format = node.getFormat() & OURS;
            const only = format === OURS ? IS_CODE : format;
            if (node.getFormat() !== only) node.setFormat(only);
            if (node.getStyle() !== '') node.setStyle('');
            if (node.getMode() !== 'normal') node.setMode('normal');
            const text = node.getTextContent();
            // the host takes no other character of control
            const clean = text.replace(/[\n\r\u2028\u2029]+/g, ' ').replace(/[^\P{Cc}\t]/gu, '');
            if (clean !== text) node.setTextContent(clean);
            const block = node.getParent();
            if (block === null || editor.isComposing()) return;
            if (form === 'text') $starts(node, block, heading);
            if (!node.isAttached()) return;
            $signless(node);
            // the block is drawn once, after all its words
            node.getParent()?.markDirty();
        }),
        editor.registerNodeTransform(TabNode, (node) => void node.replace($createTextNode(form === 'line' ? ' ' : '\t').setFormat(node.getFormat()))),
        editor.registerNodeTransform(LineBreakNode, (node) => {
            const block = node.getParent();
            if (form === 'line') return void node.replace($createTextNode(' '));
            if (!$isListItemNode(block) && !$isHeadingNode(block)) return;
            const rest = $isListItemNode(block) ? $createListItemNode() : $createHeadingNode(heading);
            rest.append(...node.getNextSiblings());
            node.remove();
            block.insertAfter(rest);
        }),
        editor.registerNodeTransform(ParagraphNode, (node) => {
            $plain(node);
            $flat(node);
            $settle(node);
        }),
        editor.registerNodeTransform(RootNode, (root) => {
            $plain(root);
            const last = root.getLastChild();
            if (form === 'text') return void ((last === null || $isDecoratorNode(last)) && root.append($createParagraphNode()));
            const [first, ...more] = root.getChildren();
            for (const one of more) if ($isElementNode(one) && $isParagraphNode(first)) first.append($createTextNode(' '), ...one.getChildren());
            for (const one of more) one.remove();
            if (first === undefined) root.append($createParagraphNode());
        }),
        ...(form === 'line' ? [] : [
            editor.registerNodeTransform(HeadingNode, (node) => {
                $plain(node);
                if (node.getTag() !== heading) node.setTag(heading);
                $flat(node);
                $settle(node);
            }),
            editor.registerNodeTransform(ListNode, (node) => {
                $plain(node);
                if (node.getListType() === 'check') node.setListType('bullet');
            }),
            editor.registerNodeTransform(ListItemNode, (node) => {
                $plain(node);
                $flat(node);
                if (node.isAttached()) $settle(node);
            }),
        ]),
    );
};

/** Turns the blocks that are chosen into one kind, or back into paragraphs. */
const $turn = (kind: 'heading' | 'list' | 'steps', heading: Heading): void => {
    const selection = $getSelection();
    const all = [...new Set(selection?.getNodes().flatMap((node) => node.getTopLevelElement() ?? []))].filter($isElementNode);
    const [first] = all;
    if (!$isRangeSelection(selection) || first === undefined || selection.getNodes().some($isPicture)) return;
    const on = all.every((node) => $kindOf(node) === kind);
    const made = new Map<NodeKey, ElementNode>();
    for (const block of all.flatMap((one) => ($isListNode(one) ? one.getChildren().filter($isElementNode) : [one]))) made.set(block.getKey(), (on ? $createParagraphNode() : kind === 'heading' ? $createHeadingNode(heading) : $createListItemNode()).append(...block.getChildren()));
    const points = [selection.anchor, selection.focus].map((point) => ({ key: point.key, offset: point.offset, type: point.type }));
    const now = [...made.values()];
    for (const one of on || kind === 'heading' ? now : [$createListNode(kind === 'list' ? 'bullet' : 'number').append(...now)]) first.insertBefore(one);
    for (const one of all) one.remove();
    for (const [n, point] of [selection.anchor, selection.focus].entries()) {
        const was = points[n];
        if (was?.type === 'text') point.set(was.key, was.offset, 'text');
        else if (was !== undefined) {
            const to = made.get(was.key) ?? (n === Number(selection.isBackward()) ? now[0] : now.at(-1));
            point.set(to?.getKey() ?? 'root', made.has(was.key) ? was.offset : n === 0 ? 0 : (to?.getChildrenSize() ?? 0), 'element');
        }
    }
};
const $kindOf = (node: LexicalNode | null): Kind | null => ($isHeadingNode(node) ? 'heading' : $isListNode(node) ? (node.getListType() === 'number' ? 'steps' : 'list') : null);
/** One mark takes the place of the other, as no text can have both. */
const $wear = (kind: 'strong' | 'code'): void => {
    const selection = $getSelection();
    if (!$isRangeSelection(selection)) return;
    const [mine, other] = kind === 'strong' ? (['bold', 'code'] as const) : (['code', 'bold'] as const);
    if (selection.isCollapsed()) return void selection.setFormat(selection.hasFormat(mine) ? 0 : kind === 'strong' ? IS_BOLD : IS_CODE);
    selection.formatText(mine);
    for (const node of selection.getNodes()) if ($isTextNode(node) && node.hasFormat(mine) && node.hasFormat(other)) node.toggleFormat(other);
};
const $ready = (): RangeSelection => {
    const selection = $getSelection();
    return $isRangeSelection(selection) ? selection : $isNodeSelection(selection) ? (selection.getNodes().at(-1)?.selectNext() ?? $getRoot().selectEnd()) : $getRoot().selectEnd();
};
const $place = (): LexicalNode | null => {
    const selection = $getSelection();
    return ($isRangeSelection(selection) ? selection.anchor.getNode() : selection?.getNodes().at(-1))?.getTopLevelElement() ?? $getRoot().getLastChild();
};
const $pressed = (): Kind[] => {
    const selection = $getSelection();
    if (!$isRangeSelection(selection)) return [];
    const block = $kindOf(selection.anchor.getNode().getTopLevelElement());
    return [...(block === null ? [] : [block]), ...(selection.hasFormat('bold') ? (['strong'] as const) : []), ...(selection.hasFormat('code') ? (['code'] as const) : [])];
};
const isBare = (node: LexicalNode): boolean => $isParagraphNode(node) && node.isEmpty();
const $beside = (node: LexicalNode, by: 1 | -1): LexicalNode | null => (by < 0 ? node.getPreviousSiblings().findLast((one) => !isBare(one)) : node.getNextSiblings().find((one) => !isBare(one))) ?? null;

const addresses = globalThis.Highlight === undefined ? null : new Highlight();
if (addresses !== null) CSS.highlights.set('address', addresses);

/** Nothing here keeps a look from elsewhere. The name goes before the page is read, or the policy would note each in the console. */
const unstyled = (html: string): string => html.replace(/<[a-z](?:[^>"']|"[^"]*"|'[^']*')*>/gi, (tag) => tag.replace(/([\s"'/])style(?=\s*=)/gi, '$1data-look'));

/** The editor itself, without what is drawn around it. It has the text in our marks, and one that nobody edited exactly as it came. */
export const writing = (form: Form, heading: Heading, { changed, seen, linking, files, has }: Calls): Writer => {
    const editor = createEditor({ namespace: 'ident', nodes: form === 'line' ? [] : [HeadingNode, ListNode, ListItemNode, PictureNode], theme: { blockCursor: 'between' } });
    // what came, and how it reads once it has been through the editor
    let [came, base, last] = ['', '', ''];
    const text = (): string => {
        const now = editor.read(() => $marked(form));
        return now === base ? came : now;
    };
    let putting = false;
    const put = (to: string): void => {
        putting = true;
        editor.dispatchCommand(CLEAR_HISTORY_COMMAND, undefined);
        editor.update(() => {
            $setSelection(null);
            const nodes = form === 'line' ? [$createParagraphNode().append(...$inline(piecesOf(to)))] : $blocks(blocksOf(to), heading);
            $getRoot().clear().append(...(nodes.length > 0 ? nodes : [$createParagraphNode()]));
        }, { discrete: true, tag: QUIET });
        [came, base, last] = [to, editor.read(() => $marked(form)), to];
        putting = false;
    };

    let ranges: Range[] = [];
    const underline = (): void => {
        if (addresses === null || form === 'line') return;
        for (const range of ranges) addresses.delete(range);
        ranges = editor.read(() => $getRoot().getAllTextNodes().flatMap((node) => {
            const words = editor.getElementByKey(node.getKey())?.firstChild;
            if (node.getFormat() !== 0 || !(words instanceof Text)) return [];
            let at = 0;
            return piecesOf(words.data).flatMap(({ kind, text }) => {
                const range = document.createRange();
                range.setStart(words, at);
                range.setEnd(words, (at += text.length));
                return kind === 'a' ? [range] : [];
            });
        }));
        for (const range of ranges) addresses.add(range);
    };

    const $insert = (blocks: readonly Block[]): void => {
        const $at = $ready();
        const known = blocks.map((block): Block => (block.kind === 'img' && !has(block.id) ? { kind: 'p', start: 1, items: [[{ kind: 'text', text: block.says }]] } : block));
        const [only, ...more] = known;
        if (only === undefined) return;
        if (form === 'line') return $at.insertNodes($inline(known.flatMap((block, n) => (block.kind === 'img' ? [] : [...(n > 0 ? [{ kind: 'text' as const, text: ' ' }] : []), ...block.items.flatMap((one, i) => [...(i > 0 ? [{ kind: 'text' as const, text: ' ' }] : []), ...one])]))));
        $at.insertNodes(more.length === 0 && only.kind === 'p' ? $inline(only.items.flat()) : $blocks(known, heading));
    };
    /** Takes what the clipboard or a drag holds in place of Lexical, which would make markup of it and everything that markup can be. */
    const $take = (from: DataTransfer | null | undefined): void => {
        if (!from) return;
        const [own, html, plain] = [from.getData(OWN), from.getData('text/html'), from.getData('text/plain').replace(/\r\n?/g, '\n')];
        if (own === '' && html === '' && plain === '' && from.files.length > 0) {
            const given = [...from.files];
            // who takes them asks for the place, which is known once this change is over
            return queueMicrotask(() => files(given));
        }
        if (own === '' && html !== '' && 'setHTML' in Element.prototype) {
            const { body } = document.implementation.createHTMLDocument('');
            body.setHTML(unstyled(html));
            const blocks = blocksIn(body);
            if (blocks.length > 0) return $insert(blocks);
        }
        const words = own || plain;
        const blocks = blocksOf(words);
        $insert(blocks.length > 0 || words === '' ? blocks : [{ kind: 'p', start: 1, items: [piecesOf(words)] }]);
    };
    const $give = (to: DataTransfer | null | undefined): void => {
        const blocks = $chosen();
        if (!to || blocks.length === 0) return;
        const marks = written(blocks);
        const look = document.createElement('div');
        look.append(...lookOf(blocksOf(marks)));
        to.setData(OWN, marks);
        to.setData('text/plain', marks);
        to.setData('text/html', look.innerHTML);
    };
    const $copied = (event: ClipboardEvent | KeyboardEvent | null, cut: boolean): boolean => {
        if ($isEventFromEmbeddedInput(event) || event === null || !('clipboardData' in event)) return false;
        event.preventDefault();
        $give(event.clipboardData);
        const selection = $getSelection();
        if (cut && $isRangeSelection(selection)) selection.removeText();
        if (cut && $isNodeSelection(selection)) selection.deleteNodes();
        return true;
    };
    const $at = ({ clientX, clientY }: DragEvent): void => {
        const at = document.caretPositionFromPoint?.(clientX, clientY);
        if (!at || !editor.getRootElement()?.contains(at.offsetNode)) return;
        const range = document.createRange();
        range.setStart(at.offsetNode, at.offset);
        const selection = $createRangeSelection();
        selection.applyDOMRange(range);
        $setSelection(selection);
    };
    const $fenced = (): boolean => {
        const selection = $getSelection();
        const block = $isRangeSelection(selection) ? selection.anchor.getNode() : null;
        return block !== null && [block, ...block.getParents()].some((one) => $isListItemNode(one) || $isHeadingNode(one));
    };

    const here = mergeRegister(
        ours(editor, form, heading),
        registerRichText(editor),
        registerHistory(editor, createEmptyHistoryState(), 300),
        ...(form === 'line' ? [] : [registerList(editor, { restoreNumbering: true })]),
        editor.registerCommand(FORMAT_TEXT_COMMAND, (format) => {
            if (format === 'bold' || format === 'code') $wear(format === 'bold' ? 'strong' : 'code');
            return true;
        }, COMMAND_PRIORITY_CRITICAL),
        editor.registerCommand(PASTE_COMMAND, (event) => {
            if ($isEventFromEmbeddedInput(event)) return false;
            event.preventDefault();
            $take('clipboardData' in event ? event.clipboardData : 'dataTransfer' in event ? event.dataTransfer : null);
            return true;
        }, COMMAND_PRIORITY_CRITICAL),
        // a browser may bring a paste, a drop or a correction of a word this way too
        editor.registerCommand(CONTROLLED_TEXT_INSERTION_COMMAND, (event) => {
            if (typeof event === 'string' || !event.dataTransfer) return false;
            $take(event.dataTransfer);
            return true;
        }, COMMAND_PRIORITY_CRITICAL),
        editor.registerCommand(COPY_COMMAND, (event) => $copied(event, false), COMMAND_PRIORITY_CRITICAL),
        editor.registerCommand(CUT_COMMAND, (event) => $copied(event, true), COMMAND_PRIORITY_CRITICAL),
        editor.registerCommand(DRAGSTART_COMMAND, (event) => {
            event.preventDefault();
            return true;
        }, COMMAND_PRIORITY_CRITICAL),
        editor.registerCommand(DROP_COMMAND, (event) => {
            event.preventDefault();
            $at(event);
            // files are for who draws the box around the text
            if (event.dataTransfer?.types.includes('Files') !== true) $take(event.dataTransfer);
            return true;
        }, COMMAND_PRIORITY_CRITICAL),
        editor.registerCommand(KEY_ESCAPE_COMMAND, () => true, COMMAND_PRIORITY_CRITICAL),
        editor.registerCommand(KEY_DOWN_COMMAND, (event) => {
            const key = event[MAIN] && !event.altKey && !event.shiftKey ? event.key.toLowerCase() : '';
            if (key !== 'e' && (key !== 'k' || form === 'line')) return false;
            event.preventDefault();
            if (key === 'e') $wear('code');
            else linking();
            return true;
        }, COMMAND_PRIORITY_CRITICAL),
        editor.registerCommand(INSERT_LINE_BREAK_COMMAND, () => form === 'line' || ($fenced() && editor.dispatchCommand(INSERT_PARAGRAPH_COMMAND, undefined)), COMMAND_PRIORITY_CRITICAL),
        ...(form === 'text' ? [] : [
            editor.registerCommand(INSERT_PARAGRAPH_COMMAND, () => true, COMMAND_PRIORITY_CRITICAL),
            editor.registerCommand(KEY_ENTER_COMMAND, (event) => {
                event?.preventDefault();
                return true;
            }, COMMAND_PRIORITY_CRITICAL),
        ]),
        editor.registerUpdateListener(() => {
            underline();
            for (const one of editor.getRootElement()?.querySelectorAll('.in-text') ?? []) one.classList.toggle('chosen', editor.read(() => {
                const [selection, node] = [$getSelection(), $getNearestNodeFromDOMNode(one)];
                return $isNodeSelection(selection) && node !== null && selection.has(node.getKey());
            }));
            seen(editor.read(() => ({
                pressed: $pressed(),
                pictures: $getRoot().getChildren().filter($isPicture).map((node) => ({ key: node.getKey(), id: node.__id, says: node.__says, first: $beside(node, -1) === null, last: $beside(node, 1) === null, place: editor.getElementByKey(node.getKey()) })),
            })));
            const now = text();
            if (putting || now === last) return;
            last = now;
            changed(now);
        }),
    );

    const focus = (): void => editor.focus();
    const change = (does: () => void): void => editor.update(does, { discrete: true });
    return {
        editor, text, put, focus,
        press: (kind) => {
            change(() => {
                $ready();
                if (kind === 'strong' || kind === 'code') $wear(kind);
                else $turn(kind, heading);
            });
            focus();
        },
        link: (address) => {
            const read = piecesOf(address);
            if (read.length !== 1 || read[0]?.kind !== 'a') return false;
            change(() => {
                const selection = $ready();
                if (!selection.isCollapsed()) selection.removeText();
                const node = selection.anchor.getNode();
                const before = $isTextNode(node) ? node.getTextContent().slice(0, selection.anchor.offset) || node.getPreviousSibling()?.getTextContent() : node.getChildAtIndex(selection.anchor.offset - 1)?.getTextContent();
                selection.insertNodes([$createTextNode(`${!before || /\s$/.test(before) ? '' : ' '}${address} `)]);
            });
            return true;
        },
        place: () => editor.read(() => $place()?.getKey() ?? null),
        picture: (id, after) => {
            let key = '';
            change(() => {
                const block = (after === null ? null : $getNodeByKey(after)) ?? $place();
                const made = new PictureNode(id, '');
                if (block === null) $getRoot().append(made);
                else if (isBare(block)) block.insertBefore(made);
                else block.insertAfter(made);
                key = made.getKey();
            });
            return key;
        },
        say: (key, says) => editor.update(() => {
            const node = $getNodeByKey(key);
            if ($isPicture(node)) node.getWritable().__says = says.replace(/\s/g, ' ');
        }, { discrete: true, tag: QUIET }),
        move: (key, by) => change(() => {
            const node = $getNodeByKey(key);
            const other = node === null ? null : $beside(node, by);
            if (node === null || other === null) return;
            if (by < 0) other.insertBefore(node);
            else other.insertAfter(node);
        }),
        remove: (key) => change(() => $getNodeByKey(key)?.remove()),
        gone: () => {
            editor.setRootElement(null);
            for (const range of ranges) addresses?.delete(range);
            here();
        },
    };
};
