// As much of a document as the pages ask for, over the HTML that the build writes. It draws nothing and loads nothing.
const VOID = ['input', 'link', 'meta', 'img', 'br'];
const ENTITIES = { lt: '<', gt: '>', amp: '&', quot: '"', bull: '•', ndash: '–' };
const decoded = (text) => text.replace(/&(\w+);/g, (whole, name) => ENTITIES[name] ?? whole);
const kebab = (name) => name.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`);

class Node {
    parentElement = null;
    get isConnected() { return this.parentElement?.isConnected ?? false; }
    remove() {
        if (this.parentElement !== null) this.parentElement.childNodes = this.parentElement.childNodes.filter((node) => node !== this);
        this.parentElement = null;
        document.lost();
    }
    contains(one) { return one === this || (one?.parentElement ? this.contains(one.parentElement) : false); }
}
class Text extends Node {
    constructor(data) { super(); this.data = data; }
    get textContent() { return this.data; }
    get nodeName() { return '#text'; }
    childNodes = [];
}

// compounds of a tag, #id, .class, [name="value"], :is(), :not() and :checked, one under or right under another
const parts = (selector, at) => {
    const found = [''];
    let deep = 0;
    for (const letter of selector) {
        deep += '(['.includes(letter) - ')]'.includes(letter);
        if (deep === 0 && letter === at) found.push('');
        else found[found.length - 1] += letter;
    }
    return found.map((one) => one.trim()).filter(Boolean);
};
const PIECE = /^(?:([a-z][a-z0-9]*|\*)|([#.])([\w-]+)|\[([\w-]+)(?:(\^?)="([^"]*)")?\]|:(is|not)\(|:([a-z-]+))/;
const isOne = (one, compound) => {
    let rest = compound;
    while (rest !== '') {
        const [whole, tag, sign, word, name, begins, value, joined, state] = PIECE.exec(rest) ?? [];
        if (whole === undefined) throw new Error(`no selector: ${compound}`);
        rest = rest.slice(whole.length);
        if (tag !== undefined && tag !== '*' && tag !== one.tag) return false;
        if (sign === '#' && one.id !== word) return false;
        if (sign === '.' && !one.classList.contains(word)) return false;
        if (name !== undefined) {
            const has = one.getAttribute(name);
            if (has === null || (value !== undefined && !(begins ? has.startsWith(value) : has === value))) return false;
        }
        if (joined !== undefined) {
            let [deep, end] = [1, 0];
            for (; deep > 0; end++) deep += (rest[end] === '(') - (rest[end] === ')');
            if (one.matches(rest.slice(0, end - 1)) !== (joined === 'is')) return false;
            rest = rest.slice(end);
        }
        if (state !== undefined && !(state === 'checked' && one.checked)) return false;
    }
    return true;
};
const fits = (one, steps) => {
    const last = steps.at(-1);
    if (!isOne(one, last)) return false;
    let rest = steps.slice(0, -1);
    if (rest.length === 0) return true;
    const right = rest.at(-1) === '>';
    if (right) rest = rest.slice(0, -1);
    for (let above = one.parentElement; above !== null; above = right ? null : above.parentElement) if (fits(above, rest)) return true;
    return false;
};

export class Element extends Node {
    constructor(tag, attributes = {}) {
        super();
        Object.assign(this, { tag, attributes: new Map(Object.entries(attributes)), childNodes: [], on: {}, style: { setProperty() {} }, scrollTop: 0 });
        this.dataset = new Proxy({}, {
            get: (_, name) => this.getAttribute(`data-${kebab(name)}`) ?? undefined,
            set: (_, name, value) => (this.setAttribute(`data-${kebab(name)}`, value), true),
            deleteProperty: (_, name) => (this.removeAttribute(`data-${kebab(name)}`), true),
        });
        const words = () => (this.getAttribute('class') ?? '').split(' ').filter(Boolean);
        const toggle = (word, on = !words().includes(word)) => (this.setAttribute('class', [...words().filter((one) => one !== word), ...(on ? [word] : [])].join(' ')), on);
        this.classList = { contains: (word) => words().includes(word), add: (word) => toggle(word, true), remove: (word) => toggle(word, false), toggle };
        const { checked, value } = attributes;
        this.checked = checked !== undefined;
        this.typed = value ?? '';
        [this.selectionStart, this.selectionEnd] = [0, 0];
    }
    get nodeName() { return this.tag.toUpperCase(); }
    get isConnected() { return this.tag === 'html' || super.isConnected; }
    get children() { return this.childNodes.filter((node) => node instanceof Element); }
    get childElementCount() { return this.children.length; }
    get firstElementChild() { return this.children[0] ?? null; }
    get lastChild() { return this.childNodes.at(-1) ?? null; }
    get nextElementSibling() { return this.parentElement?.children[this.parentElement.children.indexOf(this) + 1] ?? null; }
    get textContent() { return this.childNodes.map((node) => node.textContent).join(''); }
    set textContent(text) { this.replaceChildren(...(text === '' ? [] : [`${text}`])); }
    getAttribute(name) { return this.attributes.get(name) ?? null; }
    setAttribute(name, value) { this.attributes.set(name, `${value}`); }
    hasAttribute(name) { return this.attributes.has(name); }
    removeAttribute(name) { this.attributes.delete(name); }
    toggleAttribute(name, on) { if (on) this.setAttribute(name, ''); else this.removeAttribute(name); }
    get value() { return this.tag === 'select' ? (this.options[this.selectedIndex]?.value ?? '') : this.tag === 'option' ? (this.getAttribute('value') ?? this.textContent) : this.typed; }
    set value(value) { if (this.tag === 'select') this.selectedIndex = this.options.findIndex((one) => one.value === value); else this.typed = `${value}`; }
    get options() { return this.querySelectorAll('option'); }
    get selectedIndex() { return this.selected ?? 0; }
    set selectedIndex(at) { this.selected = at; }
    get tBodies() { return this.querySelectorAll('tbody'); }
    get rows() { return this.querySelectorAll('tr'); }
    get tabIndex() { return Number(this.getAttribute('tabindex') ?? 0); }
    set tabIndex(to) { this.setAttribute('tabindex', to); }
    get validity() { return { badInput: false }; }
    get content() { return this.held ??= new Element('#fragment'); }
    put(at, nodes) {
        for (const node of nodes.flatMap((one) => (one instanceof Element && one.tag === '#fragment' ? [...one.childNodes] : [one instanceof Node ? one : new Text(`${one}`)]))) {
            node.remove();
            this.childNodes.splice(at === null ? this.childNodes.length : this.childNodes.indexOf(at), 0, node);
            node.parentElement = this;
        }
    }
    append(...nodes) { this.put(null, nodes); }
    prepend(...nodes) { this.put(this.childNodes[0] ?? null, nodes); }
    insertBefore(node, next) { this.put(next, [node]); }
    before(...nodes) { this.parentElement.put(this, nodes); }
    replaceChildren(...nodes) { for (const node of [...this.childNodes]) node.remove(); this.append(...nodes); }
    hasChildNodes() { return this.childNodes.length > 0; }
    under() { return this.children.flatMap((one) => [one, ...one.under()]); }
    matches(selector) { return parts(selector, ',').some((one) => fits(this, parts(one, ' '))); }
    closest(selector) { return this.matches(selector) ? this : (this.parentElement?.closest(selector) ?? null); }
    querySelectorAll(selector) { return this.under().filter((one) => one.matches(selector)); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
    isEqualNode(one) { return written(this) === written(one); }
    checkVisibility() { return this.isConnected && !this.closest('[hidden]') && !this.closest('dialog:not([open])'); }
    focus() { if (this.checkVisibility()) document.activeElement = this; }
    blur() { if (document.activeElement === this) document.activeElement = document.body; }
    select() { this.setSelectionRange(0, this.value.length); this.focus(); }
    setSelectionRange(from, to) { [this.selectionStart, this.selectionEnd] = [from, to]; }
    scrollIntoView() {}
    scrollTo() {}
    showPopover() {}
    hidePopover() {}
    showModal() { this.opener = document.activeElement; this.open = true; }
    close() {
        if (!this.open) return;
        this.open = false;
        this.opener?.focus();
    }
    reset() { for (const one of this.querySelectorAll('input, textarea, select')) [one.value, one.checked] = [one.getAttribute('value') ?? '', one.hasAttribute('checked')]; }
    getBoundingClientRect() { return { top: 0, bottom: 0, height: 0 }; }
    addEventListener(type, does) { (this.on[type] ??= []).push(does); }
    /** Gives back whether nobody prevented it. */
    dispatchEvent(event) {
        const { type } = event;
        const told = { ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, isComposing: false, detail: 0, ...event, type, target: this, prevented: false, preventDefault() { this.prevented = true; } };
        for (let at = this; at !== null; at = at.parentElement) for (const does of at.on[type] ?? []) does(told);
        return !told.prevented;
    }
    click() {
        if (this.closest('[hidden]')) return;
        if (this.getAttribute('type') === 'radio') for (const one of document.querySelectorAll(`[name="${this.getAttribute('name')}"]`)) one.checked = one === this;
        this.dispatchEvent({ type: 'click', detail: 1 });
        if (this.getAttribute('type') === 'submit') this.closest('form')?.dispatchEvent({ type: 'submit', submitter: this });
        if (this.getAttribute('type') === 'radio') this.dispatchEvent({ type: 'change' });
    }
}
const reflected = (name, get, set) => Object.defineProperty(Element.prototype, name, { get() { return get(this); }, set(value) { set(this, value); } });
for (const [name, attribute = name] of [['id'], ['type'], ['href'], ['src'], ['alt'], ['name'], ['start'], ['className', 'class'], ['htmlFor', 'for']]) reflected(name, (one) => one.getAttribute(attribute) ?? '', (one, value) => one.setAttribute(attribute, value));
for (const name of ['hidden', 'required', 'open']) reflected(name, (one) => one.hasAttribute(name), (one, value) => one.toggleAttribute(name, value));
const kinds = Object.fromEntries(['Input:input', 'TextArea:textarea', 'Template:template', 'Button:button', 'OList:ol', 'Select:select', 'Anchor:a', 'Details:details'].map((one) => one.split(':')).map(([name, tag]) => [`HTML${name}Element`, class extends Element { static [Symbol.hasInstance](one) { return one instanceof Element && one.tag === tag; } }]));

/** The elements and text under one, without what no reader is told. */
export const written = (one) => (one instanceof Text ? one.data.replace(/[<>&]/g, (sign) => `&${{ '<': 'lt', '>': 'gt', '&': 'amp' }[sign]};`) : `<${one.tag}${[...one.attributes].map(([name, value]) => ` ${name}="${value}"`).join('')}>${drawnIn(one)}</${one.tag}>`);
export const drawnIn = (one) => one.childNodes.map(written).join('');

export const parsed = (html) => {
    const root = new Element('#fragment');
    let at = root;
    const into = () => (at.tag === 'template' ? at.content : at);
    const above = [];
    for (const [piece, close, tag, rest] of html.matchAll(/<!doctype[^>]*>|<!--.*?-->|<(\/?)([a-z][a-z0-9]*)((?:[^>"]|"[^"]*")*)>|[^<]+/g)) {
        if (tag === undefined) { if (!piece.startsWith('<')) into().append(new Text(decoded(piece))); }
        else if (close) at = above.pop();
        else {
            const one = new Element(tag, Object.fromEntries([...rest.matchAll(/([a-z][a-z-]*)(?:="([^"]*)")?/g)].map(([, name, value = '']) => [name, decoded(value)])));
            into().append(one);
            if (VOID.includes(tag)) continue;
            above.push(at);
            at = one;
        }
    }
    return root;
};
const copyOf = (of) => {
    if (of instanceof Text) return new Text(of.data);
    const copy = new Element(of.tag, Object.fromEntries(of.attributes));
    copy.append(...of.childNodes.map(copyOf));
    if (of.held !== undefined) copy.held = copyOf(of.held);
    return copy;
};

/** Puts the page in place of the one before it. */
export const opened = (html) => {
    const root = new Element('html');
    globalThis.document = { documentElement: root, lost() {}, activeElement: null };
    root.append(parsed(html));
    const on = {};
    const body = root.querySelector('body') ?? root;
    Object.assign(globalThis, { CSS: { escape: (text) => text }, Element, Node, HTMLElement: Element, ...kinds, Option: class extends Element { constructor(text, value) { super('option', { value }); this.append(text); } }, Image: class extends Element { constructor() { super('img'); } } });
    Object.assign(document, {
        body,
        activeElement: body,
        title: root.querySelector('title')?.textContent ?? '',
        lost() { if (!this.activeElement.isConnected) this.activeElement = body; },
        getElementById: (id) => root.under().find((one) => one.id === id) ?? null,
        querySelector: (selector) => root.querySelector(selector),
        querySelectorAll: (selector) => root.querySelectorAll(selector),
        createElement: (tag) => new Element(tag),
        createElementNS: (_, tag) => new Element(tag),
        importNode: copyOf,
        addEventListener: (type, does, { signal } = {}) => {
            (on[type] ??= []).push(does);
            signal?.addEventListener('abort', () => (on[type] = on[type].filter((one) => one !== does)));
        },
    });
    return document;
};

/** Types over what is chosen, as a person does. */
export const type = (field, text) => {
    field.focus();
    field.value = text;
    field.setSelectionRange(text.length, text.length);
    field.dispatchEvent({ type: 'input' });
};
