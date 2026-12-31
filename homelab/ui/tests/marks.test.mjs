import assert from 'node:assert/strict';
import { test } from 'node:test';
import { entered, lined, marksAt, picturesIn, placed, shifted, stoodIn, strayed, takenOut, wrapped, writtenOut } from '../script/marks.ts';

const [PLAN, PHOTO] = ['p'.repeat(22), 'q'.repeat(22)];

const read = (of) => {
    const [before, chosen, after] = of.split('|');
    return after === undefined ? [before + chosen, before.length, before.length] : [before + chosen + after, before.length, before.length + chosen.length];
};
const after = ([text], { from, to, put, start, end }) => {
    const now = text.slice(0, from) + put + text.slice(to);
    return `${now.slice(0, start)}|${start === end ? '' : `${now.slice(start, end)}|`}${now.slice(end)}`;
};
const press = (does, of, ...more) => {
    const at = read(of);
    const made = does(...at, ...more);
    return made === null ? null : after(at, made);
};

test('a mark goes on the line or the selection, and a second press takes it back', () => {
    for (const [does, kind, plain, marked, back = plain] of [
        [lined, 'heading', 'a\nSet |up\nb', 'a\n## Set |up\nb'],
        [lined, 'list', '|', '- |'],
        [lined, 'list', '|a\n\nb|\nc', '|- a\n\n- b|\nc'],
        [lined, 'steps', '|a\n- b\n## c|', '|1. a\n2. b\n3. c|', '|a\nb\nc|'],
        [wrapped, 'strong', 'Press |Sign in| now', 'Press **|Sign in|** now'],
        [wrapped, 'strong', 'Press ne|xt.', 'Press **ne|xt**.'],
        [wrapped, 'strong', 'Press |', 'Press **|**'],
        [wrapped, 'code', '|type | now', '`|type|`  now', '|type|  now'],
        [wrapped, 'strong', '|- one\n- two|', '|- **one**\n- **two**|'],
        [wrapped, 'link', 'at a.exam|ple/x now', 'at https://a.exam|ple/x now'],
        [wrapped, 'link', 'at |a.example/x| now', 'at https://|a.example/x| now'],
    ]) assert.deepEqual([press(does, plain, kind), press(does, marked, kind)], [marked, back], `${kind} ${plain}`);
    assert.equal(press(wrapped, 'see |our album| now', 'link'), 'see our album https://| now');
    assert.equal(press(wrapped, '|http://a.example|', 'link'), 'https://|a.example|');
    assert.equal(press(wrapped, '|One\n[picture 1]\nTwo|', 'strong'), '|**One**\n[picture 1]\n**Two**|');
    assert.equal(press(wrapped, '|**One**\n[picture 1]\n**Two**|', 'strong'), '|One\n[picture 1]\nTwo|');
    assert.equal(press(wrapped, 'One\n[pict|ure 1]\nTwo|', 'code'), 'One\n[pict|ure 1]\n`Two`|');
    for (const kind of ['strong', 'code', 'link']) for (const at of ['|[picture 1]', '[pic|ture 1]', '|[picture 1]|\na', '[picture 1]|']) assert.equal(press(wrapped, at, kind), at);
    assert.deepEqual(marksAt(...read('- a **b|**')), ['list', 'strong']);
});

test('steps count on from the one before, and those after count on too', () => {
    assert.equal(press(lined, '1. a\n|b\n2. c\n3. d\n\n1. e', 'steps'), '1. a\n2. |b\n3. c\n4. d\n\n1. e');
    assert.equal(press(entered, '1. a|b\n2. c'), '1. a\n2. |b\n3. c');
});

test('Enter goes on with a list, and ends it in an empty entry', () => {
    assert.equal(press(entered, '- a|'), '- a\n- |');
    assert.equal(press(entered, '- a\n- |\nb'), '- a\n|\nb');
    assert.equal(press(entered, '9. a|'), '9. a\n10. |');
    for (const other of ['a|', '## a|', '|- a', '-|']) assert.equal(press(entered, other), null, other);
});

test('a picture stands in the text by a number, and is written out as it was read', () => {
    const write_up = `![A plan](picture:${PLAN})\n[picture 1]\n![](picture:${PHOTO}) \nsee ![x](picture:${PLAN})`;
    const { text, pictures } = stoodIn(write_up);
    assert.equal(text, `[picture 2]\n[picture 1]\n[picture 3] \nsee ![x](picture:${PLAN})`);
    assert.equal(writtenOut(text, pictures), write_up);
    assert.deepEqual(picturesIn(`${text}\n![y](picture:${PHOTO})\n[picture 2]`, pictures), [2, 3, 0, 2]);
    pictures.get(2).says = '$& [b](c)';
    assert.equal(writtenOut('[picture 2]', pictures), `![$& [b](c)](picture:${PLAN})`);
});

test('a picture that shares its line is found before it would be saved as words', () => {
    const { text, pictures } = stoodIn(`![](picture:${PLAN})\nsee [picture 1]`);
    assert.equal(text, '[picture 2]\nsee [picture 1]');
    assert.equal(strayed(text, pictures), null);
    for (const [line, from, to] of [['[picture 2] caption', 0, 11], ['a [picture 2]', 2, 13], ['[picture 2', 0, 10]]) assert.deepEqual(strayed(`a\n${line}`, pictures), { n: 2, from: from + 2, to: to + 2 }, line);
});

test('a picture goes on a line of its own, moves by what stands beside it, and goes with its line', () => {
    const put = (of, ...numbers) => {
        const [text, at] = read(of);
        return after([text], placed(text, at, numbers));
    };
    assert.equal(put('|', 1), '[picture 1]\n|');
    assert.equal(put('a|b\n\nc', 1, 2), 'ab\n[picture 1]\n[picture 2]\n|\nc');
    assert.equal(put('a\n|b', 1), 'a\n[picture 1]\n|b');
    assert.equal(put('a\n|\nb', 1), 'a\n[picture 1]\n|\nb');
    const moved = (text, by) => {
        const made = shifted(text, 1, by);
        return made && text.slice(0, made.from) + made.put + text.slice(made.to);
    };
    assert.equal(moved('a\nb\n\n[picture 1]\n\n1. c\n2. d', -1), '[picture 1]\n\na\nb\n\n1. c\n2. d');
    assert.equal(moved('a\nb\n\n[picture 1]\n\n1. c\n2. d', 1), 'a\nb\n\n1. c\n\n[picture 1]\n2. d');
    assert.equal(moved('[picture 1]\n\na\nb\n\nc', 1), 'a\nb\n\n[picture 1]\n\nc');
    assert.equal(moved('[picture 1]\n\na', -1), null);
    const out = (text) => after([text], takenOut(text, 1)).replace('|', '');
    assert.deepEqual([out('a\n\n[picture 1]\n\nb'), out('a\n[picture 1]\nb'), out('[picture 1]')], ['a\n\nb', 'a\nb', '']);
});
