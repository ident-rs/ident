import assert from 'node:assert/strict';
import { test } from 'node:test';
import { symbolOf } from '../script/qr.ts';

const uri = (service, username, secret) => `otpauth://totp/${service}:${username}?secret=${secret}&issuer=${service}&algorithm=SHA1&digits=6&period=30`;
const KEY = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
// a service has 32 characters at most, of four bytes that are all escaped, and a username 32 (homelab/ident-accounts/src/config.rs, names.rs)
const LONGEST = uri('%F0%9F%94%91'.repeat(32), 'a'.repeat(32), KEY);

// as libqrencode 4.1.1 writes them (`qrencode -8 -l L`), eight modules a byte; qrcodegen 1.8.0 writes the same, and zbar reads them
const KNOWN = [
    [uri('O', 'a', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'), 5, '/ic0I/wXCjvQbqDWbLt0lm3l267e4q7BVth9B/qqqq/gFjvSANMflyux4vb82E6mlTknUjtrvy437WDhxtsK6aTs6h0avTbc+HgmYlRGaSWhNd912Rg7xpDDn1PpI0ByobaSB88UqgLJKfyN5u7IwvTGDhmNG+6QaYYzaZLTOoj+HTyVRf8AX+NUR/qAkWrwRVqjFLouDy+N13xshe6YpaQ/BY94mw/p18H9gA=='],
    [uri('Example%20%26%20Co', 'ada.lovelace', KEY), 7, '/gFES0v8FtuPapBukldj9Lt1uO9ANdulR/yrrsFrtFQhB/qqqqqv4A9jG1QA+96/oAVTYkgqlOlIvCarTo3pEsN/kcLxQ6xhYig8ICWOGruj35X/2KyiK3vcO/juwkZOoaom9OTW3I/qm7UDpaG1Q0v7zvgA/TxQlGkEcCt66rDr1RN1H3Uer97vlF/XjEhyODH0vlhMXXULVGt3rPY815AkX4ruP6NAshpFosmS1S2sM5PcS6nxRA2GSaJWkulC2CvJG0zy7VH3RtmjR/xE/gB2FE+MS/v864Xq0EBzEzMUut/v4B/V1UDONoyurx3sDksF3/P5M8/v1l1BvwA='],
    [LONGEST, 21, '/sjuqLrsZodsts0z/BZIKZjVK1I1BfC2EG6ltsOQac6U6QcV9Lt1JgiE86whiSSRi+XbptDb6JIPjME/baKuwXUUsYkSxYNZHYtJB/qqqqqqqqqqqqqqr+AOcCRK3JHCXMdC/QDOavP+nw36yLv3Wvl7jwPgDhulvnXdtilq8PeF6J42hD92wX5B1ggS4rqnT1wlyPQn1C5+Cr9+s0NwMptsp7ko1ApI1zTzbnU3br2Dj2HMECYZA+V+V+UNtI35225er4j850L3yerNsG67a1eaaNNbL45nsGm65KV2WZ0WX2kNrK21OBKFKnbRL3LLeUb2tCfs9K3IPOH8NCFX3v2Skm2wmxyx/CZBfshmXlPiu9vltNUfkOpxuWgT5WsT51j0gvHg4jy/YlRjQtfTSjhl7psods9wN0M6kwQ2TvYnZY5Tf3TWSR/3wb/aV74bcf06Q/IxD0pErcseJWR0r3EfqLc+qDNKrbLqO6epBFHm0f2kRa15GW20UP/MiPjBO/LxP9KnPyEhmMgk9JDMPGPO1Ol3dUxC2xTR6xHW33xuB3K3uitbttd+DjutVYu+4nwX9RoX9Q4HakI1pnAHSIYvRTbnliCgGg0sd8RttqgMzgQkScJLonYbQXXjRbP8CY86J7VvV6F3UadSfTNRqIJ0AEr0m2rVYdrE1eTbLAKjcOi7WdJITw+601F+w1261j8U7g2iS3HyDRNpOgUzGlr6iuDgPsdHNC9UFbKeXlgqwW33KRvx3VJ7MT1t9hijtetjcNw+OVjH4H1W4HUAoFZzHzuqhvwaTHhTrnjp//zf/sNs+J1v9trvkce0VRTbXHpXUXUjRaa97nr8E+tqVq16QrNRKY7En2sUr0x0L5Ew+B7P6naPi7b+Mlb5SJJ5Q6m+O60UQ20UfwoTvnKhLDOlARHBJH+IniWOtK9i3svg/vFOm8Qi33z+polw3TTIqlMvjvtoHttEuhrCYPw1+4xA0m8HEX4DFsJFopPFrBzni3Qvaxipvco12t/sNsdsUEhyZtn6PRajXrRnnXxtCW2dpqUc16ABF7RAY7Bmggb6CUD6Z0o6WXJr+jK6bCr9bPLb5LdhrWMm0aM6GYxZ3Mk8uD+r/BPVKhIROnJ02fBCeA/jnG/MvC1qAvD7xuuwGo3RlqxxGCoCitNpsTvttEvtvtZ+XW7+8C/xwQ/34X97HsrsTvixYPbFwncT2olsast4q9kKtsVqkEZwbRXnRHnHcVTZRWP+V6+cI/57QP16B/aY8TJyD4oMr6y8r2ScZYVbB9K7Labe7bcOduuS5d0+XV0LuJ2K97nQnOpFOvfhPJOhOHQ7RBXM9CXA9IvK3rsjWfAn3B2ynxXQn3RHwcEqXhPnNlt7vPiGBYSdrvhT+24TyBwR0wk29nwvYlynSDqHWAcoi0RtiJNs197p91AUGhXxVr4dTXe7bXneKqG8L/xsc8U8x6UZdgrKB0o4uej0g4p2oc+z++DKbdDfai66exapP+Lp2Jd90MOW89fm9wevXhO6PVNJfAH3a6vyEC1C3IfKfAfYELTFv+v8v5nnvw23/IBX3hHlzkfDDxtihHf5+5yr4P6n5WqH5SpwVMkMQngxiHTHgn0burCO/8zr/obr9owv5dFwVXxbbTdbZbTRpi6NBlU6U6RuV6d9UJcFzQw0r2L450rUg8Q/6pFbNK66aqa7a7KBAA=='],
];

test('an address has the symbol that others write for it: the shortest, one with escapes, and the longest', () => {
    for (const [text, version, modules] of KNOWN) {
        const rows = symbolOf(text);
        assert.equal(rows.length, 17 + 4 * version);
        const bytes = rows.join('').match(/.{1,8}/g).map((bits) => parseInt(bits.padEnd(8, '0'), 2));
        assert.equal(Buffer.from(bytes).toString('base64'), modules, text);
    }
});

// table 7, level L, byte mode
test('a text takes the smallest version that holds it, and the longest address the last one', () => {
    assert.equal(LONGEST.length, 898);
    for (const [length, version] of [[106, 5], [107, 6], [230, 9], [231, 10], [271, 10], [272, 11], [858, 20], [859, 21], [929, 21]]) assert.equal(symbolOf('x'.repeat(length)).length, 17 + 4 * version, String(length));
    assert.equal(symbolOf('x'.repeat(930)), null);
});
