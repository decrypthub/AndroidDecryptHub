import test from 'node:test';
import assert from 'node:assert/strict';
import * as currentObservations from '../../panel/src/observations.ts';
const context = { AdhAlgorithmObservations: currentObservations };
import { summarize as summarizeCurrent } from '../../panel/src/observations.ts';
const summarize = (records, hidden) => summarizeCurrent(records, hidden);
const names = (records) => summarize(records).sort((a,b)=>b.latest-a.latest).map(({ family, name, count, latest }) => ({ family, name, count, latest }));
test('typed observations combine spelling variants and keep the most recent occurrence', () => {
    const records = [
        { category: 'crypto', algo: 'SHA-256', ts: 10 },
        { category: 'crypto', algo: 'Sha256', ts: 20 },
        { category: 'crypto', algo: 'HmacSHA256', ts: 25 },
        { category: 'crypto', algo: 'AES/GCM/NoPadding', ts: 30 },
        { category: 'crypto', algo: 'SHA3-256', ts: 35 },
    ];
    assert.deepEqual(names(records), [
        { family: 'digest', name: 'SHA-3-256', count: 1, latest: 35 },
        { family: 'aead', name: 'AES-GCM', count: 1, latest: 30 },
        { family: 'mac', name: 'HMAC-SHA-256', count: 1, latest: 25 },
        { family: 'digest', name: 'SHA-256', count: 2, latest: 20 },
    ]);
});
test('derived categories report only observations, ignoring non-algorithm records and payloads', () => {
    const records = [
        { category: 'crypto', algo: 'HKDF-SHA256', text: 'a private sample', ts: 10 },
        { category: 'crypto', algo: 'X25519', ts: 20 },
        { category: 'crypto', algo: 'SecureRandom', ts: 30 },
        { category: 'net', algo: 'TLSv1.3', ts: 40 },
        { category: 'net', algo: 'HTTP', ts: 50 },
        { category: 'system', algo: 'RSA', ts: 60 },
        { category: 'crypto', algo: 'unclassified-input', preview: 'another private sample', ts: 70 },
        { category: 'crypto', algo: 'unknown', ts: 'invalid time' },
    ];
    assert.deepEqual(names(records), [
        { family: 'other', name: '未识别算法', count: 2, latest: 70 },
        { family: 'tls', name: 'TLS', count: 1, latest: 40 },
        { family: 'random', name: '随机数', count: 1, latest: 30 },
        { family: 'agreement', name: 'X25519', count: 1, latest: 20 },
        { family: 'kdf', name: 'HKDF', count: 1, latest: 10 },
    ]);
    assert.deepEqual(summarize([]), []);
});
test('one algorithm keeps all recorded class/method pairs and separates non-authoritative labels', () => {
    const record = { category: 'crypto', source: 'java', algo: 'SHA-256', func: 'fixture.crypto.Digest.digest' };
    const [item] = summarize([
        record, { ...record, algo: 'SHA256', ts: 20 }, { ...record, func: 'fixture.crypto.Outer$Fallback.digest', ts: 30 },
        { ...record, func: 'digest', view: { hook: 'MessageDigest.digest' } },
        { ...record, source: 'native', func: 'fixture_digest' },
        { ...record, func: '/not-a-method', text: 'do not use this as a class' },
    ]);
    assert.equal(item.name, 'SHA-256');
    assert.equal(item.count, 6);
    assert.equal(item.latest, 30);
    assert.deepEqual(item.methods, [
        { source: 'java', className: '', member: '', label: '', count: 1 },
        { source: 'java', className: '', member: 'digest', label: 'MessageDigest.digest', count: 1 },
        { source: 'native', className: '', member: 'fixture_digest', label: '', count: 1 },
        { source: 'java', className: 'fixture.crypto.Digest', member: 'digest', label: '', count: 2 },
        { source: 'java', className: 'fixture.crypto.Outer$Fallback', member: 'digest', label: '', count: 1 },
    ]);
});
test('algorithm selection separates known variants without choosing an algorithm from legacy family labels', () => {
    const api = context.AdhAlgorithmObservations;
    const key = (algo) => api.algorithmKey({ category: 'crypto', algo });
    assert.equal(key('HmacSHA256'), key('HMAC-SHA-256'));
    assert.notEqual(key('HmacSHA256'), key('HmacSHA512'));
    assert.notEqual(key('AES/CBC/PKCS5Padding'), key('AES/ECB/NoPadding'));
    assert.notEqual(key('RSA/EC 签名'), key('RSA'));
    assert.notEqual(key('AEAD 加密(GCM/ChaCha20-Poly1305)'), key('ChaCha20-Poly1305'));
});
test('an algorithm filter affects that algorithm across methods, and composes with a legacy Hook filter', () => {
    const api = context.AdhAlgorithmObservations;
    const a = { category: 'crypto', source: 'java', algo: 'SHA-256', func: 'fixture.crypto.Digest.digest' };
    const b = { ...a, func: 'fixture.crypto.Fallback.digest' };
    const c = { ...a, algo: 'SHA-512' };
    const hidden = new Set([api.algorithmKey(a)]);
    assert.equal(api.recordVisible(a, hidden), false);
    assert.equal(api.recordVisible(b, hidden), false);
    assert.equal(api.recordVisible(c, hidden), true);
    assert.equal(summarize([a, b, c], hidden).find(item => item.name === 'SHA-256')?.shown, 0);
    hidden.delete(api.algorithmKey(a));
    hidden.add(api.hookKey(b));
    assert.equal(summarize([a, b, c], hidden).find(item => item.name === 'SHA-256')?.shown, 1);
});
test('Hook inventory groups only symbolic record metadata and separates equal names by kind and source', () => {
    const api = context.AdhAlgorithmObservations;
    const record = { category: 'crypto', source: 'java', func: 'Fixture.digest', ts: 10, text: 'not an observation field' };
    const items = JSON.parse(JSON.stringify(api.summarizeHooks([
        record, { ...record, ts: 20 }, { ...record, source: 'native' }, { ...record, category: 'system' },
        { category: 'file', view: { hook: 'Fixture.file' }, ts: 40 },
        { category: 'file', func: '/tmp/not-a-symbol', ts: 50 },
        { category: 'not-a-category', func: 'Fixture.digest', ts: 60 },
        { category: 'crypto', preview: 'not a hook', ts: 70 },
    ])));
    const key = api.hookKey(record);
    assert.equal(items.length, 4);
    assert.deepEqual(items.find((item) => item.key === key), {
        key, category: 'crypto', source: 'java', name: 'Fixture.digest', count: 2, latest: 20,
    });
    assert.equal(new Set(items.map((item) => item.key)).size, 4);
    assert.ok(items.some((item) => item.name === 'Fixture.file'));
    assert.equal(api.hookKey({ category: 'net', func: '<script>alert(0)</script>' }), undefined);
});
test('function evidence isolates the exact live session and excludes payloads and other packages', () => {
    const api = context.AdhAlgorithmObservations;
    const a = 'com.adh.qa.alpha', b = 'com.adh.qa.beta';
    const alpha = { package: a, sessionId: 'a-now', category: 'crypto', source: 'java', func: 'qa.Alpha.digest' };
    const records = [
        alpha, { ...alpha, detail: 'do not expose payloads' },
        { ...alpha, sessionId: 'a-old', func: 'qa.Alpha.old' },
        { ...alpha, sessionId: undefined, func: 'qa.Alpha.unverified' },
        { ...alpha, package: b, func: 'qa.Beta.mismatched' },
        { ...alpha, category: 'file', func: 'qa.Alpha.read' },
        { ...alpha, category: 'system', func: 'not a symbol' },
        { ...alpha, package: b, sessionId: 'b-now', func: 'qa.Beta.digest' },
    ];
    const out = JSON.parse(JSON.stringify(api.sessionHookEvidence(records, a, 'a-now')));
    assert.deepEqual(out.crypto, { records: 2, uniqueEntries: 1, methods: [
            { source: 'java', className: 'qa.Alpha', member: 'digest', label: '', count: 2 },
        ] });
    assert.equal(out.file.methods[0].member, 'read');
    assert.deepEqual(out.system, { records: 1, uniqueEntries: 0, methods: [] });
    assert.equal(out.net.records, 0);
    assert.equal(api.sessionHookEvidence(records, b, 'b-now').crypto.methods[0].className, 'qa.Beta');
    assert.equal(api.sessionHookEvidence(records, a, '').crypto.records, 0);
});
test('function evidence reports the full entry count and bounds the rendered list', () => {
    const api = context.AdhAlgorithmObservations;
    const rows = Array.from({ length: 36 }, (_, i) => ({
        category: 'system', sessionId: 's-main', source: 'native', func: 'routine_' + i,
    }));
    const group = api.sessionHookEvidence(rows, 'com.adh.qa.alpha', 's-main').system;
    assert.equal(group.records, 36);
    assert.equal(group.uniqueEntries, 36);
    assert.equal(group.methods.length, 32);
});
