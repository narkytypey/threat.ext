const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const ext = path.join(__dirname, '..', 'extension');
const worker = fs.readFileSync(path.join(ext, 'background.js'), 'utf8');

function loadWorker(filename, response) {
    let onDownloadChanged;
    const notices = [];
    const requests = [];
    const item = { filename: '/tmp/' + filename, fileSize: 0, mime: 'text/plain', finalUrl: 'https://example.invalid/' + filename };
    vm.runInNewContext(worker, {
        AbortController,
        setTimeout,
        clearTimeout,
        console: { log() {}, error() {} },
        fetch: async (url, req) => {
            requests.push({ url, body: JSON.parse(req.body) });
            if (response instanceof Error) throw response;
            return { ok: true, json: async () => response };
        },
        chrome: {
            runtime: { onMessage: { addListener() {} }, onInstalled: { addListener() {} } },
            downloads: {
                onChanged: { addListener(fn) { onDownloadChanged = fn; } },
                search: async () => [item],
            },
            notifications: { create(id, notice) { notices.push({ id, ...notice }); } },
        },
    }, { filename: 'background.js' });
    return { notices, requests, onDownloadChanged };
}

test('a flagged suffix produces an extension warning, not a malware or quarantine claim', async () => {
    const worker = loadWorker('example.ps1', { verdict: 'malicious' });
    await worker.onDownloadChanged({ id: 4, state: { current: 'complete' } });
    assert.equal(worker.requests.length, 1);
    assert.equal(worker.requests[0].body.file_name, 'example.ps1');
    assert.equal(worker.notices.length, 1);
    assert.match(worker.notices[0].title, /suspicious file extension/i);
    assert.match(worker.notices[0].message, /example\.ps1/);
    assert.match(worker.notices[0].message, /no malware scan or quarantine/i);
});

test('an unflagged suffix produces no notice', async () => {
    const worker = loadWorker('example.txt', { verdict: 'clean' });
    await worker.onDownloadChanged({ id: 5, state: { current: 'complete' } });
    assert.equal(worker.requests.length, 1);
    assert.equal(worker.notices.length, 0);
});

test('an incomplete download is not checked', async () => {
    const worker = loadWorker('example.ps1', { verdict: 'malicious' });
    await worker.onDownloadChanged({ id: 6, state: { current: 'in_progress' } });
    assert.equal(worker.requests.length, 0);
    assert.equal(worker.notices.length, 0);
});

test('a local service failure does not produce a misleading notice', async () => {
    const worker = loadWorker('example.ps1', new Error('local service unavailable'));
    await worker.onDownloadChanged({ id: 7, state: { current: 'complete' } });
    assert.equal(worker.requests.length, 1);
    assert.equal(worker.notices.length, 0);
});

test('the manifest describes extension checks rather than quarantine', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(ext, 'manifest.json'), 'utf8'));
    assert.match(manifest.description, /file extensions/i);
    assert.doesNotMatch(manifest.description, /quarantin/i);
});
