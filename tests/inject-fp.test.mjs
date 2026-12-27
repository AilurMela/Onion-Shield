import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { EXTENSION_ROOT } from './helpers/load-core.mjs';
import { createPageSandbox } from './helpers/fake-page.mjs';

const SOURCE = path.join(EXTENSION_ROOT, 'src/content/inject-fp.js');

/**
 * Installs the real fingerprint hooks in a fresh fake page.
 * @param {object|null} identity Value published by the service worker.
 */
function bootPage(identity) {
  const sandbox = createPageSandbox();
  vm.createContext(sandbox);
  vm.runInContext(readFileSync(SOURCE, 'utf8'), sandbox, { filename: SOURCE });
  if (identity) sandbox.window.__caIdentity__ = identity;
  return sandbox;
}

const FRAGMENTED = {
  locked: false,
  tier: 'fragmented',
  profile: { cores: 8, memoryGB: 16, vendor: 'FakeVendor', renderer: 'FakeRenderer' }
};
const FROZEN = { locked: true, tier: 'frozen', profile: FRAGMENTED.profile };

test('the page script installs without an identity and without throwing', () => {
  assert.doesNotThrow(() => bootPage(null));
});

test('hardware hooks stay no-op until an identity arrives', () => {
  const sandbox = bootPage(null);
  assert.equal(sandbox.navigator.hardwareConcurrency, 20);
  assert.equal(sandbox.navigator.deviceMemory, 64);
});

test('hardware hooks return the seed profile while fragmenting', () => {
  const sandbox = bootPage(FRAGMENTED);
  assert.equal(sandbox.navigator.hardwareConcurrency, 8);
  assert.equal(sandbox.navigator.deviceMemory, 16);
});

test('hardware hooks return the real values on frozen / high-trust sites', () => {
  const sandbox = bootPage(FROZEN);
  assert.equal(sandbox.navigator.hardwareConcurrency, 20);
  assert.equal(sandbox.navigator.deviceMemory, 64);
});

test('toDataURL never mutates the real canvas and uses a noisy copy instead', () => {
  const sandbox = bootPage(FRAGMENTED);
  const canvas = new sandbox.HTMLCanvasElement(4, 4);

  sandbox.__records.toDataURLTarget = null;
  const dataUrl = canvas.toDataURL('image/png');
  const target = sandbox.__records.toDataURLTarget;

  assert.equal(dataUrl, 'data:original/4x4');
  assert.ok(target, 'the original toDataURL must run');
  assert.notEqual(target, canvas, 'a copy must be fingerprinted, not the source');
  assert.equal(target.draws, 1, 'the copy is created with drawImage');
  assert.equal(target.puts, 1, 'noise is written into the copy');
  assert.equal(canvas.puts, 0, 'the source canvas must stay untouched');
});

test('toDataURL on a frozen site measures the original canvas', () => {
  const sandbox = bootPage(FROZEN);
  const canvas = new sandbox.HTMLCanvasElement(4, 4);

  sandbox.__records.toDataURLTarget = null;
  canvas.toDataURL();

  assert.equal(sandbox.__records.toDataURLTarget, canvas);
  assert.equal(canvas.puts, 0);
});

test('toBlob is intercepted the same way and still calls back', () => {
  const sandbox = bootPage(FRAGMENTED);
  const canvas = new sandbox.HTMLCanvasElement(2, 2);

  let payload = null;
  sandbox.__records.toDataURLTarget = null;
  canvas.toBlob((value) => {
    payload = value;
  });

  assert.equal(payload, 'blob:original');
  assert.notEqual(sandbox.__records.toDataURLTarget, canvas);
});

test('getImageData returns a usable copy even when noise is applied', () => {
  const sandbox = bootPage(FRAGMENTED);
  const canvas = new sandbox.HTMLCanvasElement(64, 64);
  const context = canvas.getContext('2d');

  const image = context.getImageData(0, 0, 64, 64);
  assert.equal(image.width, 64);
  assert.equal(image.data.length, 64 * 64 * 4);
  assert.ok(image.data.some((value) => value !== 128), 'expected some pixels to be nudged');
  assert.equal(canvas.puts, 0, 'reading pixels must not write back to the canvas');
});

test('a tainted canvas falls back to the original measurement', () => {
  const sandbox = bootPage(FRAGMENTED);
  const canvas = new sandbox.HTMLCanvasElement(4, 4);
  // A cross-origin canvas cannot be copied: drawImage throws.
  canvas.tainted = true;

  sandbox.__records.toDataURLTarget = null;
  assert.equal(canvas.toDataURL(), 'data:original/4x4');
  assert.equal(sandbox.__records.toDataURLTarget, canvas, 'must degrade to the real canvas');
});

test('WebGL and WebGL2 report the profile renderer for the unmasked enums only', () => {
  const sandbox = bootPage(FRAGMENTED);
  const gl = new sandbox.WebGLRenderingContext();
  const gl2 = new sandbox.WebGL2RenderingContext();

  assert.equal(gl.getParameter(0x9246), 'FakeRenderer'); // UNMASKED_RENDERER_WEBGL
  assert.equal(gl.getParameter(0x9245), 'FakeVendor'); // UNMASKED_VENDOR_WEBGL
  assert.equal(gl.getParameter(0x1f01), 'FakeRenderer'); // RENDERER
  assert.equal(gl.getParameter(0x1f00), 'FakeVendor'); // VENDOR
  assert.equal(gl.getParameter(0x1234), 'real:4660', 'unrelated enums must pass through');

  assert.equal(gl2.getParameter(0x9246), 'FakeRenderer', 'WebGL2 must be patched too');
  assert.equal(gl2.getParameter(0x2600), 'real2:9728');
});

test('audio analysis buffers are perturbed only while fragmenting', () => {
  const fragmented = bootPage(FRAGMENTED);
  const analyserA = new fragmented.AnalyserNode();
  const bufferA = new Float32Array(2048).fill(0.5);
  analyserA.getFloatFrequencyData(bufferA);
  assert.ok(bufferA.some((value) => value !== 0.5), 'fragmenting should perturb the buffer');

  const frozen = bootPage(FROZEN);
  const analyserB = new frozen.AnalyserNode();
  const bufferB = new Float32Array(2048).fill(0.5);
  analyserB.getFloatFrequencyData(bufferB);
  assert.ok(bufferB.every((value) => value === 0.5), 'frozen sites must stay untouched');
});

test('WebRTC drops private candidates and keeps public ones', () => {
  const sandbox = bootPage(FRAGMENTED);
  const pc = new sandbox.RTCPeerConnection({ iceServers: [] });
  const seen = [];
  pc.addEventListener('icecandidate', (event) => seen.push(event.candidate.candidate));

  const events = [
    'candidate:1 1 udp 2122260223 192.168.1.10 54321 typ host',
    'candidate:2 1 udp 2122260223 10.0.0.7 54322 typ host',
    'candidate:3 1 udp 2122260223 172.16.0.9 54323 typ host',
    'candidate:4 1 udp 2122260223 203.0.113.9 54324 typ srflx',
    'candidate:5 1 udp 2122260223 fe80::1 54325 typ host',
    'candidate:6 1 udp 2122260223 0.0.0.0 54326 typ host',
    'candidate:7 1 tcp 2122260223 100.64.5.6 54327 typ host'
  ];
  for (const candidate of events) pc.dispatchIceCandidate({ candidate: { candidate } });

  assert.deepEqual(seen, ['candidate:4 1 udp 2122260223 203.0.113.9 54324 typ srflx']);
});

test('WebRTC filtering also covers onicecandidate assignments', () => {
  const sandbox = bootPage(FRAGMENTED);
  const pc = new sandbox.RTCPeerConnection({});
  const seen = [];
  pc.onicecandidate = (event) => {
    if (event.candidate) seen.push(event.candidate.candidate);
  };

  pc.dispatchIceCandidate({ candidate: { candidate: 'candidate:1 1 udp 1 192.168.0.5 1 typ host' } });
  pc.dispatchIceCandidate({ candidate: { candidate: 'candidate:2 1 udp 1 198.51.100.4 2 typ srflx' } });
  pc.dispatchIceCandidate({ candidate: null });

  assert.deepEqual(seen, ['candidate:2 1 udp 1 198.51.100.4 2 typ srflx']);
});

test('the RTCPeerConnection wrapper preserves instanceof and statics', () => {
  const sandbox = bootPage(FRAGMENTED);
  const pc = new sandbox.RTCPeerConnection({});
  assert.ok(pc instanceof sandbox.RTCPeerConnection);
  assert.equal(sandbox.RTCPeerConnection.generateCertificate(), 'certificate');
});

test('nothing is filtered on a frozen site', () => {
  const sandbox = bootPage(FROZEN);
  const pc = new sandbox.RTCPeerConnection({});
  const seen = [];
  pc.addEventListener('icecandidate', (event) => seen.push(event.candidate.candidate));
  pc.dispatchIceCandidate({ candidate: { candidate: 'candidate:1 1 udp 1 192.168.0.5 1 typ host' } });
  assert.equal(seen.length, 1);
});

test('the installed hooks survive repeated reads (idempotent getters)', () => {
  const sandbox = bootPage(FRAGMENTED);
  for (let i = 0; i < 5; i++) {
    assert.equal(sandbox.navigator.hardwareConcurrency, 8);
    assert.equal(sandbox.navigator.deviceMemory, 16);
  }
});
