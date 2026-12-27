/**
 * A minimal, dependency-free page environment.
 *
 * It implements just enough of the DOM/Web platform for
 * `src/content/inject-fp.js` to install its hooks, so the hardening code can be
 * exercised in Node without jsdom or a browser.
 *
 * Every call to createPageSandbox() builds fresh classes: prototypes are
 * per-page state, and the page script patches them. Sharing them across tests
 * would leak one page's identity into the next.
 */

/**
 * @returns {object} A vm-ready sandbox exposing the fake platform.
 */
export function createPageSandbox() {
  /** Records what the last toDataURL/toBlob call actually measured. */
  const records = { toDataURLTarget: null };

  class FakeImageData {
    constructor(width, height, fill = 128) {
      this.width = width;
      this.height = height;
      this.data = new Uint8ClampedArray(width * height * 4).fill(fill);
    }
  }

  class FakeContext {
    constructor(canvas) {
      this.canvas = canvas;
    }

    drawImage(source) {
      // A cross-origin (tainted) source makes drawImage throw in real browsers.
      if (source && source.tainted) throw new Error('SecurityError: tainted source');
      this.canvas.draws++;
    }

    getImageData(x, y, width, height) {
      return new FakeImageData(width, height);
    }

    putImageData() {
      this.canvas.puts++;
    }
  }

  class FakeCanvas {
    constructor(width = 0, height = 0) {
      this.width = width;
      this.height = height;
      this.context = new FakeContext(this);
      this.draws = 0;
      this.puts = 0;
    }

    getContext(type) {
      return type === '2d' ? this.context : null;
    }

    toDataURL() {
      records.toDataURLTarget = this;
      return 'data:original/' + this.width + 'x' + this.height;
    }

    toBlob(callback) {
      records.toDataURLTarget = this;
      callback('blob:original');
    }
  }

  class FakeNavigator {}

  Object.defineProperty(FakeNavigator.prototype, 'hardwareConcurrency', {
    configurable: true,
    enumerable: true,
    get() {
      return 20;
    }
  });
  Object.defineProperty(FakeNavigator.prototype, 'deviceMemory', {
    configurable: true,
    enumerable: true,
    get() {
      return 64;
    }
  });

  class FakeAnalyserNode {
    getFloatFrequencyData(array) {
      array.fill(0.5);
    }

    getByteFrequencyData(array) {
      array.fill(128);
    }

    getFloatTimeDomainData(array) {
      array.fill(0.25);
    }

    getByteTimeDomainData(array) {
      array.fill(128);
    }
  }

  class FakeWebGl {
    getParameter(parameter) {
      return 'real:' + parameter;
    }
  }

  class FakeWebGl2 {
    getParameter(parameter) {
      return 'real2:' + parameter;
    }
  }

  class FakePeerConnection {
    constructor(config) {
      this.config = config;
      this.listeners = {};
      this.handler = null;
    }

    addEventListener(type, listener) {
      if (!this.listeners[type]) this.listeners[type] = [];
      this.listeners[type].push(listener);
    }

    /** Delivers an event to both listener styles, like the real implementation. */
    dispatchIceCandidate(event) {
      for (const listener of this.listeners.icecandidate || []) listener.call(this, event);
      if (typeof this.handler === 'function') this.handler.call(this, event);
    }
  }

  Object.defineProperty(FakePeerConnection.prototype, 'onicecandidate', {
    configurable: true,
    get() {
      return this.handler;
    },
    set(value) {
      this.handler = value;
    }
  });

  FakePeerConnection.generateCertificate = () => 'certificate';

  const document = {
    createElement(tag) {
      if (tag !== 'canvas') throw new Error('unexpected element: ' + tag);
      return new FakeCanvas();
    }
  };

  const sandbox = {
    console,
    document,
    Math,
    ImageData: FakeImageData,
    HTMLCanvasElement: FakeCanvas,
    CanvasRenderingContext2D: FakeContext,
    Navigator: FakeNavigator,
    navigator: new FakeNavigator(),
    AnalyserNode: FakeAnalyserNode,
    WebGLRenderingContext: FakeWebGl,
    WebGL2RenderingContext: FakeWebGl2,
    RTCPeerConnection: FakePeerConnection,
    location: { hostname: 'shop.example' },
    setTimeout,
    clearTimeout,
    __records: records
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  return sandbox;
}
