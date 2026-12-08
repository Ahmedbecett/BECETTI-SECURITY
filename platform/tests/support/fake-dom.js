/**
 * Minimal DOM shim, sufficient to run the console's h() helper and page render
 * functions under Node. Not a browser: it implements exactly the surface the
 * console uses, so a page that references a missing element or calls a method
 * on undefined throws here instead of in front of a customer.
 */
class FakeClassList {
  constructor(el) { this.el = el; }
  add(...names) { this.el.className = [this.el.className, ...names].filter(Boolean).join(' '); }
  remove(...names) {
    this.el.className = String(this.el.className ?? '')
      .split(' ').filter((c) => c && !names.includes(c)).join(' ');
  }
  contains(name) { return String(this.el.className ?? '').split(' ').includes(name); }
  toggle(name, force) {
    const has = this.contains(name);
    const want = force === undefined ? !has : Boolean(force);
    if (want && !has) this.add(name);
    if (!want && has) this.remove(name);
    return want;
  }
}

class FakeNode {
  constructor(nodeType, nodeName) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.childNodes = [];
    this.parentNode = null;
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.disabled = false;
    this.checked = false;
    this.selected = false;
    this.classList = new FakeClassList(this);
    this._listeners = {};
  }

  get firstChild() { return this.childNodes[0] ?? null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] ?? null; }
  get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
  get childElementCount() { return this.children.length; }
  get offsetParent() { return this.parentNode; }
  get selectedOptions() {
    return this.childNodes.filter((n) => n.selected);
  }

  appendChild(node) {
    if (!node) return node;
    if (node.parentNode) node.parentNode.removeChild(node);
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }

  append(...nodes) { nodes.forEach((n) => this.appendChild(n)); }

  removeChild(node) {
    const index = this.childNodes.indexOf(node);
    if (index >= 0) this.childNodes.splice(index, 1);
    node.parentNode = null;
    return node;
  }

  remove() { this.parentNode?.removeChild(this); }

  replaceChildren(...nodes) {
    this.childNodes = [];
    nodes.forEach((n) => this.appendChild(n));
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
    if (name === 'class') this.className = String(value);
    if (name === 'id') this.id = String(value);
  }

  getAttribute(name) { return this.attributes[name] ?? null; }
  removeAttribute(name) { delete this.attributes[name]; }
  hasAttribute(name) { return name in this.attributes; }

  addEventListener(type, fn) {
    (this._listeners[type] ??= []).push(fn);
  }

  removeEventListener(type, fn) {
    this._listeners[type] = (this._listeners[type] ?? []).filter((f) => f !== fn);
  }

  dispatchEvent(event) {
    for (const fn of this._listeners[event.type] ?? []) fn(event);
    return true;
  }

  querySelector() { return null; }
  querySelectorAll() { return []; }
  focus() {}
  select() {}
  getBoundingClientRect() { return { top: 0, left: 0, width: 0, height: 0 }; }
}

class FakeText extends FakeNode {
  constructor(text) { super(3, '#text'); this.data = String(text); }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}

export class FakeDocument extends FakeNode {
  constructor() {
    super(9, '#document');
    this.title = '';
    this.activeElement = null;
    this.body = new FakeNode(1, 'BODY');
    this.head = new FakeNode(1, 'HEAD');
    this.appendChild(this.body);
    this.appendChild(this.head);
  }

  createElement(tag) { return new FakeNode(1, String(tag).toUpperCase()); }
  createElementNS(_ns, tag) { return new FakeNode(1, String(tag).toUpperCase()); }
  createTextNode(text) { return new FakeText(text); }
  getElementById(id) {
    const walk = (node) => {
      if (node.id === id) return node;
      for (const child of node.childNodes) {
        const found = walk(child);
        if (found) return found;
      }
      return null;
    };
    return walk(this);
  }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  addEventListener() {}
  removeEventListener() {}
}

/**
 * Install the shim on globalThis. Returns a teardown function that restores
 * whatever was there before (so this can run inside the normal test process).
 */
export function installDom() {
  const document = new FakeDocument();
  const saved = {
    document: globalThis.document,
    window: globalThis.window,
    localStorage: globalThis.localStorage,
    CustomEvent: globalThis.CustomEvent,
    Node: globalThis.Node,
  };

  const storage = new Map();
  globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
    clear: () => storage.clear(),
  };

  // dom.js tests `child instanceof Node`, so element and text nodes must share
  // a prototype chain with a global `Node`.
  globalThis.Node = FakeNode;
  globalThis.document = document;
  globalThis.window = {
    location: { origin: 'http://console.test', hash: '', pathname: '/' },
    addEventListener() {},
    removeEventListener() {},
    open() { return { focus() {} }; },
    localStorage: globalThis.localStorage,
    // PGlite (the embedded Postgres) probes for a browser with
    // `typeof window === 'object'` and then reaches straight for browser
    // globals. Expose the ones it uses so the WASM engine takes its Node path
    // instead of crashing on a half-populated `window`.
    encodeURIComponent: globalThis.encodeURIComponent,
    decodeURIComponent: globalThis.decodeURIComponent,
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    document,
  };

  if (!globalThis.CustomEvent) {
    globalThis.CustomEvent = class CustomEvent {
      constructor(type, init = {}) { this.type = type; this.detail = init.detail; }
    };
  }
  if (!globalThis.requestAnimationFrame) globalThis.requestAnimationFrame = (fn) => setTimeout(fn, 0);

  return () => {
    globalThis.document = saved.document;
    globalThis.window = saved.window;
    globalThis.localStorage = saved.localStorage;
    globalThis.CustomEvent = saved.CustomEvent;
    globalThis.Node = saved.Node;
  };
}

export { FakeNode, FakeText };
