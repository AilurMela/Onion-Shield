/**
 * Cookie-Assassin - Proxy controller.
 *
 * Thin chrome.proxy wrapper. Input validation and the concrete ProxyConfig
 * shape are decided by CA.engine.validateProxyConfig so the logic stays unit
 * tested; this file only performs the privileged side effects.
 *
 * Turning the switch off must also *clear* the configuration, otherwise the
 * browser keeps routing traffic through a dead proxy.
 *
 * Reference: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/proxy
 */
importScripts('/src/core/engine.js');

(function () {
  'use strict';

  const engine = (globalThis.CA && globalThis.CA.engine) || null;
  if (!engine) throw new Error('proxy-controller: core engine missing');

  /**
   * Apply a proxy configuration.
   * @param {object} rawConfig
   * @returns {Promise<{ok:boolean, error?:string}>}
   */
  async function applyProxy(rawConfig) {
    const verdict = engine.validateProxyConfig(rawConfig);
    if (!verdict.ok) return { ok: false, error: verdict.error };
    try {
      await chrome.proxy.settings.set({ value: verdict.value, scope: 'regular' });
      return { ok: true };
    } catch (err) {
      return { ok: false, error: 'proxy-set-failed' };
    }
  }

  /**
   * Remove any proxy configuration and return to direct connections.
   * @returns {Promise<{ok:boolean, error?:string}>}
   */
  async function clearProxy() {
    try {
      await chrome.proxy.settings.clear({ scope: 'regular' });
      return { ok: true };
    } catch (err) {
      return { ok: false, error: 'proxy-clear-failed' };
    }
  }

  /**
   * Report the current browser-level proxy mode.
   * @returns {Promise<string>}
   */
  async function currentProxyMode() {
    try {
      const details = await chrome.proxy.settings.get({ incognito: false });
      const value = (details && details.value) || {};
      return typeof value.mode === 'string' ? value.mode : 'system';
    } catch (err) {
      return 'unknown';
    }
  }

  globalThis.CA = globalThis.CA || {};
  globalThis.CA.proxyController = { applyProxy, clearProxy, currentProxyMode };
})();
