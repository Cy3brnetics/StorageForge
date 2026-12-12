'use strict';
/* The words of the interface in the reader's language (docs/translating.md). No dependency, no call to the server.

   The catalogs are static/locales/<lang>.json. `python tools/i18n.py bundle` writes them into static/locales.js as SF_LOCALES, which the page
   loads just before this file, so every string is there before the first script draws anything. English is the source and the fallback:
   a key missing from the reader's catalog is shown in English, and a key missing from English is shown as the key, so it is seen and fixed.

   The language is the one chosen in the switcher (kept in this browser as sf.lang), else the browser's own (navigator.languages), else English.
   <html lang> follows it, so a screen reader speaks the page in the right voice. Markup is translated by attribute:
     <span data-i18n="rail.details">Details</span>                         the text of an element that holds only text
     <button data-i18n-attr="title:rail.details.tip;aria-label:rail.details.tip">   one attribute or more
   In English the page is left exactly as written; tests/test_i18n.py checks that the English catalog says what the markup says. */
const SF_LANG_KEY = 'sf.lang';
const SF_LANG_DEV_KEY = 'sf.lang.dev';           // '1' also offers the pseudo-locale, which shows at a glance what is not yet extracted

function sfLangAvailable() {
  const all = typeof SF_LOCALES === 'object' && SF_LOCALES ? SF_LOCALES : { en: {} };
  let dev = false;
  try { dev = localStorage.getItem(SF_LANG_DEV_KEY) === '1'; } catch { /* storage blocked */ }
  return Object.keys(all).filter((code) => dev || !(all[code]._meta && all[code]._meta.pseudo));
}

/* The best catalog for a list of language tags: an exact match (pt-BR), then the language alone (de-AT finds de). */
function sfLangMatch(tags, available) {
  const have = new Map(available.map((c) => [c.toLowerCase(), c]));
  for (const tag of tags) {
    const t = String(tag || '').toLowerCase();
    if (!t) continue;
    if (have.has(t)) return have.get(t);
    const base = t.split('-')[0];
    if (have.has(base)) return have.get(base);
  }
  return null;
}

function sfLangResolve() {
  const available = sfLangAvailable();
  let saved = null;
  try { saved = localStorage.getItem(SF_LANG_KEY); } catch { /* storage blocked */ }
  const nav = typeof navigator === 'object' ? (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language]) : [];
  return sfLangMatch(saved ? [saved] : [], available) || sfLangMatch(nav, available) || 'en';
}

const sfLang = sfLangResolve();

/* t('key', { name: 'nas-02' }) gives the reader's string for the key, with {name} filled in. Values are text: the caller sets textContent. */
function t(key, params) {
  const all = typeof SF_LOCALES === 'object' && SF_LOCALES ? SF_LOCALES : {};
  const mine = all[sfLang] || {}, en = all.en || {};
  let s = Object.prototype.hasOwnProperty.call(mine, key) ? mine[key] : Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key;
  if (typeof s !== 'string') s = key;
  if (params) s = s.replace(/\{(\w+)\}/g, (m, name) => (Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : m));
  return s;
}

/* tn('chip.notify.total', 3) reads 'chip.notify.total.one' or '.other' (or '.few', '.many' where the language has them, by Intl.PluralRules),
   with {n} set to the count. A catalog that lacks the form the count needs falls back to '.other'. */
function tn(key, n, params) {
  let form = 'other';
  try { form = new Intl.PluralRules(sfLang).select(n); } catch { /* an unknown tag: 'other' */ }
  const all = typeof SF_LOCALES === 'object' && SF_LOCALES ? SF_LOCALES : {};
  const mine = all[sfLang] || {}, en = all.en || {};
  const has = (k) => Object.prototype.hasOwnProperty.call(mine, k) || Object.prototype.hasOwnProperty.call(en, k);
  const k = has(`${key}.${form}`) ? `${key}.${form}` : `${key}.other`;
  return t(k, { n, ...params });
}

/* The name of a language in itself ("Deutsch"), from its catalog, so a reader finds their own language whatever the page is in. */
function sfLangName(code) {
  const meta = typeof SF_LOCALES === 'object' && SF_LOCALES && SF_LOCALES[code] && SF_LOCALES[code]._meta;
  return (meta && meta.name) || code;
}

/* Remembers the choice in this browser and draws the page again in it. */
function sfSetLang(code) {
  try { localStorage.setItem(SF_LANG_KEY, code); } catch { /* storage blocked: the choice lasts for this page only */ }
  location.reload();
}

/* Translates the markup under `root`. Does nothing in English: the markup is the English text. */
function sfApplyI18n(root = document) {
  if (sfLang === 'en') return;
  const brand = document.querySelector('meta[name="sf-brand"]')?.content?.trim();     // the operator's name stays after a translated tab title
  for (const el of root.querySelectorAll('[data-i18n]')) el.textContent = el.tagName === 'TITLE' && brand ? `${t(el.dataset.i18n)} · ${brand}` : t(el.dataset.i18n);
  for (const el of root.querySelectorAll('[data-i18n-attr]')) {
    for (const pair of el.dataset.i18nAttr.split(';')) {
      const [attr, key] = pair.split(':').map((s) => s.trim());
      if (attr && key) el.setAttribute(attr, t(key));
    }
  }
}

document.documentElement.lang = sfLang;
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => sfApplyI18n());
else sfApplyI18n();
