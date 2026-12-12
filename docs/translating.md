# Translating the web interface

The web interface can be shown in more than one language. Today it ships in **English only**. This page says how the language layer works,
how to add a language (German, French, Spanish and Italian come first), how to extract more strings, and which words are never translated.

## How it works

| Piece | What it does |
| :--- | :--- |
| `static/locales/<lang>.json` | One catalog per language: a flat JSON object of `"key": "text"`, plus `_meta.name`, the language named in itself (`"Deutsch"`). `en.json` is the source of every key |
| `static/locales.js` | All the catalogs in one script, written by `python tools/i18n.py bundle`. Never edit it by hand: `tests/test_i18n.py` fails when it no longer matches the JSON |
| `static/i18n.js` | The layer, with no dependencies and no call to the server. It gives `t(key, params)` and `tn(key, count, params)`, picks the language, sets `<html lang>` and translates marked markup |
| The switcher | **Language**, above Preferences at the foot of the sidebar on every signed-in page. The choice is kept in this browser (`localStorage` key `sf.lang`) and the page reloads in it |

The language is the one chosen in the switcher, else the browser's own (`navigator.languages`, so `de-AT` finds `de`), else English. A
key that a catalog does not have is shown in English, and a key that English does not have is shown as the key itself, so it is noticed.

Every signed-in page loads `/locales.js` and then `/i18n.js` before `/session.js`. The catalogs are a script and not fetched because only the kernel may
call the server (`tests/test_ui_kernel.py`), and because every string must be there before the first script draws anything.

### In scripts

```js
sfNode('button', {}, t('nt.ack'))                                    // "Acknowledge"
t('nt.fix.make', { label: x.fix.label })                             // "Prepare a fix: {label}"
tn('chip.notify.total', total)                                       // .one / .other (and .few, .many where the language has them)
```

`t()` returns text. Set it with `textContent` or `sfNode()`, never as markup. Placeholders are `{name}`. A count goes through `tn()`, which
picks the plural form with `Intl.PluralRules` and reads `<key>.one`, `<key>.other` and so on, falling back to `.other`. English needs `.one`
and `.other`. Polish, for instance, also needs `.few` and `.many`.

Don't build a sentence from pieces (`'Mute ' + kind + ' on ' + host`). Word order changes between languages. Put the whole sentence in one
key with placeholders (`"Mute {kind} on {host}"`).

### In markup

```html
<span class="lbl" data-i18n="main.details">Details</span>
<button title="Data moves with rsync" aria-label="Data moves with rsync" data-i18n-attr="title:main.data_moves_with_rsync;aria-label:main.data_moves_with_rsync">
```

`data-i18n` replaces the text of an element that holds only text. `data-i18n-attr` sets one or more attributes. In English the markup is
left exactly as written, and `tests/test_i18n.py` checks that `en.json` says what the markup says. A marked element must not have
child elements: mark the text-only child instead.

## Adding a language

1. Copy `static/locales/en.json` to `static/locales/<code>.json`, where the code is a BCP 47 tag: `de`, `fr`, `es`, `it` (or `pt-BR`).
2. Set `_meta.name` to the language named in itself: `Deutsch`, `Français`, `Español`, `Italiano`.
3. Translate the values. Never change a key. Keep every `{placeholder}` exactly as it is. You may move it within the sentence.
   Delete any entry you haven't translated yet. It then falls back to English, which is better than English text marked as German.
4. Add plural forms the language needs (`.few`, `.many`) next to `.one` and `.other`.
5. Run, from `storageforge-indexer`:

   ```bash
   python tools/i18n.py bundle                  # writes static/locales.js
   python tests/run.py                          # test_i18n checks placeholders, keys and the bundle
   ```

6. Open the interface, choose the language in the switcher, and look for text that runs out of its box. German is often a third longer than
   English.

A language appears in the switcher as soon as it has a catalog. Ship it only when the extracted strings are translated: a half-translated
page sets `<html lang>` to the new language while some of its text is still English.

### The pseudo-locale

`bundle` also writes `en-XA`, **Pseudo (testing)**, from English: every extracted string accented and a third longer, in brackets
(`[Détàîlš··]`). Text that stays plain English in it has not been extracted yet, and text that overflows will overflow in German. It is
offered only in a browser where `localStorage.setItem('sf.lang.dev', '1')` has been run.

## Extracting more strings

Most of the interface is still hard-coded English. To see what is left, per file, with counts:

```bash
python tools/i18n.py untranslated               # counts per file, most first
python tools/i18n.py untranslated --list        # every string with its line: hand one file to one translator
python tools/i18n.py untranslated --json
```

It is a heuristic. It reads text and the `title`, `aria-label`, `placeholder` and `alt` attributes of the pages, and the string literals
in scripts that look like words a person reads. Expect some noise either way. Use it to split up the work, not as a gate.

- **A page**: `python tools/i18n.py extract <page>.html --prefix <page>` marks every text-only element and text attribute with
  `data-i18n` / `data-i18n-attr` and adds the English to `en.json` as `<prefix>.<first_words>`. It skips elements already marked, so it
  can be run again. Text mixed with child elements (`Fleet <span class="cnt">`) is left for a person: wrap the words in a `<span>` and
  mark that. Then run `bundle`.
- **A script**: by hand. Replace each literal with `t('<file>.<what>')` (or `tn()` for a count), add the key and its exact English to
  `en.json`, and run `bundle`. The English output must not change by a character: the browser tests read it. `test_i18n` fails when a
  script asks for a key that English does not have.
- Name keys by place and meaning (`nt.snooze.tip`), not by their English, so a key still fits when the English is reworded.
- A local variable or parameter named `t` hides the global `t()` inside that function: rename it.

### What is extracted so far

| Area | Where |
| :--- | :--- |
| The shared chrome on every signed-in page: page links, Pages & account, Language, Preferences dialog, Sign out, the security and notification chips, the connection badge, command palette entries, the first-run checklist states | `chrome.js` |
| The main page's shell: skip links, the panel rail and its groups, the header (view switch, host, search, session, focus, buttons), the panel header, the legend, the empty state, the first-run card, and the static text of every panel | `index.html` |
| **Topology** (the main view): its shell and header as above | `index.html` |
| **Notifications**: the panel's filters and history, and everything the center draws (levels, events, actions, dialogs, counts) | `index.html`, `notifyview.js` |
| **File search**: the Search panel's filters and the file search page | `index.html`, `search.html`, `search.js` |
| **Datacenter**: the whole page, its sections, states, table, dialog and the Landing page preference | `datacenter.html`, `datacenterview.js`, `chrome.js` |

The Topology view's own drawing (`topology.js`, `topoview.js`) and every other view are not extracted yet. `untranslated` lists them.

## Words that are never translated

Keep these exactly as written, in every language:

- **The product**: StorageForge, and its command `storageforge-index`.
- **Filesystems, volume managers and tools**: ZFS, btrfs, LVM (and PV, VG, LV), mdadm, LUKS, ext4, XFS, rsync, rclone, restic, Borg, Kopia,
  Ansible, Docker, Podman, LXC, Incus, libvirt, systemd, cron, nmap, Git, WireGuard, RouterOS.
- **Protocols and standards**: SMB, NFS (NFSv3, NFSv4.2), iSCSI, WebDAV, SSH, TLS, ML-KEM, LLDP, CDP, OSPF, VLAN, S.M.A.R.T., NVMe.
- **Anything a person types or a machine reads**: CLI commands and their flags (`--destructive`, `scan --host nas-02`), paths
  (`/etc/fstab`, `/srv`), file names and extensions (`storage-setup.sh`, `.canvas`, `*.cr2`), units of size (MiB, GiB), hostnames, and
  the example values in placeholders (`100M`, `7d, 12h`).
- **Identifiers in capitals**: graph link types such as CONTAINS, MOUNTED_AT, SYMLINK_TO, REPLICATES_TO, and permission names such as
  `hosts.view`.
- **Keyboard keys and shortcuts**: Ctrl+K, `/`, `?`, `\`.

Text that comes from hosts, the server's error messages and the audit log is not part of the catalogs and stays as it is.
