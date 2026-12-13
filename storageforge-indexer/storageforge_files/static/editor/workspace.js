// One live document per (host, byte path). Moving it between panes never copies
// its buffer, history or load hash. A closed document is never reused, even if
// the same path is immediately reopened while a request is in flight.
export class Workspace {
  constructor() {
    this.panes = [{ tabs: [], selected: null }];
    this.active = this.panes[0];
    this.layout = 'single';
  }

  get tabs() { return this.panes.flatMap(pane => pane.tabs); }
  get dirty() { return this.tabs.some(tab => tab.dirty || tab.saving); }
  find(host, p) { return this.tabs.find(tab => tab.host === host && tab.p === p); }

  open(host, p, name, path) {
    let tab = this.find(host, p);
    if (!tab) {
      tab = { host, p, name, path, abort: new AbortController(), dirty: false };
      this.active.tabs.push(tab);
    }
    this.select(tab);
    return tab;
  }

  select(tab) {
    const pane = this.panes.find(group => group.tabs.includes(tab));
    if (!pane) return;
    this.active = pane;
    pane.selected = tab;
  }

  detach(tab) {
    const pane = this.panes.find(group => group.tabs.includes(tab));
    const i = pane.tabs.indexOf(tab);
    pane.tabs.splice(i, 1);
    if (pane.selected === tab) pane.selected = pane.tabs[i] || pane.tabs[i - 1] || null;
  }

  arrange(layout) {
    if (layout === 'single') {
      this.active = { tabs: this.tabs, selected: this.active.selected };
      this.panes = [this.active];
    } else if (this.panes.length === 1) {
      if (this.tabs.length < 2) return;
      const tab = this.active.selected;
      this.detach(tab);
      this.active = { tabs: [tab], selected: tab };
      this.panes.push(this.active);
    }
    this.layout = layout;
  }

  close(tab, discard) {
    if (!this.tabs.includes(tab) || tab.saving || (tab.dirty && !discard(tab))) return false;
    this.detach(tab);
    tab.abort.abort();
    if (this.panes.length > 1 && this.panes.some(pane => !pane.tabs.length)) {
      this.active = this.panes.find(pane => pane.tabs.length);
      this.arrange('single');
    }
    return true;
  }
}
