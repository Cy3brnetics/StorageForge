// The editor engine's input model, as VS Code's: typing goes into a hidden <textarea> that holds the caret's line and the selection,
// so screen readers read it and IME composition (compositionstart/update/end) works; nothing typed during a composition reaches the
// buffer until it ends, and the composition is shown in place by the view meanwhile. Keys are VS Code's defaults. handle(type, event)
// takes plain event objects, so the tests drive it in Node with no DOM; attach(textarea) wires it to a real one.

const KEYS = {
  // [ctrl, shift, alt, key] → command
  'ArrowLeft': 'left', 'ArrowRight': 'right', 'ArrowUp': 'up', 'ArrowDown': 'down', 'Home': 'home', 'End': 'end',
  'C-ArrowLeft': 'wordLeft', 'C-ArrowRight': 'wordRight', 'C-Home': 'docStart', 'C-End': 'docEnd',
};

export class InputModel {
  constructor(editor, { onCommand = () => {}, announce = () => {}, tabText = '    ' } = {}) {
    this.editor = editor; this.onCommand = onCommand; this.announce = announce; this.tabText = tabText;
    this.composing = false; this.composition = '';
    this.textarea = null;
  }

  attach(textarea) {
    this.textarea = textarea;
    for (const type of ['keydown', 'beforeinput', 'compositionstart', 'compositionupdate', 'compositionend', 'paste', 'copy', 'cut']) {
      textarea.addEventListener(type, e => this.handle(type, e));
    }
    this.editor.onChange(() => this.mirror());
    this.mirror();
  }

  mirror() {
    // the caret's line in the textarea, with the selection where it is on that line: what a screen reader reads
    if (!this.textarea || this.composing) return;
    const c = this.editor.cursors[this.editor.cursors.length - 1];
    const { line, column } = this.editor.position(c.head);
    const text = this.editor.buffer.getLine(line);
    this.textarea.value = text;
    const a = this.editor.position(c.anchor);
    const start = a.line === line ? a.column : (c.anchor < c.head ? 0 : text.length);
    this.textarea.setSelectionRange(Math.min(start, column), Math.max(start, column), c.anchor > c.head ? 'backward' : 'forward');
  }

  handle(type, e) {
    const ed = this.editor;
    switch (type) {
      case 'compositionstart': this.composing = true; this.composition = ''; this.onCommand('composition', ''); return;
      case 'compositionupdate': this.composition = e.data || ''; this.onCommand('composition', this.composition); return;
      case 'compositionend':
        this.composing = false; this.composition = '';
        if (e.data) ed.insertText(e.data);
        this.onCommand('composition', null);
        this.mirror();
        return;
      case 'beforeinput': {
        if (this.composing || e.isComposing) return;             // the composition's own input events: compositionend inserts it
        prevent(e);
        if (e.inputType === 'insertText' && e.data) ed.insertText(e.data);
        else if (e.inputType === 'insertLineBreak' || e.inputType === 'insertParagraph') ed.newline();
        else if (e.inputType === 'deleteContentBackward') ed.deleteBackward();
        else if (e.inputType === 'deleteContentForward') ed.deleteForward();
        return;
      }
      case 'paste': {
        prevent(e);
        const text = e.clipboardData && e.clipboardData.getData('text/plain');
        if (text) ed.insertText(text);
        return;
      }
      case 'copy': case 'cut': {
        prevent(e);
        const parts = ed.selections();
        const text = parts.every(p => p === '') ? '' : parts.join('\n');
        if (e.clipboardData) e.clipboardData.setData('text/plain', text);
        if (type === 'cut' && text) ed.edit(c => c.anchor !== c.head ? { from: Math.min(c.anchor, c.head), to: Math.max(c.anchor, c.head), text: '' } : null, 'delete');
        return;
      }
      case 'keydown': return this.key(e);
    }
  }

  key(e) {
    if (this.composing || e.isComposing) return;
    const ed = this.editor, ctrl = e.ctrlKey || e.metaKey, k = e.key;
    const name = (ctrl ? 'C-' : '') + k;
    const done = () => prevent(e);
    if (KEYS[name]) { ed.move(KEYS[name], e.shiftKey); return done(); }
    if (ctrl && e.altKey && (k === 'ArrowUp' || k === 'ArrowDown')) { ed.addCursorVertical(k === 'ArrowUp' ? -1 : 1); return done(); }
    if (ctrl && !e.shiftKey && k.toLowerCase() === 'z') { ed.undo(); this.announce('Undone'); return done(); }
    if (ctrl && (k.toLowerCase() === 'y' || (e.shiftKey && k.toLowerCase() === 'z'))) { ed.redo(); this.announce('Redone'); return done(); }
    if (ctrl && k.toLowerCase() === 'a') { ed.selectAll(); return done(); }
    if (ctrl && !e.shiftKey && k.toLowerCase() === 'd') { ed.addNextOccurrence(); this.announce(`${ed.cursors.length} selections`); return done(); }
    if (ctrl && e.shiftKey && k.toLowerCase() === 'l') { ed.selectAllOccurrences(); this.announce(`${ed.cursors.length} selections`); return done(); }
    if (ctrl && k.toLowerCase() === 's') { this.onCommand('save'); return done(); }
    if (ctrl && k.toLowerCase() === 'f') { this.onCommand('find'); return done(); }
    if (ctrl && k.toLowerCase() === 'h') { this.onCommand('replace'); return done(); }
    if (ctrl && k.toLowerCase() === 'g') { this.onCommand('goto'); return done(); }
    if (k === 'Escape' && ed.cursors.length > 1) { ed.setCursors([ed.cursors[ed.cursors.length - 1]]); return done(); }
    if (k === 'Tab' && !ctrl) { ed.insertText(this.tabText); return done(); }
    if (k === 'Enter' && !ctrl) { ed.newline(); return done(); }
    if (k === 'Backspace') { ed.deleteBackward(); return done(); }
    if (k === 'Delete') { ed.deleteForward(); return done(); }
  }
}

function prevent(e) { if (e && typeof e.preventDefault === 'function') e.preventDefault(); }
