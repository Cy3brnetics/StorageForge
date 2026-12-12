"""YAML and JSON that another machine printed, read at a cost bounded by what it printed.

A host's scan carries documents its tools print (a compose file, a netplan file, an Incus device list, nft's ruleset, cscli's
decisions), and the controller keeps what it reads of them. Two things let a small document cost far more than reading it:

- An alias. yaml.safe_load keeps an alias as one shared object, so loading is cheap, but anything that later walks the result as a
  tree expands every alias: str(), json.dumps when the reading is saved, a scrub. Ten aliases of ten aliases, nine levels deep, is
  about 600 bytes and a billion values: minutes of work and tens of GB. A merge key (<<) copies the keys it merges while the document
  is built, so nested merges cost the same before anything walks it. load_yaml counts the document's values as if every alias and
  merge were expanded, before anything is built from it: each shared part is counted once and its count reused, so counting costs no
  more than the document as written, and one past MAX_NODES is refused. Aliases and merge keys stay allowed: compose files use them.
- Depth. Python's JSON reader takes tens of thousands of nested brackets and PyYAML's raises RecursionError at a few hundred, and
  whatever then walks a deep document by recursion raises it later. Both loaders refuse a document nested deeper than MAX_DEPTH.

A refused document raises Refused, a ValueError, which every reader of a host's YAML or JSON treats as could not be read: it costs only
its own section. Neither loader returns NaN or an infinity (JSON's NaN and Infinity, YAML's .nan and .inf, a float too large for a
double): each is None, a number field's unknown, since an answer that holds NaN is JSON no browser parses. A YAML timestamp stays the
text it was written as, and the YAML-only types (!!binary, !!set, !!omap, !!pairs) are refused, so a document holds only what JSON can.
Whether a number is within its field's bound is the reader's to say (digits.number). A leaf module: it imports nothing of
StorageForge's.
"""
from __future__ import annotations

import json
import math

# Far above any real document a host's tools print: a large compose file or netplan configuration holds a few thousand values, and a
# Pomerium or Teleport configuration with hundreds of routes some tens of thousands. A billion-laughs document passes it at its fifth
# or sixth level of aliases, long before it costs anything. JSON has no aliases: its size is its text's, so only its depth is bounded.
MAX_NODES = 100_000
# The deepest real documents nest about a dozen levels (nft's set of ranges inside a match inside a rule); readers that recurse stay
# far from Python's recursion limit of 1000 at this depth, wherever in a request they run.
MAX_DEPTH = 100
# what an agent's pushed reading may hold (bounded()): an int within digits.SIZE's eighteen digits, a float within digits.DECIMAL's
# twelve before the point
INT_BOUND, FLOAT_BOUND = 10 ** 18, 1e12


class Refused(ValueError):
    """A document past MAX_NODES or MAX_DEPTH, one that holds itself, or one with a type JSON has none of."""


TOO_DEEP = f'it nests deeper than {MAX_DEPTH} levels, and the controller reads no deeper document from another machine'


def load_yaml(text: str):
    """text as yaml.safe_load reads it, within the bounds. yaml.YAMLError for what is not YAML, Refused (a ValueError) for a document
    past the bounds or a value that cannot be read (an int past int()'s 4300 digits)."""
    loader = _loader()(text)
    try:
        try:
            node = loader.get_single_node()
            if node is None:
                return None
            _measure(node, _node_parts, MAX_NODES)
            return loader.construct_document(node)
        except RecursionError:
            raise Refused(TOO_DEEP) from None
        except Refused:
            raise
        except ValueError as exc:
            raise Refused(f'a value in it cannot be read: {str(exc)[:120]}') from None
    finally:
        loader.dispose()


def load_json(text: str):
    """text as json.loads reads it, with NaN, Infinity and a float past a double read as None. ValueError for what is not JSON, and
    Refused (a ValueError) for a document past MAX_DEPTH."""
    try:
        doc = json.loads(text, parse_constant=_none, parse_float=_float)
    except RecursionError:
        raise Refused(TOO_DEEP) from None
    _measure(doc, _parts, None)
    return doc


def bounded(doc):
    """A document another machine sent whose fields are not known here (an agent's pushed reading), with every number in it bounded:
    an int that is not a bool within digits.SIZE's eighteen digits and a float within digits.DECIMAL's twelve stay, and any other
    number (NaN, an infinity, 1e306, 41 digits) is None. Refused past MAX_DEPTH."""
    _measure(doc, _parts, None)
    return _bound(doc)


def _bound(v):
    if isinstance(v, dict):
        return {k: _bound(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_bound(x) for x in v]
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return v
    if isinstance(v, int):
        return v if -INT_BOUND < v < INT_BOUND else None
    return v if -FLOAT_BOUND < v < FLOAT_BOUND else None        # NaN is neither


def _none(_constant):
    return None


def _float(text: str):
    f = float(text)
    return f if math.isfinite(f) else None


def _parts(v):
    """The parts of a loaded document's value, or None for a value that has none. Keys are text and need no count."""
    if isinstance(v, dict):
        return list(v.values())
    return v if isinstance(v, list) else None


def _node_parts(node):
    """The parts of a YAML node as composed, before anything is built: a mapping's keys and values (a merge key's among them, which
    counts each merged mapping where it is merged), a sequence's items; None for a scalar."""
    if node.id == 'mapping':
        return [part for pair in node.value for part in pair]
    return node.value if node.id == 'sequence' else None


def _measure(root, parts, max_nodes: int | None) -> None:
    """Refused when root, with each shared part counted wherever it appears, holds more than max_nodes values, nests deeper than
    MAX_DEPTH, or holds itself. Each part is visited once and its size and depth kept for every other place it appears: no recursion,
    and no more work than the document as written. A size is checked as soon as it is known, so no count grows past the bound."""
    if parts(root) is None:
        return
    known: dict[int, tuple[int, int]] = {}      # id -> (values, depth); the document keeps every part alive, so an id stays its own
    open_: set[int] = set()                     # the parts on the path from the root to where the walk is
    stack = [(root, False)]
    while stack:
        part, leaving = stack.pop()
        key = id(part)
        if leaving:
            open_.discard(key)
            size, depth = 1, 1
            for p in parts(part):
                s, d = known.get(id(p), (1, 0))       # a scalar is one value and adds no depth
                size, depth = size + s, max(depth, d + 1)
            if max_nodes is not None and size > max_nodes:
                raise Refused(f'it holds more than {max_nodes} values once its aliases are expanded, more than any configuration a '
                              'host prints, so the controller leaves it out')
            if depth > MAX_DEPTH:
                raise Refused(TOO_DEEP)
            known[key] = (size, depth)
        elif key in open_:
            raise Refused('it holds itself (an alias inside its own anchor), so it has no end')
        elif key not in known:
            open_.add(key)
            stack.append((part, True))
            stack.extend((p, False) for p in parts(part) if parts(p) is not None and id(p) not in known)


_LOADER = None


def _loader():
    """SafeLoader, with timestamps kept as their text, non-finite floats as None and the YAML-only types refused. Made on first use:
    the modules that read only JSON never import yaml."""
    global _LOADER
    if _LOADER is None:
        import yaml

        class HostLoader(yaml.SafeLoader):
            def construct_yaml_float(self, node):
                f = super().construct_yaml_float(node)
                return f if math.isfinite(f) else None

            def refuse(self, node):
                raise yaml.constructor.ConstructorError(None, None, f'{node.tag} is not a type JSON has: the controller reads a host\'s '
                                                        'YAML as text, numbers, true and false, lists and mappings', node.start_mark)

        HostLoader.add_constructor('tag:yaml.org,2002:float', HostLoader.construct_yaml_float)
        HostLoader.add_constructor('tag:yaml.org,2002:timestamp', yaml.SafeLoader.construct_yaml_str)
        for tag in ('binary', 'set', 'omap', 'pairs'):
            HostLoader.add_constructor(f'tag:yaml.org,2002:{tag}', HostLoader.refuse)
        _LOADER = HostLoader
    return _LOADER
