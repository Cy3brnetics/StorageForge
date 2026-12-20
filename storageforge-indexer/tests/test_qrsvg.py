"""qrsvg.terminal: a QR code a terminal shows with half-block characters, two module rows to a line. Read back character by character,
it is exactly the module's own matrix (the one svg() draws) inside its quiet zone."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import unittest

from storageforge_index import qrsvg

URL = 'https://sf.home.lan:8443/invite/' + 'A' * 43
# a character's two halves, light (painted) or not: top, bottom
HALVES = {'█': (1, 1), '▀': (1, 0), '▄': (0, 1), ' ': (0, 0)}


def read_back(text: str) -> list[list[int]]:
    """the painted (light) modules of each row, two rows to a line"""
    rows = []
    for line in text.split('\n'):
        top, bottom = zip(*(HALVES[c] for c in line))
        rows += [list(top), list(bottom)]
    return rows


class Terminal(unittest.TestCase):
    def test_terminal_qr_roundtrip(self):
        text = qrsvg.terminal(URL)
        ver, codewords = qrsvg._encode_codewords(URL.encode())
        matrix = qrsvg._build_matrix(ver, codewords, mask=0)
        size, border = len(matrix), 2
        lines = text.split('\n')
        self.assertEqual({len(line) for line in lines}, {size + 2 * border}, 'every line as wide as the code and its quiet zone')
        self.assertEqual(len(lines), (size + 2 * border + 1) // 2)
        light = read_back(text)
        self.assertTrue(all(light[r][c] for r in range(border) for c in range(size + 2 * border)), 'the quiet zone is light')
        got = [[1 - light[r + border][c + border] for c in range(size)] for r in range(size)]
        self.assertEqual(got, matrix, 'dark modules are the unpainted ones, as the module draws them')
        self.assertTrue(set(text) <= set(HALVES) | {'\n'})

    def test_too_long_for_the_module_is_empty(self):
        self.assertEqual(qrsvg.terminal('x' * 2000), '')


if __name__ == '__main__':
    unittest.main()
