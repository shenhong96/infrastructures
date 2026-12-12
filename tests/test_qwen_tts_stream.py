"""stream_wav in the qwen_tts server: streamed pieces must join to the same audio as one whole decode."""
import ast
import pathlib
import unittest

SRC = pathlib.Path(__file__).parent.parent / 'ansible/roles/qwen_tts/files/qwen_tts_server.py'
ns = {}
# The server loads the model at import, so take only the pure function out of its source.
fn = next(n for n in ast.parse(SRC.read_text()).body if getattr(n, 'name', '') == 'stream_wav')
exec(compile(ast.Module([fn], []), str(SRC), 'exec'), ns)
stream_wav = ns['stream_wav']

UP, EOS, CTX = 3, -9, 25


def decode(frames):
    # Causal fake: a frame's samples depend on it and up to 2 frames before it in the window.
    out = []
    for i, f in enumerate(frames):
        v = f[0] * 100 + sum(g[0] for g in frames[max(0, i - 2):i])
        out += [v, v + 1, v + 2]
    return out


class StreamWav(unittest.TestCase):
    def test_pieces_join_to_whole_decode(self):
        for n in (1, 3, 4, 5, 16, 17, 40, 100):
            frames = [[i + 1] for i in range(n)]
            pieces = list(stream_wav(iter(frames), decode, UP, EOS, ctx=CTX))
            self.assertEqual(sum(pieces, []), decode(frames), n)
            self.assertEqual(len(pieces[0]), min(n, 4) * UP)

    def test_stops_at_eos(self):
        frames = [[1], [2], [EOS], [7]]
        self.assertEqual(sum(stream_wav(iter(frames), decode, UP, EOS), []), decode(frames[:2]))

    def test_nothing_before_eos(self):
        self.assertEqual(list(stream_wav(iter([[EOS]]), decode, UP, EOS)), [])


if __name__ == '__main__':
    unittest.main()
