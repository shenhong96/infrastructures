# OpenAI-style /v1/audio/speech in front of Qwen3-TTS VoiceDesign, started by llama-swap as model
# "qwen-tts", like tts_server.py for indextts. Managed by Ansible (infrastructures, role qwen_tts).
# The voice is a natural-language description (instruct): --instruct by default, or per request
# voice "design:<description>". Any other voice (e.g. a MiniMax id, so a LiteLLM fallback to MiniMax
# sounds right) gets --instruct. Language is Auto; "...:@Chinese" at the end of voice pins it.
# response_format "pcm" streams raw 16-bit mono while the talker still generates (Hermes' streaming
# TTS asks for it); the rest return a whole file. The stream hooks qwen-tts 0.1.1 internals: keep the pin.
import argparse, io, os, queue, sys, threading


def stream_wav(frames, decode, up, eos, first=4, every=12, ctx=25):
    """Codec frames in arrival order -> audio pieces, decoded `first` then `every` frames at a time.
    The 12 Hz decoder is causal, so each piece is decode(up to `ctx` earlier frames + new ones) with the
    context's audio cut off, as the package's own chunked_decode does. Ends at the first EOS frame."""
    got, done = [], 0

    def piece(stop):
        lo = max(0, done - ctx)
        return decode(got[lo:stop])[(done - lo) * up:(stop - lo) * up]

    for f in frames:
        if f[0] == eos:
            break
        got.append(f)
        if len(got) - done == (first if done == 0 else every):
            yield piece(len(got))
            done = len(got)
    if len(got) > done:
        yield piece(len(got))


for s in (sys.stdout, sys.stderr):  # Windows pipes default to cp1252 and choke on Chinese
    s.reconfigure(encoding='utf-8', errors='replace')
p = argparse.ArgumentParser()
p.add_argument('--port', type=int, required=True)
p.add_argument('--model', required=True)
p.add_argument('--instruct', required=True)
p.add_argument('--hf-home', required=True)
args = p.parse_args()
os.environ['HF_HOME'] = args.hf_home  # weights next to the venv, not in SYSTEM's profile on C:

import soundfile as sf
import torch
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel
from qwen_tts import Qwen3TTSModel

tts = Qwen3TTSModel.from_pretrained(args.model, device_map='cuda:0', dtype=torch.bfloat16, attn_implementation='sdpa')
LANGUAGES = {l.lower(): l for l in tts.get_supported_languages()}
CODEC = tts.model.speech_tokenizer
RATE = CODEC.get_output_sample_rate()
UP = int(CODEC.model.decoder.total_upsample)  # samples per codec frame
assert UP == CODEC.get_decode_upsample_rate(), 'qwen-tts internals changed; stream_wav trims by UP'
EOS = tts.model.config.talker_config.codec_eos_token_id
LOCK = threading.Lock()  # ponytail: one synthesis at a time, it is one GPU; the hook relies on it
live = None  # the streaming request's frame queue, or None


class Cancelled(Exception):
    pass


def hook(module, inputs, out):
    # Each talker step returns the previous step's full frame (16 codebooks); prefill returns None.
    if live is None or out.hidden_states[1] is None:
        return
    if live.cancelled:
        raise Cancelled  # client went away: stop generating, free the GPU
    live.put(out.hidden_states[1][0])


tts.model.talker.register_forward_hook(hook)
# OpenAI response_format -> soundfile container/codec. Hermes asks opus (Telegram voice) or mp3.
FORMATS = {
    'opus': ('OGG', 'OPUS', 'audio/ogg'),
    'mp3': ('MP3', None, 'audio/mpeg'),
    'flac': ('FLAC', None, 'audio/flac'),
    'wav': ('WAV', None, 'audio/wav'),
    'pcm': None,  # streamed, see pcm()
}
app = FastAPI()


class Speech(BaseModel):
    input: str
    voice: str = ''
    model: str = ''
    speed: float = 1.0  # ponytail: ignored; Qwen paces by instruct text, add when a client needs it
    response_format: str = 'mp3'


def pick(voice):
    voice, _, lang = voice.rpartition(':@') if ':@' in voice else (voice, '', '')
    instruct = voice[len('design:'):].strip() if voice.startswith('design:') else ''
    return instruct or args.instruct, LANGUAGES.get(lang.lower(), 'Auto')


@app.get('/health')
def health():
    return {'status': 'ok'}


@app.post('/v1/audio/speech')
def speech(r: Speech):
    if r.response_format not in FORMATS:
        raise HTTPException(400, f'response_format must be one of {sorted(FORMATS)}')
    if not r.input.strip():
        raise HTTPException(400, 'input is empty')
    instruct, lang = pick(r.voice)
    if r.response_format == 'pcm':
        chunks = pcm(r.input, lang, instruct)
        try:
            head = next(chunks)  # errors before any audio become a 500, not an empty 200
        except StopIteration:
            raise HTTPException(500, 'no audio generated')
        except Exception as e:
            raise HTTPException(500, f'synthesis failed: {e}')
        return StreamingResponse(prepend(head, chunks), media_type='audio/pcm',
                                 headers={'X-Audio-Sample-Rate': str(RATE)})
    with LOCK:
        wavs, sr = tts.generate_voice_design(text=r.input, language=lang, instruct=instruct)
    fmt, subtype, mime = FORMATS[r.response_format]
    buf = io.BytesIO()
    sf.write(buf, wavs[0], sr, format=fmt, subtype=subtype)
    return Response(buf.getvalue(), media_type=mime)


def prepend(head, rest):
    yield head
    yield from rest


def pcm(text, lang, instruct):
    global live
    with LOCK:
        q = live = queue.Queue()
        q.cancelled = False
        err = []

        def run():
            try:
                tts.generate_voice_design(text=text, language=lang, instruct=instruct)
            except Exception as e:
                err.append(e)
            finally:
                q.put(None)

        def decode(frames):
            codes = torch.stack(frames, dim=-1).clamp(min=0).unsqueeze(0)  # (1, 16, T)
            with torch.inference_mode():
                wav = CODEC.model.decoder(codes)[0, 0]
            return (wav.float() * 32767).round().to(torch.int16).cpu().numpy().tobytes()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        try:
            for piece in stream_wav(iter(q.get, None), decode, UP * 2, EOS):  # *2: bytes per sample
                yield piece
            t.join()
            if err and not isinstance(err[0], Cancelled):
                raise err[0]
        finally:  # also runs when the client disconnects and the generator is closed
            q.cancelled = True
            t.join()
            live = None


if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=args.port)
