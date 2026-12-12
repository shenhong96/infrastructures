# OpenAI-style /v1/audio/speech in front of Qwen3-TTS VoiceDesign, started by llama-swap as model
# "qwen-tts", like tts_server.py for indextts. Managed by Ansible (infrastructures, role qwen_tts).
# The voice is a natural-language description (instruct): --instruct by default, or per request
# voice "design:<description>". Any other voice (e.g. a MiniMax id, so a LiteLLM fallback to MiniMax
# sounds right) gets --instruct. Language is Auto; "...:@Chinese" at the end of voice pins it.
# Inference runs through faster-qwen3-tts (CUDA graphs; about 13x the plain qwen-tts loop on the 3090).
# response_format "pcm" streams raw 16-bit mono while the talker still generates (Hermes' streaming
# TTS asks for it); the rest return a whole file.
import argparse, io, os, sys, threading

for s in (sys.stdout, sys.stderr):  # Windows pipes default to cp1252 and choke on Chinese
    s.reconfigure(encoding='utf-8', errors='replace')
p = argparse.ArgumentParser()
p.add_argument('--port', type=int, required=True)
p.add_argument('--model', required=True)
p.add_argument('--instruct', required=True)
p.add_argument('--hf-home', required=True)
args = p.parse_args()
os.environ['HF_HOME'] = args.hf_home  # weights next to the venv, not in SYSTEM's profile on C:

import numpy as np
import soundfile as sf
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import Response, StreamingResponse
from faster_qwen3_tts import FasterQwen3TTS
from pydantic import BaseModel

tts = FasterQwen3TTS.from_pretrained(args.model, local_files_only=True)
LANGUAGES = {l.lower(): l for l in tts.model.get_supported_languages()}
CHUNK = 8  # codec frames per streamed piece, about 0.67 s of audio
LOCK = threading.Lock()  # ponytail: one synthesis at a time, it is one GPU and one set of CUDA graphs
# The first call captures the CUDA graphs (about 10 s); do it before /health answers, not on a request.
tts.generate_voice_design(text='Ready.', instruct=args.instruct, language='Auto')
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
            sr, head = next(chunks)  # errors before any audio become a 500, not an empty 200
        except StopIteration:
            raise HTTPException(500, 'no audio generated')
        except Exception as e:
            raise HTTPException(500, f'synthesis failed: {e}')
        return StreamingResponse(prepend(head, (b for _, b in chunks)), media_type='audio/pcm',
                                 headers={'X-Audio-Sample-Rate': str(sr)})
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
    # A client disconnect closes this generator, which closes the package's: generation stops there.
    with LOCK:
        for audio, sr, _ in tts.generate_voice_design_streaming(
                text=text, language=lang, instruct=instruct, chunk_size=CHUNK):
            yield sr, (np.clip(audio, -1, 1) * 32767).round().astype('<i2').tobytes()


if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=args.port)
