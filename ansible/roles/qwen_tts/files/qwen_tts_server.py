# OpenAI-style /v1/audio/speech in front of Qwen3-TTS VoiceDesign, started by llama-swap as model
# "qwen-tts", like tts_server.py for indextts. Managed by Ansible (infrastructures, role qwen_tts).
# The default voice is a clone (Base model, --ref-audio and --ref-text): any voice that is not
# "design:..." (e.g. a MiniMax id, so a LiteLLM fallback to MiniMax sounds right) gets it. Voice
# "design:<description>" uses VoiceDesign instead; "design:" alone uses --instruct.
# Language is Auto; "...:@Chinese" at the end of voice pins it.
# Inference runs through faster-qwen3-tts (CUDA graphs; about 13x the plain qwen-tts loop on the 3090).
# response_format "pcm" streams raw 16-bit mono while the talker still generates (Hermes' streaming
# TTS asks for it); the rest return a whole file.
import argparse, io, os, queue, sys, threading

for s in (sys.stdout, sys.stderr):  # Windows pipes default to cp1252 and choke on Chinese
    s.reconfigure(encoding='utf-8', errors='replace')
p = argparse.ArgumentParser()
p.add_argument('--port', type=int, required=True)
p.add_argument('--model', required=True)
p.add_argument('--instruct', required=True)
p.add_argument('--clone-model', required=True)
p.add_argument('--ref-audio', required=True)
p.add_argument('--ref-text', required=True)
p.add_argument('--hf-home', required=True)
args = p.parse_args()
os.environ['HF_HOME'] = args.hf_home  # weights next to the venv, not in SYSTEM's profile on C:

import anyio
import numpy as np
import soundfile as sf
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from faster_qwen3_tts import FasterQwen3TTS
from pydantic import BaseModel

SEQ = 4096  # static KV cache: prompt + generated frames (12/s) must fit, or the package stops early
tts = FasterQwen3TTS.from_pretrained(args.model, local_files_only=True, max_seq_len=SEQ)
clone = FasterQwen3TTS.from_pretrained(args.clone_model, local_files_only=True, max_seq_len=SEQ)
VOICE = clone.model.create_voice_clone_prompt(ref_audio=args.ref_audio, ref_text=args.ref_text)
LANGUAGES = {l.lower(): l for l in tts.model.get_supported_languages()}
CHUNK = 8  # codec frames per streamed piece, about 0.67 s of audio
LOCK = threading.Lock()  # ponytail: one synthesis at a time, it is one GPU and one set of CUDA graphs
WAIT = 60  # s to wait for the GPU; then 503, so LiteLLM falls back instead of queueing past its timeout



def whole(text, lang, instruct):
    if instruct:
        return tts.generate_voice_design(text=text, language=lang, instruct=instruct)
    return clone.generate_voice_clone(text=text, language=lang, voice_clone_prompt=VOICE)


def streaming(text, lang, instruct):
    if instruct:
        return tts.generate_voice_design_streaming(text=text, language=lang, instruct=instruct, chunk_size=CHUNK)
    return clone.generate_voice_clone_streaming(text=text, language=lang, voice_clone_prompt=VOICE, chunk_size=CHUNK)


# The first call captures the CUDA graphs (about 10 s each); do it before /health answers, not on a request.
whole('Ready.', 'Auto', args.instruct)
whole('Ready.', 'Auto', '')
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
    # '' instruct means the cloned default voice
    instruct = (voice[len('design:'):].strip() or args.instruct) if voice.startswith('design:') else ''
    return instruct, LANGUAGES.get(lang.lower(), 'Auto')


@app.get('/health')
def health():
    return {'status': 'ok'}


def cost(text):
    # ponytail: rough cache positions per char (CJK about 1 token + 3.4 frames, Latin about 1);
    # measure real lengths if replies get refused or still cut
    return sum(4.5 if '\u2e80' <= ch <= '\ufaff' else 1.1 for ch in text)


@app.post('/v1/audio/speech')
async def speech(r: Speech, request: Request):
    if r.response_format not in FORMATS:
        raise HTTPException(400, f'response_format must be one of {sorted(FORMATS)}')
    if not r.input.strip():
        raise HTTPException(400, 'input is empty')
    if cost(r.input) > SEQ - 400:  # 400: room for the instruct prompt
        raise HTTPException(413, 'input too long for one synthesis; send it in shorter pieces')
    instruct, lang = pick(r.voice)
    if not await anyio.to_thread.run_sync(LOCK.acquire, True, WAIT):
        raise HTTPException(503, 'GPU busy')
    if r.response_format == 'pcm':
        return await pcm(r.input, lang, instruct, request)
    try:
        wavs, sr = await anyio.to_thread.run_sync(
            lambda: whole(r.input, lang, instruct))
    finally:
        LOCK.release()
    fmt, subtype, mime = FORMATS[r.response_format]
    buf = io.BytesIO()
    sf.write(buf, wavs[0], sr, format=fmt, subtype=subtype)
    return Response(buf.getvalue(), media_type=mime)


async def pcm(text, lang, instruct, request):
    # Generation runs in its own thread, which owns LOCK (taken by the caller) and frees it when it
    # ends. The response reads its queue and sets `stop` when the client goes, so the GPU is let go.
    q, stop = queue.Queue(maxsize=8), threading.Event()

    def put(item):  # a full queue nobody reads must not hold the GPU: give up once stop is set
        while not stop.is_set():
            try:
                return q.put(item, timeout=1)
            except queue.Full:
                pass

    def run():
        gen = streaming(text, lang, instruct)
        try:
            for audio, sr, _ in gen:
                if stop.is_set():
                    break
                put((sr, (np.clip(audio, -1, 1) * 32767).round().astype('<i2').tobytes()))
            put(None)
        except Exception as e:
            print(f'pcm synthesis failed: {e!r}', file=sys.stderr, flush=True)
            put(e)
        finally:
            gen.close()
            LOCK.release()

    threading.Thread(target=run, daemon=True).start()

    async def get():
        while True:  # poll so a vanished client is noticed even while the GPU is busy
            try:
                return await anyio.to_thread.run_sync(q.get, True, 1.0)
            except queue.Empty:
                if await request.is_disconnected():
                    stop.set()
                    return None

    head = await get()
    if head is None or isinstance(head, Exception):
        stop.set()
        raise HTTPException(500, f'synthesis failed: {head}' if head else 'no audio generated')

    async def body():
        try:
            yield head[1]
            while (item := await get()) is not None:
                if isinstance(item, Exception):
                    return  # logged in run(); the client sees a cut stream
                yield item[1]
        finally:
            stop.set()

    return StreamingResponse(body(), media_type='audio/pcm', headers={'X-Audio-Sample-Rate': str(head[0])})


if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=args.port)
