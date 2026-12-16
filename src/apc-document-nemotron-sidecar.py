#!/usr/bin/env python3
# The Nemotron complement lane's sidecar (Phase C). One process, kept warm across pages — a GPU model
# cannot be reloaded per page — speaking JSON lines with its host (src/apc-document-nemotron-host.mjs):
#   stdout: {"type": "ready"} once the model is loaded, then {"type": "result", "id": N, "ok": true,
#            "result": {classes, bboxes, texts_md, texts_html, width, height, wallMs, n_blocks}} per page
#            — the SAME shape as the stored sidecar outputs the stub seams serve — or
#            {"type": "result", "id": N, "ok": false, "error": "...", "reason": "<closed-list reason>"}.
#   stdin:  {"type": "page", "id": N, "image": "<path to the page's picture>"}.
# Everything else (diagnostics included) goes to stderr; stdout is protocol only. The host confines
# this process (its own cgroup scope with MEM and no swap, a new user and network namespace), kills it
# at the page deadline, and it ends by itself once no page has come within APC_NEMOTRON_IDLE_MS — the
# GPU is released then. The weights are the component's own pinned ones (nothing is ever fetched
# here: HF_HUB_OFFLINE and TRANSFORMERS_OFFLINE are set by the host, local_files_only below too).
# The inference core mirrors the model card's Transformers path (run_transformers_inference.py
# protocol): the default prompt, one generation per page, and the card's postprocessing with
# table_format=markdown AND a second pass with table_format=HTML (one raw output yields both).
import json
import os
import select
import sys
import time

import torch
from PIL import Image
from transformers import AutoModel, AutoProcessor, AutoTokenizer, GenerationConfig

WEIGHTS = os.environ.get('APC_NEMOTRON_WEIGHTS')
IDLE_S = max(0.05, float(os.environ.get('APC_NEMOTRON_IDLE_MS', '120000')) / 1000.0)
DEVICE = 'cuda:0'
PROMPT = '</s><s><predict_bbox><predict_classes><output_markdown><predict_no_text_in_pic>'

if not WEIGHTS:
    print('the host did not name the component\'s weights dir (APC_NEMOTRON_WEIGHTS)', file=sys.stderr, flush=True)
    sys.exit(1)

# (round 4, must-fix 1c: the pinned modules are loaded by EXPLICIT FILE PATH — weights/ never joins
# sys.path, so no module beside the pinned bytes can be imported ahead of the venv's own (a stray
# weights/bs4.py cannot shadow the bs4 the pinned latex2html imports). latex2html is loaded FIRST and
# pre-registered in sys.modules, so the PINNED postprocessing.py's own `from latex2html import ...`
# resolves to this module — the pinned file cannot be edited to import any other way.)
import importlib.util  # noqa: E402


def _pinned_module(name, filename):
    where = os.path.join(WEIGHTS, filename)
    spec = importlib.util.spec_from_file_location(name, where)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_latex2html = _pinned_module('latex2html', 'latex2html.py')  # noqa: E402,F841
_postprocessing = _pinned_module('postprocessing', 'postprocessing.py')
extract_classes_bboxes = _postprocessing.extract_classes_bboxes  # noqa: E402
transform_bbox_to_original = _postprocessing.transform_bbox_to_original  # noqa: E402
postprocess_text = _postprocessing.postprocess_text  # noqa: E402


def say(row):
    print(json.dumps(row, ensure_ascii=False), flush=True)


def fail(what):
    print(what, file=sys.stderr, flush=True)


# ---- the model, loaded once, then one line to say it is ready (the host sends no page before that) ----
t0 = time.perf_counter()
model = AutoModel.from_pretrained(WEIGHTS, trust_remote_code=True, torch_dtype=torch.bfloat16, local_files_only=True).to(DEVICE).eval()
tokenizer = AutoTokenizer.from_pretrained(WEIGHTS, trust_remote_code=True, local_files_only=True)
processor = AutoProcessor.from_pretrained(WEIGHTS, trust_remote_code=True, local_files_only=True)
generation_config = GenerationConfig.from_pretrained(WEIGHTS, trust_remote_code=True, local_files_only=True)
generation_config.max_new_tokens = 9000
generation_config.do_sample = False
generation_config.num_beams = 1
generation_config.repetition_penalty = 1.1
fail(f'model loaded in {time.perf_counter() - t0:.1f}s; free {torch.cuda.mem_get_info()[0] / 2**30:.2f} GiB')
say({'type': 'ready'})


def run_page(image_path, page_id):
    image = Image.open(image_path).convert('RGB')
    inputs = processor(images=[image], text=PROMPT, return_tensors='pt', add_special_tokens=False).to(DEVICE)
    torch.cuda.synchronize()
    t1 = time.perf_counter()
    with torch.inference_mode():
        output_ids = model.generate(**inputs, generation_config=generation_config)
    torch.cuda.synchronize()
    wall_ms = round((time.perf_counter() - t1) * 1000)
    raw = processor.batch_decode(output_ids, skip_special_tokens=True)[0]
    classes, bboxes, texts = extract_classes_bboxes(raw)
    boxes = [transform_bbox_to_original(bbox, image.width, image.height) for bbox in bboxes]
    texts_md = [postprocess_text(t, cls=c, table_format='markdown', text_format='markdown', blank_text_in_figures=False)
                for t, c in zip(texts, classes)]
    texts_html = [postprocess_text(t, cls=c, table_format='HTML', text_format='markdown', blank_text_in_figures=False)
                  for t, c in zip(texts, classes)]
    say({'type': 'result', 'id': page_id, 'ok': True, 'result': {
        'classes': classes, 'bboxes': boxes, 'texts_md': texts_md, 'texts_html': texts_html,
        'width': image.width, 'height': image.height, 'wallMs': wall_ms, 'n_blocks': len(classes)}})


def on_line(line):
    try:
        ask = json.loads(line)
    except ValueError:
        return  # not a line of ours; the host's protocol is JSON only
    if ask.get('type') != 'page':
        return
    page_id = ask.get('id')
    try:
        run_page(ask['image'], page_id)
    except torch.cuda.OutOfMemoryError as error:
        say({'type': 'result', 'id': page_id, 'ok': False, 'error': f'CUDA out of memory: {error}', 'reason': 'no_memory'})
    except Exception as error:  # noqa: BLE001 — the page's own failure is said, the sidecar stands
        fail(f'page {page_id} failed: {type(error).__name__}: {error}')
        say({'type': 'result', 'id': page_id, 'ok': False, 'error': f'{type(error).__name__}: {error}', 'reason': 'decode'})


# ---- the pages, one line at a time; no page within the idle expiry ends this process (the GPU is
# released; the host's own timer is the same release from its side, and a closed stdin ends it too) ----
buf = b''
last = time.monotonic()
while True:
    remain = IDLE_S - (time.monotonic() - last)
    if remain <= 0:
        fail(f'no page within {IDLE_S * 1000:.0f} ms; ending (the GPU is released)')
        sys.exit(0)
    ready, _, _ = select.select([0], [], [], min(remain, 0.25))
    if not ready:
        continue
    chunk = os.read(0, 65536)
    if not chunk:
        sys.exit(0)  # the host closed our channel
    buf += chunk
    while True:
        at = buf.find(b'\n')
        if at < 0:
            break
        line, buf = buf[:at], buf[at + 1:]
        if line.strip():
            on_line(line)
            last = time.monotonic()
