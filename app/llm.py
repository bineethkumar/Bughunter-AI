"""Optional local-only LLM reviewer. Never calls a bounty target or cloud model.

Enable with BUGHUNT_LLM_ENABLED=1 and BUGHUNT_LLM_MODEL set to an installed
local Ollama model. Any LLM output remains an unverified suggestion.
"""
from __future__ import annotations

import json
import os
from urllib.error import URLError
from urllib.request import Request, urlopen


def is_enabled() -> bool:
    return os.getenv('BUGHUNT_LLM_ENABLED') == '1' and bool(os.getenv('BUGHUNT_LLM_MODEL'))


def local_review(ob: dict) -> str:
    if not is_enabled():
        return ''
    # Explicitly no URLs, secrets, raw cookies or source text in this request.
    safe = {
        'category': ob['kind'][:100],
        'title': ob['title'][:160],
        'description': ob['details'][:450],
        'evidence_summary': ob['evidence'][:350],
        'suggested_severity': ob['severity'],
    }
    prompt = (
        'You are an evidence-bound defensive code-review assistant. '
        'Review ONLY the supplied offline security signal. Never claim a vulnerability is confirmed. '
        'Do not invent steps, targets, technical proof, or impact. Do not propose attack payloads or network tests. '
        'In at most 90 words, state (1) what is known, (2) likely false-positive conditions, '
        '(3) safe review questions. Do not change the suggested severity without evidence.\n\n'
        + json.dumps(safe, ensure_ascii=True)
    )
    data = json.dumps({'model': os.environ['BUGHUNT_LLM_MODEL'],
                       'prompt': prompt, 'stream': False,
                       'options': {'temperature': 0.1, 'num_predict': 170}}).encode()
    request = Request('http://127.0.0.1:11434/api/generate', data=data,
                      headers={'Content-Type':'application/json'}, method='POST')
    try:
        with urlopen(request, timeout=12) as response:
            content = json.load(response)
        return str(content.get('response', ''))[:1100].strip()
    except (URLError, TimeoutError, OSError, ValueError):
        return 'Local model unavailable; no AI narrative generated. Deterministic findings remain unchanged.'
