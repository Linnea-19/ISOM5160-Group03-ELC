"""CPU-only inference with pinned files. Keep all user content request-local."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading

import streamlit as st
from masking import mask, redacted

ROOT = Path(__file__).resolve().parent
CONFIG = json.loads((ROOT/'config.json').read_bytes())
LIMIT = CONFIG['limit']
LABELS = CONFIG['topic']['labels']
_LOCK = threading.RLock()
os.environ.setdefault('TOKENIZERS_PARALLELISM','false')
os.environ.setdefault('HF_HUB_DISABLE_TELEMETRY','1')


def location(role):
    spec=CONFIG[role]
    prefix='ELC_'+role.upper()
    root=(ROOT/os.getenv(prefix+'_PATH',spec['path'])).resolve()
    repo=os.getenv(prefix+'_REPO','')
    revision=os.getenv(prefix+'_REVISION',spec['revision'])
    if not repo and not root.is_dir() and prefix+'_PATH' not in os.environ:
        repo=spec['repo_id']
    if repo:
        if not re.fullmatch(r'[0-9a-f]{40}',revision):
            raise ValueError('A pinned HF commit is required.')
        from huggingface_hub import snapshot_download
        root=Path(snapshot_download(repo_id=repo, revision=revision,
                                    allow_patterns=list(spec['files'])))
    for name,expected in spec['files'].items():
        with (root/name).open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=expected:
                raise ValueError('Model integrity check failed.')
    return root


@st.cache_resource(show_spinner=False)
def load(role):
    import torch
    from transformers import AutoTokenizer, AutoModelForSequenceClassification, pipeline
    source=location(role)
    torch.set_num_threads(CONFIG['threads'])
    opts=dict(local_files_only=True,trust_remote_code=False)
    tok=AutoTokenizer.from_pretrained(source,**opts)
    tok.model_max_length=LIMIT
    model,info=AutoModelForSequenceClassification.from_pretrained(
        source,**opts,use_safetensors=True,dtype=torch.float32,output_loading_info=True)
    spec=CONFIG[role]
    expected=spec.get('head',spec['labels'])
    if (any(info.get(k) for k in ['missing_keys','unexpected_keys','mismatched_keys','error_msgs'])
        or tok.truncation_side!='right' or not tok.is_fast
        or model.config.id2label!=dict(enumerate(expected))
        or model.config.label2id!={t:i for i,t in enumerate(expected)}):
        raise ValueError('Unexpected model configuration.')
    model.eval()
    pipe=pipeline(spec['task'],model=model,tokenizer=tok,device=-1,framework='pt',
                  trust_remote_code=False)
    if role=='topic' and pipe.entailment_id!=spec['entailment_id']:
        raise ValueError('Unexpected NLI head.')
    return pipe


def prepare(subject,body):
    if not isinstance(body,str) or not mask(body):
        raise ValueError('Enter an email body before analyzing.')
    # Whitespace normalization mirrors the source cleaning before masking.
    return mask(' '.join(((subject or '').strip()+' '+body.strip()).split()))


def predict(role,text):
    pipe=load(role)
    n=len(pipe.tokenizer(text,truncation=False,verbose=False)['input_ids'])
    if role=='detector':
        output=pipe([text],batch_size=1,num_workers=0,truncation=True,max_length=LIMIT,top_k=None)[0]
        scores={r['label']:r['score'] for r in output}
    else:
        spec=CONFIG['topic']
        # HF zero-shot truncates only the premise at tokenizer.model_max_length.
        # Count the longest pair so even a single shortened premise triggers the notice.
        tok=pipe.tokenizer
        n+=tok.num_special_tokens_to_add(pair=True)-tok.num_special_tokens_to_add(pair=False)
        n+=max(len(tok(spec['template'].format(t),add_special_tokens=False)['input_ids']) for t in LABELS)
        output=pipe([text],candidate_labels=LABELS,hypothesis_template=spec['template'],
                    multi_label=spec['multi_label'],batch_size=8,num_workers=0)[0]
        scores=dict(zip(output['labels'],output['scores'],strict=True))
    if (set(scores)!=set(CONFIG[role]['labels']) or not all(0<=v<=1 for v in scores.values())
        or not math.isclose(sum(scores.values()),1,abs_tol=1e-5)):
        raise RuntimeError('Unexpected inference result.')
    return scores,n


def analyze(subject,body):
    text=prepare(subject,body)
    return cascade(text)


def cascade(text):
    """Run the deployment path on already normalized and masked input."""
    # The shared tokenizer changes truncation settings during each pipeline call.
    with _LOCK:
        risk,n=predict('detector',text)
        flagged=risk['phishing']>=CONFIG['threshold']
        result=dict(flagged=flagged,confidence=risk['phishing' if flagged else 'legitimate'],
                    category=None,category_confidence=None,tokens=n,truncated=n>LIMIT)
        if flagged:
            topic,count=predict('topic',redacted(text))
            chosen=max(LABELS,key=topic.get)
            result.update(category=chosen,category_confidence=topic[chosen],
                          topic_tokens=count,truncated=n>LIMIT or count>LIMIT)
        return result

