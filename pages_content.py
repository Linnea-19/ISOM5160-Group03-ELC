"""Static pages. Load only public-safe, hash-checked aggregate data."""
import json
import streamlit as st
from inference import ROOT

PATHS={
'mail':'M3 5h18v14H3z M3 6l9 7 9-7',
'pulse':'M2 12h5l3-8 4 16 3-8h5',
'info':'M12 11v6 M12 7v.4 M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0',
'lock':'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3',
'alert':'M12 3 1.8 21h20.4z M12 9v5 M12 17v.2',
'check':'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M7 12l3.5 3.5L17 9',
'arrow':'M3 12h17 M14 6l6 6-6 6',
'cap':'M1 9l11-5 11 5-11 5z M6 12v5q6 4 12 0v-5 M22 10v6',
}


def icon(name):
    return f'<svg class="ico" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="{PATHS[name]}"/></svg>'


def header():
    lines=''.join(f'<path d="M{30+i*12},142 Q{310+i*10},{55-i*6} 690,{116-i*11}"/>' for i in range(20))
    return f"""<header class="mast"><svg class="threads" viewBox="0 0 690 142" fill="none" stroke="#B89A62" stroke-width=".7" aria-hidden="true">{lines}</svg>
    <div class="mastinner"><svg class="brand" aria-hidden="true" viewBox="0 0 60 68" fill="none" stroke-linejoin="round" stroke-width="2.3" stroke="#DFC48C">
    <path d="M30 3Q41 10 55 12V31Q55 51 30 65Q5 51 5 31V12Q19 10 30 3Z"/>
    <path d="M16 23H44V42H16Z M16 24L30 35L44 24 M16 42L26 32 M44 42L34 32" stroke="white" stroke-width="1.8"/></svg>
    <div><h1>ELC Email Risk Analyzer</h1><p>AI-Powered Phishing Detection &amp; Risk Classification</p></div>
    <span class="academic">{icon('cap')}Academic Prototype</span></div></header>"""


def matrix(s,title):
    tags=['Legitimate','Phishing'] if len(s['order'])==2 else ['Payment','Account','Other']
    heads=''.join(f'<th>{t}</th>' for t in tags)
    cells=''.join('<tr><th>'+t+'</th>'+''.join(
        f'<td class="{"diag" if i==j else "err"}">{n}</td>' for j,n in enumerate(row))+'</tr>'
        for i,(t,row) in enumerate(zip(tags,s['confusion'])))
    return f'<div><h4>{title}</h4><table><thead><tr><th>Actual ↓ / Pred. →</th>{heads}</tr></thead><tbody>{cells}</tbody></table></div>'


def block(data,keys,labels,stats,title,caption):
    headers=''.join(f'<th>{name}</th>' for name,_ in stats)
    rows=''
    for k,text in zip(keys,labels):
        d=data[k]
        rows+='<tr><th>'+text+'</th>'+''.join(f'<td>{fn(d):.2%}</td>' for _,fn in stats)+'</tr>'
    return f"""<article><h3>{title}</h3><p>{caption}</p><div class="scrolltable"><table><tr><th>Model</th>{headers}</tr>{rows}</table></div>
    <div class="matrices">{matrix(data[keys[0]],labels[0])}{matrix(data[keys[-1]],labels[-1])}</div></article>"""


def performance(render):
    m=json.loads((ROOT/'metrics.json').read_bytes())
    d=m['detection']['tuned']
    base=m['main']['deberta']
    extra=m['supplement']['deberta']
    ca=m['cascade']
    replay=m['replay']
    x=m['synthetic']
    stats=[('Accuracy',lambda r:r['accuracy']),('Macro-F1',lambda r:r['macro_f1'])]
    binary=stats+[(label,lambda r,k=k:r[k]) for label,k in [('Recall','recall'),('Precision','precision'),('FPR','fpr')]]
    triple=stats+[(name+' recall',lambda r,i=i:r['per_class'][r['order'][i]]['recall'])
                  for i,name in enumerate(['Payment','Account','Other'])]
    top=f"""<div class="tiles"><div>Phishing recall<strong>{d['recall']:.2%}</strong>403 phishing emails</div>
    <div>False positive rate<strong>{d['fpr']:.2%}</strong>430 legitimate emails</div>
    <div>Correct detection and routing<strong>{ca['rate']:.2%}</strong>{ca['success']} of {ca['n']} reviewed risks</div></div>"""
    det=block(m['detection'],['bastion','tuned'],['Bastion baseline','Bastion FT · epoch 2'],binary,
       'Phishing detection','Phase 3 · Original held-out test · 833 emails. At a 0.50 threshold the selected detector missed seven phishing emails and flagged one legitimate email. It met both business targets.')
    main=block(m['main'],['xsmall','minilm','deberta'],['DeBERTa XSmall','MiniLM2 zero-shot','DeBERTa Base · A'],triple,
       'Risk classification','Phase 3 · Original test · 117 human-reviewed phishing emails. All three zero-shot models used configuration A on every message. DeBERTa Base was selected on validation. XSmall scored higher on test Macro-F1.')
    chain=f"""<article><h3>Detection and routing</h3><p>Phase 3 · Only emails flagged by Bastion FT reach the router.</p>
    <div class="flow outcome"><div><b>{ca['n']}</b>Phishing emails</div><div><b>{ca['missed']}</b>Missed by detector</div>
    <div><b>{ca['wrong_topic']}</b>Misrouted after detection</div><div><b>{ca['success']}</b>Correctly routed</div></div>
    <p>DeBERTa Base identified only 2 of 7 account requests and 13 of 32 payment requests. Confirm the suggested category before acting.</p>
    <p><b>Local app replay</b> · {replay['correct']} of {replay['n']} correct ({replay['correct']/replay['n']:.2%}). Applying the same extra masking to all inputs changed {replay['redaction_differences']} topic texts and {replay['n']-replay['decision_matches']} prediction. Replaying the original inputs reproduced the formal result.</p>
    <p>In a separate diagnostic on {extra['n']} legitimate messages, the same router scored {extra['accuracy']:.2%} accuracy and {extra['macro_f1']:.2%} Macro-F1. This diagnostic bypassed detection.</p></article>"""
    ext=block(m['external'],['bastion','tiny','roberta','bastion_ft'],['Bastion baseline','Tamarillo Tiny','RoBERTa 6.0','Bastion FT · epoch 2'],binary,
        'External detection check','Phase 4C-6 · AI-assisted review only · 153 redacted bodies. The 53 phishing examples came from Phishing Pot and 100 legitimate messages from CSDMC2010. Source differences and the exclusion of ambiguous cases may affect these estimates. No human adjudication or topic evaluation took place.')
    stress=f"""<article><span class="micro">Phase 4B · Synthetic stress test</span><h3>Enterprise scenarios</h3>
    <p>The final pair handled {x['correct']} of {x['total']} messages correctly ({x['correct']/x['total']:.2%}). It correctly routed {x['success']} of {x['risks']} risks ({x['success']/x['risks']:.2%}), missed {x['missed']} and misrouted {x['wrong_topic']}. It flagged {x['false_positives']} of {x['negatives']} legitimate messages.</p>
    <p>These reused simulations include artificial cues. Results cannot establish performance on live company email. The example picker contains selected demonstrations only.</p></article>"""
    render(f'<div class="reading"><div class="micro">Phase 3 · Original offline test</div>{top}{det}{main}{chain}{ext}{stress}<p>Matrix rows show reference classes. Columns show predictions. All measurements are offline.</p></div>')


def about(render):
    m=json.loads((ROOT/'metrics.json').read_bytes())
    v=m['validation']
    flow=''.join(f'<div><em>0{i}</em><b>{title}</b>{note}</div>' for i,(title,note) in enumerate([
      ('Prepare','Normalize and mask text'),('Detect','Bastion scores phishing'),('Route','DeBERTa reviews flagged mail'),('Review','An analyst decides what to do')],1))
    render(f"""<div class="reading"><article><span class="micro">Academic prototype · ISOM5160 · Group 03</span>
    <h3>Security review for reported email</h3><p>This independent course project explores how a security analyst at The Estée Lauder Companies Inc. could triage English email reported by employees. The company did not sponsor this work or provide internal data.</p>
    <p>Our offline goals are to detect at least 90% of phishing emails and flag no more than 10% of legitimate emails.</p></article>
    <article><h3>How a message is reviewed</h3><div class="flow">{flow}</div>
    <p><b>Project Bastion · fine-tuned epoch 2</b> met both targets and won the checkpoint comparison on validation Macro-F1. A phishing score of 0.50 or higher triggers routing. Lower scores return “Likely Legitimate”.</p>
    <p><b>DeBERTa Base · zero-shot A</b> had the highest validation Macro-F1 ({v['macro_f1']:.2%} on {v['n']} reviewed messages) among the nine zero-shot settings. It compares each email with “This email concerns {{}}.” using payment or money transfer, account access or identity verification, and other. It suggests one category without topic fine-tuning.</p>
    <p>Both Hugging Face pipelines run on CPU. Each input has a 256-token limit. The router reserves space for each hypothesis. Later details may be lost.</p></article>
    <div class="duo"><article><h3>Data and evidence</h3><p>The public <a href="https://huggingface.co/datasets/jhonrayo99/phishing-email-balanced-6000">Hugging Face subset</a> comes from the <a href="https://www.kaggle.com/datasets/subhajournal/phishingemails">Kaggle phishing email dataset</a>. The frozen split contains 3,886 training, 833 validation and 833 test emails.</p>
    <p>The 117 reviewed risks form a subset of the original test. The separate 153-email external check used AI-assisted labels. Synthetic stress tests and selected examples provide diagnostic evidence only.</p></article>
    <article><h3>Privacy and limitations</h3><p>Use a redacted copy of the original English message or a synthetic example. Never paste secrets. The app processes text in session memory and does not save it. Masking can miss details. Clear the form after use.</p>
    <p>Spam and phishing can overlap. Account examples are scarce. The app cannot verify senders, inspect attachments or confirm that a link is safe. Independently verify sensitive requests even when confidence is high.</p></article></div></div>""")
