"""ELC Email Risk Analyzer. Only static markup and validated outputs reach st.html."""
from html import escape
import json
import re
from base64 import b64encode
import streamlit as st
from inference import analyze, ROOT, LABELS, LIMIT, prepare
from pages_content import performance, about, icon, header

st.set_page_config(page_title="ELC Email Risk Analyzer",page_icon="🛡️",layout="wide",
                   initial_sidebar_state="collapsed")
st.html(ROOT/'style.css')


def render(markup,**options):
    # Only our bundled illustrations are converted. User text never enters this function.
    def embed(m):
        svg=m.group()
        css=re.search(r'class="([^"]+)"',svg)
        color='#9D793B' if 'class="ico"' in svg else '#071B36'
        if 'xmlns=' not in svg:
            svg=svg.replace('<svg ','<svg xmlns="http://www.w3.org/2000/svg" ',1)
        data=b64encode(svg.replace('currentColor',color).encode()).decode('ascii')
        return f'<img alt="" class="{css[1] if css else "art"}" src="data:image/svg+xml;base64,{data}">'
    st.html(re.sub(r'<svg\b.*?</svg>',embed,markup,flags=re.S),**options)

EXAMPLES=json.loads((ROOT/'examples.json').read_bytes())
ACTIONS={
    LABELS[0]:"Pause the payment. Call the supplier using a verified number on file and ask Finance to confirm any change to bank details.",
    LABELS[1]:"Do not sign in through this message or share a code. Open the official company portal directly and contact IT Security.",
    LABELS[2]:"Avoid links and attachments. Report the message to IT Security. Verify any request for money or credentials through a trusted channel.",
    None:"Check the sender and context before acting. Independently verify unexpected requests for payment or account access."
}


def reset_result():
    st.session_state.pop('assessment',None)
    st.session_state.pop('notice',None)


def fill(index=None):
    reset_result()
    subject,body=EXAMPLES[index][1:] if index is not None else ('','')
    st.session_state.subject=subject
    st.session_state.body=body
    st.session_state.examples=False


def percent(p):
    return '&gt;99.9%' if p>.999 else f'{p:.1%}'


def result_view(out):
    if out is None:
        render(f"""<div class="waiting">{(ROOT/'envelope.svg').read_text(encoding='utf8')}
        <h3>Ready for analysis</h3>
        <p>Enter an email or load an example, then select <b>Analyze</b> to see the results.</p></div>""")
    else:
        cat=out['category']
        state='flagged' if out['flagged'] else 'legit'
        label='Phishing' if out['flagged'] else 'Likely Legitimate'
        mark='alert' if out['flagged'] else 'check'
        category=escape(cat.capitalize()) if cat else 'Not assessed'
        cscore=percent(out['category_confidence']) if cat else 'Not applicable'
        render(f"""<div class="assessment {state}" role="status">
        <div class="scorebox"><div class="micro">Classification</div>
        <div class="verdict">{icon(mark)}{label}</div>
        <div class="spread"><span>Model Confidence</span><strong>{percent(out['confidence'])}</strong></div>
        <div class="meter"><i style="width:{out['confidence']*100:.3f}%"></i></div></div>
        <section><div class="micro">Suggested Risk Category</div>
        <div class="category">{category}</div>
        <div class="spread"><span>Category Confidence</span><strong>{cscore}</strong></div></section>
        <div class="action"><b>{icon('arrow')} Recommended Action</b><p>{ACTIONS[cat]}</p></div>
        </div>""")
        if out['truncated']:
            st.warning(f"Input truncated at the {LIMIT}-token limit. Later content may have been omitted.")
    render(f'<div class="note">{icon("info")}<span>Human review required. Confidence reflects the model’s score for this email, not its accuracy.</span></div>')


def analysis():
    a,b=st.columns([1.18,1],gap='medium')
    with a,st.container(key='compose',border=True):
        with st.container(horizontal=True,vertical_alignment='center',horizontal_alignment='distribute',key='inputhead'):
            render(f'<div class="cardhead">{icon("mail")} Email input</div>',width='content')
            with st.popover('Load Example',key='examples',on_change='rerun',icon=':material/library_books:'):
                st.caption('Selected synthetic examples for demonstration only. Predictions may be wrong.')
                for i,(name,_,__) in enumerate(EXAMPLES):
                    st.button(name,key='sample'+str(i),on_click=fill,args=(i,),width='stretch')
        render('<p class="inputguide">Paste the original English email you received. Leave out any incident report or summary.</p>')
        subject=st.text_input('Subject  :gray[(optional)]',placeholder='Enter the email subject',key='subject',
                              autocomplete='off',on_change=reset_result)
        body=st.text_area('Email Body  :red[*]',height=184,key='body',placeholder='Paste the redacted message here…',
                          on_change=reset_result)
        with st.container(horizontal=True,vertical_alignment='center',key='buttons'):
            run=st.button('Analyze',key='analyze',type='primary',icon=':material/search:',width='stretch')
            st.button('Clear',key='clear',icon=':material/restart_alt:',on_click=fill)
        render(f'<div class="privacy">{icon("lock")}<span>Remove personal details and secrets first. The app does not save email content.</span></div>')
        if run:
            reset_result()
            if not isinstance(body,str) or not body.strip():
                st.session_state.notice='Enter an email body before analyzing.'
            else:
                try:
                    prepare(subject,body)
                except ValueError:
                    st.session_state.notice='Enter an email body before analyzing.'
                else:
                    with st.spinner('Analyzing on CPU. The first request may take a moment…'):
                        try:
                            st.session_state.assessment=analyze(subject,body)
                        except Exception:
                            st.session_state.notice='Analysis unavailable. Check the model files and configuration, then try again.'
        if st.session_state.get('notice'):
            st.error(st.session_state.notice)
    with b,st.container(key='results',border=True):
        render(f'<div class="cardhead">{icon("pulse")} Analysis results</div>')
        result_view(st.session_state.get('assessment'))


render(header())
one,two,three=st.tabs([':material/mail: Email Analysis',':material/monitoring: Model Performance',
                      ':material/info: About & Methodology'],key='navigation')
with one:
    analysis()
with two:
    performance(render)
with three:
    about(render)
render('<div class="bottom"><span>ISOM5160 &nbsp; / &nbsp; Group 03</span><span>Independent academic prototype &nbsp; · &nbsp; English only</span></div>')

