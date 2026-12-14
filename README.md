# ELC Email Risk Analyzer

AI-Powered Phishing Detection & Risk Classification  
Independent academic prototype · ISOM5160 Group 03

This English-language Streamlit app helps an analyst review a reported message. Paste a redacted copy of the original email. Remove sensitive information before submission. Never include passwords or customer records. The company did not supply data or sponsor this project.

## Run locally

Use Python 3.12 from the app directory. In the original project the verified environment already has the required packages. Run the following commands in PowerShell.

```powershell
conda activate ISOM5160_GPU
python -B -m streamlit run app.py --server.address 127.0.0.1 --server.port 8517 --browser.gatherUsageStats false
```

Open [the local app](http://127.0.0.1:8517). The existing CUDA-enabled PyTorch installation runs both pipelines on CPU. Use requirements.txt only in a separate clean CPU environment. Model files are excluded from the app repository.

## Model setup

- Bastion FT epoch 2 uses the original exported files from the fine-tuned [Project Bastion](https://huggingface.co/Project-Bastion/phishing-email-classifier) model. The upstream checkpoint alone cannot replace the export.
- The router uses [DeBERTa Base](https://huggingface.co/MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli/tree/6f5cf0a2b59cabb106aca4c287eed12e357e90eb) with configuration A. Only a flagged message loads or calls this pipeline.
- Local paths resolve relative to config.json. Set ELC_DETECTOR_PATH or ELC_TOPIC_PATH to use another directory with the same verified files. On a separate checkout provide the detector bundle locally or set ELC_DETECTOR_REPO and ELC_DETECTOR_REVISION to the future export repository and its full 40-character commit. The detector has no default online repository.
- An explicit repository overrides its local path. Without a local topic bundle, the app can fetch the pinned public DeBERTa files. Any override must match the configured SHA-256 hashes. Only allowlisted files are requested. All inference runs within the app process with remote code disabled. Restart after changing settings. Store any private access token outside the repository.

## Interpretation

Bastion uses an inclusive 0.50 phishing threshold. DeBERTa compares the three English hypotheses in config.json in single-label mode. Each pipeline reads up to 256 tokens including special tokens. DeBERTa preserves the hypothesis and truncates only the email. Confidence is an individual class score. Human review is required for every action.

The performance page separates the original Phase 3 test, local replay with uniform extra masking, AI-assisted external detection check and synthetic stress test. The original six examples and one selected simulation demonstrate the interface. Their predictions are live and may be incorrect.

## Privacy

Models are cached across sessions. Submitted content stays in the active session during use. The app has no email log, history or file upload. Clear removes the form values and result. Hosting sends inputs to the app server. Masking may miss sensitive data. Links are never opened and attachments are never analyzed.
