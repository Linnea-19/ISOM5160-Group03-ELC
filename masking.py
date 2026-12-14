"""Masking rules from the frozen data and topic review procedures."""
import re
import unicodedata

RULES = {
    "url":r"(?i)(?:https?://|www\.)\S*|\bhttps?\s+:\s*/\s*/\s*[\w-]+(?:\s*\.\s*[\w-]+)+",
    "email":r"(?i)[a-z0-9_.+%-]+\s*@\s*[\w-]+(?:\s*\.\s*[\w-]+)*",
    "ip":r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)",
    "phone":r"(?<!\w)(?:\+?\d[\s().-]*){8,15}(?!\w)",
    "number":r"\d{6,}",
    "address":r"(?i)\b\d{1,5}\s+(?:[a-z]+\s+){1,4}(?:road|street|avenue|blvd|lane|drive|rd|ave|st)\b",
    "name":r"\b(?i:dear|hello|hi|regards|sincerely|from\s*:|to\s*:|signed)\s*,?\s+[A-Z][a-z]{1,25}(?:\s+[A-Z][a-z]{1,25})?",
}
PATTERNS={k:re.compile(v) for k,v in RULES.items()}


def mask(text):
    text=unicodedata.normalize("NFKC",text)
    text=" ".join("".join(c if not unicodedata.category(c).startswith("C") else " " for c in text).split())
    for k,pattern in PATTERNS.items():
        text=pattern.sub(f" [{k.upper()}] ",text)
    return " ".join(text.split())

def redacted(text):
    # Further suppress possible historical credential values in review copies only.
    text = re.sub(r"(?i)\b(login|user id|password)\s*(?:is\s*)?[:=]\s*.{1,42}",
                  r"\1 [REDACTED]", text)
    text = re.sub(r"(?i)\buser id\s+\S+(?:\s+\S+){0,3}", "user ID [REDACTED]", text)
    return re.sub(r"(?i)\bname\s*:\s*.{1,75}", "name [REDACTED]", text)


