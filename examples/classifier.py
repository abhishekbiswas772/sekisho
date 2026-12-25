"""A local classifier for the `classifier` key of a policy. Needs `pip install transformers torch`; the model is fetched on the first start.

    python examples/classifier.py protectai/deberta-v3-base-prompt-injection-v2

It listens on this machine only. Check the licence of a model, and measure it on your own data, before you use it.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

from transformers import pipeline

model = pipeline("text-classification", model=sys.argv[1], truncation=True, max_length=512)


def score(text: str) -> float:
    # The model reads a limited length, so a long text is judged in parts and the worst one counts.
    parts = [text[i : i + 1500] for i in range(0, len(text), 1300)]
    results = model(parts)
    return max(r["score"] if r["label"].upper() in ("INJECTION", "LABEL_1") else 1 - r["score"] for r in results)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        texts = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["texts"]
        body = json.dumps({"scores": [score(t) for t in texts]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("127.0.0.1", 8790), Handler).serve_forever()
