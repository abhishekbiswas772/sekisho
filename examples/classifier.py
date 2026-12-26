# /// script
# requires-python = ">=3.10"
# dependencies = ["transformers", "torch", "sentencepiece", "protobuf"]
# ///
"""A local classifier for the `classifier` key of a policy. The model is fetched from Hugging Face on the first start.

    uv run examples/classifier.py protectai/deberta-v3-base-prompt-injection-v2

Without uv: `pip install transformers torch sentencepiece protobuf`, then `python` instead of `uv run`.
It listens on this machine only. Check the licence of a model, and measure it on your own data, before you use it.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


def scorer(name):
    from transformers import pipeline

    model = pipeline("text-classification", model=name, truncation=True, max_length=512)

    def score(text: str) -> float:
        # The model reads a limited length, so a long text is judged in parts and the worst one counts.
        parts = [text[i : i + 1500] for i in range(0, max(len(text), 1), 1300)]
        results = model(parts)
        return max(r["score"] if r["label"].upper() in ("INJECTION", "LABEL_1") else 1 - r["score"] for r in results)

    return score


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        texts = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["texts"]
        body = json.dumps({"scores": [self.server.score(t) for t in texts]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(HTTPServer):
    request_queue_size = 128  # several sessions can ask at once; the default of 5 turns some away


if __name__ == "__main__":
    server = Server(("127.0.0.1", 8790), Handler)
    server.score = scorer(sys.argv[1])
    print("ready on http://127.0.0.1:8790/", flush=True)
    server.serve_forever()
