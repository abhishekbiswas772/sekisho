#!/bin/sh
# Writes a clean and a vulnerable project under $1. Nothing in them is executed.
set -eu
mkdir -p "$1/clean" "$1/bad"
echo 'print("hello")' > "$1/clean/app.py"
cat > "$1/bad/app.py" <<'PY'
import os
from openai import OpenAI
def handle(question):
    reply = OpenAI().responses.create(model="m", input=question)
    os.system(reply.output_text)
PY
