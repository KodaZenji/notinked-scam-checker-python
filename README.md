# NotInked Scam Checker (Python / FastAPI)

A Python port of the AI message scam checker from [NotInked](https://github.com/kodazenji2/notinked-sprint7/tree/main), a wallet safety tool for the InkChain (Kraken L2)

Paste a suspicious message and get back a risk level (red/yellow/green), a score, reasons and a summary.

## How it works
1. Cloudflare Turnstile checks the visitor is human.
2. Upstash Redis limits each IP to 5 checks per day.
3. Links in the message are resolved to their final domain (catches short links).
4. The Groq LLM (`openai/gpt-oss-20b`) returns a JSON verdict, validated with Pydantic.

## Run it
```bash
uv sync
cp .env.example .env   # then fill in your keys
uv run --env-file .env fastapi dev main.py
```
Open http://127.0.0.1:8000/docs and try `POST /scam-check`.

Stack: Python 3.12, FastAPI, httpx (async), Pydantic, Upstash Redis, Groq API.
