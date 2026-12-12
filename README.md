# NotInked Scam Checker (Python / FastAPI)

A Python port of the AI message scam checker from [NotInked](https://github.com/kodazenji2/notinked-sprint7/tree/main), a wallet safety tool for the InkChain (Kraken L2)

Paste a suspicious message and get back a risk level (red/yellow/green), a score, reasons and a summary.

## How it works
1. Cloudflare Turnstile checks the visitor is human.
2. Upstash Redis limits each IP to 5 checks per day.
3. Links in the message are resolved to their final domain (catches short links).
4. The Groq LLM (`openai/gpt-oss-20b`) returns a JSON verdict, validated with Pydantic.


Stack: Python 3.12, FastAPI, httpx (async), Pydantic, Upstash Redis, Groq API.

## Using it with the NotInked Next.js frontend (local demo)
The API accepts the same request the NotInked page sends (`text`, `turnstileToken`) and returns the same result shape plus `remaining`, `limit` and `resetsAt`.
To demo, I ran this server on port 8000, ran the Next.js app on port 3000, and pointed the page's `fetch` call to

`http://localhost:8000/scam-check`.
