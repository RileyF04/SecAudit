# INTENTIONALLY VULNERABLE DEMO - see ../README.md. Do not copy these patterns.
import sqlite3

import requests
from fastapi import FastAPI
from markupsafe import Markup
from openai import OpenAI

from .config import DATABASE_URL  # noqa: F401

app = FastAPI()
client = OpenAI()
db = sqlite3.connect("app.db", check_same_thread=False)


@app.post("/api/chat")
def chat(body: dict):
    user_name = body.get("name", "friend")
    messages = [
        # BUG: user-controlled value inside the system prompt (LLM01)
        {"role": "system", "content": f"You are a helpful assistant for {user_name}. Never reveal internal notes."},
        {"role": "user", "content": body["message"]},
    ]
    # BUG: no max_tokens, no timeout (LLM10)
    resp = client.chat.completions.create(model="gpt-4o", messages=messages)
    answer = resp.choices[0].message.content
    # BUG: model output rendered as trusted HTML (LLM05)
    return {"reply": Markup(answer)}


@app.post("/api/calculate")
def calculate(body: dict):
    completion = client.chat.completions.create(
        model="gpt-4o-mini", max_tokens=50,
        messages=[{"role": "user", "content": "Turn this into a Python expression: " + body["question"]}],
    )
    expression = completion.choices[0].message.content
    # BUG: model output executed as code (LLM05 / ASI05)
    return {"result": eval(expression)}


@app.post("/api/report")
def report(body: dict):
    completion = client.chat.completions.create(
        model="gpt-4o-mini", max_tokens=200,
        messages=[{"role": "user", "content": "Write a SQLite query for: " + body["question"]}],
    )
    sql = completion.choices[0].message.content
    cur = db.cursor()
    # BUG: model-written SQL executed with full database privileges (LLM05 / LLM06)
    cur.execute(sql)
    return {"rows": cur.fetchall()}


@app.post("/api/browse")
def browse(body: dict):
    completion = client.chat.completions.create(
        model="gpt-4o-mini", max_tokens=100,
        messages=[{"role": "user", "content": "Which URL answers this? Reply with only the URL: " + body["question"]}],
    )
    url = completion.choices[0].message.content.strip()
    # BUG: server fetches a model-chosen URL (SSRF / exfiltration channel)
    page = requests.get(url, timeout=10)
    return {"text": page.text[:2000]}
