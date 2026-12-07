"""Phase 0 helper: an automatic AI inventory (providers, LLM call sites, model ids, tools, RAG, MCP)."""
from __future__ import annotations

import re

from .context import ScanContext

PROVIDERS = [
    ("OpenAI", re.compile(r"""(from\s+openai\s+import|import\s+openai\b|from\s+["']openai["']|require\(["']openai["']\)|@ai-sdk/openai)""")),
    ("Anthropic", re.compile(r"""(import\s+anthropic\b|from\s+anthropic\s+import|@anthropic-ai/sdk|@ai-sdk/anthropic)""")),
    ("Google Gemini", re.compile(r"""(google\.generativeai|from\s+google\s+import\s+genai|@google/genai|@google/generative-ai|@ai-sdk/google)""")),
    ("Ollama / local", re.compile(r"""(import\s+ollama\b|from\s+ollama\s+import|from\s+["']ollama["']|localhost:11434)""")),
    ("LiteLLM", re.compile(r"""(import\s+litellm\b|from\s+litellm\s+import)""")),
    ("OpenRouter", re.compile(r"""openrouter\.ai""")),
    ("Groq", re.compile(r"""(from\s+groq\s+import|groq-sdk)""")),
    ("Mistral", re.compile(r"""(from\s+mistralai|@mistralai/)""")),
    ("LangChain", re.compile(r"""(from\s+langchain|@langchain/|from\s+["']langchain)""")),
    ("LlamaIndex", re.compile(r"""(from\s+llama_index|llamaindex)""")),
    ("Vercel AI SDK", re.compile(r"""from\s+["']ai["']""")),
]
CALL = re.compile(r"(\.chat\.completions\.create|\.responses\.create|\.messages\.create|\.messages\.stream|generate_content|"
                  r"\bgenerateText\(|\bstreamText\(|\bgenerateObject\(|litellm\.completion|ollama\.chat|ollama\.generate|"
                  r"\.completions\.create|\bChatOpenAI\(|\bChatAnthropic\()")
MODEL = re.compile(r"""\bmodel(?:_name|Id|_id)?\s*[=:]\s*["']([A-Za-z0-9._:/@\-]+)["']""")
TOOLS = re.compile(r"""(\btools\s*[=:]\s*\[|@tool\b|\btool\(\{|function_call|tool_choice|\.bind_tools\(|server\.tool\(|@mcp\.tool|initialize_agent\(|create_react_agent\(|AgentExecutor\(|\bTool\()""")
RAG = [("pgvector", re.compile(r"pgvector|<->|vector\(\d+\)")), ("Pinecone", re.compile(r"pinecone", re.I)),
       ("Chroma", re.compile(r"chromadb|from\s+chroma", re.I)), ("Qdrant", re.compile(r"qdrant", re.I)),
       ("Weaviate", re.compile(r"weaviate", re.I)), ("FAISS", re.compile(r"\bfaiss\b", re.I)),
       ("Supabase vector", re.compile(r"match_documents|\.rpc\(['\"]match_", re.I))]
SYSTEM = re.compile(r"""(["']role["']\s*:\s*["']system["']|\brole:\s*["']system["']|\bsystem\s*=\s*[f"'A-Za-z_]|\bsystem:\s*[`"'A-Za-z_])""")
DANGEROUS_TOOLS = re.compile(r"(PythonREPLTool|ShellTool|allow_dangerous_code|subprocess|child_process|exec\(|send_email|sendEmail|"
                             r"requests\.(get|post)|fetch\(|\.execute\(|DELETE\s+FROM|stripe\.)")
CODE = ("*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.vue", "*.svelte")


def pinned(model: str) -> str:
    if "latest" in model:
        return "floating (-latest)"
    if re.search(r"(20\d{2}-?\d{2}-?\d{2}|@\d{8}|-\d{4}$|:\d+(\.\d+)*b?$|-v\d)", model):
        return "pinned"
    return "alias (provider may update it)"


def build(ctx: ScanContext) -> dict:
    inv = {"providers": set(), "call_sites": [], "models": {}, "tool_files": [], "rag": set(), "system_prompts": [],
           "mcp_configs": [], "risky_tool_code": []}
    for rel in ctx.files(CODE, scope=False):
        if rel.startswith(("tests/", "test/")) or "/tests/" in rel:
            continue
        text = ctx.read_text(rel) or ""
        for name, rx in PROVIDERS:
            if rx.search(text):
                inv["providers"].add(name)
        has_tools = bool(TOOLS.search(text))
        if has_tools:
            inv["tool_files"].append(rel)
        for name, rx in RAG:
            if rx.search(text):
                inv["rag"].add(name)
        for i, line in enumerate(text.splitlines(), 1):
            if CALL.search(line):
                inv["call_sites"].append({"path": rel, "line": i, "call": CALL.search(line).group(0).strip("(.")})
            for m in MODEL.finditer(line):
                inv["models"].setdefault(m.group(1), {"pinned": pinned(m.group(1)), "where": f"{rel}:{i}"})
            if SYSTEM.search(line):
                inv["system_prompts"].append(f"{rel}:{i}")
            if has_tools and DANGEROUS_TOOLS.search(line):
                inv["risky_tool_code"].append(f"{rel}:{i}")
    for rel in ctx.files(("*.sql",), scope=False):
        if RAG[0][1].search(ctx.read_text(rel) or ""):
            inv["rag"].add("pgvector")
    inv["mcp_configs"] = ctx.files((".mcp.json", "mcp.json", "claude_desktop_config.json", ".cursor/mcp.json", ".vscode/mcp.json"), scope=False)
    inv["providers"] = sorted(inv["providers"])
    inv["rag"] = sorted(inv["rag"])
    return inv
