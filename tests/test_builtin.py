from secaudit.scanners.builtin import (ClientSecrets, DependencyHygiene, Infra, MCPConfig, ModelFiles, PublishedMetadata,
                                       SupabaseFirebase, _levenshtein1)

from .conftest import ctx_for


def rules(findings):
    return {f.rule_id for f in findings}


def test_secrets_and_bundles(demo, tmp_path):
    fs = ClientSecrets().run(ctx_for(demo, tmp_path))
    r = rules(fs)
    assert {"secret.anthropic-api-key", "secret.openai-api-key", "secret.github-token", "committed-env-file",
            "client-exposed-secret-env"} <= r
    assert any(f.extra.get("bundle") for f in fs), "built bundle should be scanned"
    for f in fs:  # Rule 4: never more than 4 characters of a secret
        assert "DEMOonlyNotARealKey" not in f.message


def test_supabase_firebase(demo, tmp_path):
    r = rules(SupabaseFirebase().run(ctx_for(demo, tmp_path)))
    assert {"supabase-rls-disabled", "supabase-policy-allows-all", "supabase-policy-any-logged-in-user",
            "supabase-security-definer", "supabase-public-bucket", "firebase-rules-open"} <= r


def test_rls_enabled_in_later_migration_is_ok(tmp_path):
    (tmp_path / "m").mkdir()
    (tmp_path / "m" / "001.sql").write_text("create table public.notes (id int);\n")
    (tmp_path / "m" / "002.sql").write_text("alter table public.notes enable row level security;\n")
    assert "supabase-rls-disabled" not in rules(SupabaseFirebase().run(ctx_for(tmp_path, tmp_path)))


def test_mcp(demo, tmp_path):
    r = rules(MCPConfig().run(ctx_for(demo, tmp_path)))
    assert {"mcp-unpinned-npx", "mcp-unpinned-uvx", "mcp-inline-secret", "mcp-plaintext-remote"} <= r


def test_pinned_mcp_is_clean(tmp_path):
    (tmp_path / ".mcp.json").write_text('{"mcpServers": {"a": {"command": "npx", "args": ["-y", "@scope/server@1.2.3"]},'
                                        ' "b": {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]}}}')
    assert MCPConfig().run(ctx_for(tmp_path, tmp_path)) == []


def test_deps(demo, tmp_path):
    fs = DependencyHygiene().run(ctx_for(demo, tmp_path))
    typos = {f.package for f in fs if f.rule_id == "possible-typosquat"}
    assert {"langchain-opeani", "axois"} <= typos
    assert "missing-lockfile" in rules(fs)
    assert "requests" not in typos and "openai" not in typos


def test_levenshtein():
    assert _levenshtein1("axois", "axios")      # transposition
    assert _levenshtein1("reqests", "requests")  # deletion
    assert not _levenshtein1("flask", "fastapi")


def test_models_infra(demo, tmp_path):
    ctx = ctx_for(demo, tmp_path)
    assert rules(ModelFiles().run(ctx)) == {"pickle-model-file"}
    r = rules(Infra().run(ctx))
    assert {"docker-runs-as-root", "docker-floating-base", "docker-secret-in-layer", "exposed-ai-service"} <= r
    exposed = [f for f in Infra().run(ctx) if f.rule_id == "exposed-ai-service"]
    assert all("8000" not in f.title for f in exposed), "127.0.0.1-bound port must not be flagged"


def test_metadata(tmp_path):
    (tmp_path / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00MM\x00*GPS\x00\x00")
    (tmp_path / "cv.pdf").write_bytes(b"%PDF-1.4\n1 0 obj << /Author (jdoe-laptop) >> endobj")
    r = rules(PublishedMetadata().run(ctx_for(tmp_path, tmp_path)))
    assert r == {"image-gps-metadata", "pdf-author-metadata"}
