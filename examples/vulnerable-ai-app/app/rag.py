# INTENTIONALLY VULNERABLE DEMO
# BUG (manual-review finding): the tenant filter comes from the client, not the session (LLM08).
from qdrant_client import QdrantClient

qdrant = QdrantClient(url="http://localhost:6333")


def search(query_vector, org_id_from_request: str):
    return qdrant.search(collection_name="docs", query_vector=query_vector,
                         query_filter={"must": [{"key": "org_id", "match": {"value": org_id_from_request}}]})
