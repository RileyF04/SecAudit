# SecAudit. `make audit` scans the current directory (or TARGET=...) inside the pinned image.
IMAGE  ?= secaudit:local
TARGET ?= $(CURDIR)
ARGS   ?=
DOCKER_RUN = docker run --rm --user $$(id -u):$$(id -g) -e HOME=/tmp -v "$(TARGET):/src" $(IMAGE)

.PHONY: help image audit audit-diff audit-web audit-llm baseline demo demo-redteam test lint tools clean

help:
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-14s %s\n", $$1, $$2}'

image: ## build the pinned scanner image
	docker build -t $(IMAGE) .

audit: image ## full audit of TARGET (default: this directory)
	$(DOCKER_RUN) scan /src $(ARGS)

audit-diff: image ## scan only files changed vs origin/main
	$(DOCKER_RUN) scan /src --diff-base origin/main $(ARGS)

audit-web: image ## website profile: make audit-web URL=https://example.com DOMAIN=example.com
	$(DOCKER_RUN) web /src --url $(URL) --domain $(DOMAIN) --allow $(URL)

audit-llm: ## LLM red team against redteam.url in .secaudit.yml (host network for localhost targets)
	docker run --rm --network host --user $$(id -u):$$(id -g) -e HOME=/tmp -v "$(TARGET):/src" $(IMAGE) redteam /src $(ARGS)

baseline: image ## accept current findings so CI only fails on new ones
	$(DOCKER_RUN) baseline /src $(ARGS)

tools: image ## show scanner versions and what leaves the machine
	docker run --rm $(IMAGE) tools

demo: ## scan the intentionally vulnerable demo app without Docker (uses whatever scanners are installed)
	python -m secaudit scan examples/vulnerable-ai-app --no-history --out docs/sample-report --name "vulnerable-ai-app (demo)" --gate none

demo-redteam: ## run the attack pack against the demo's mock chat server
	python examples/vulnerable-ai-app/mock_llm_server.py & sleep 1; \
	python -m secaudit redteam . --config examples/vulnerable-ai-app/.secaudit.yml --out docs/sample-report; \
	kill %1

test: ## unit tests
	python -m pytest -q

clean:
	rm -rf .secaudit-cache security/reports/*/raw
