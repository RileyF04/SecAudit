# syntax=docker/dockerfile:1.7
# SecAudit: every scanner pinned in one image, so `make audit` behaves the same on any machine and in CI.
# Versions live in versions.env; bump them there (Dependabot watches the base images below).

ARG PYTHON_IMAGE=python:3.12-slim
ARG GO_IMAGE=golang:1.27

# ---- Go-based scanners, built from source at exact tags. The Go checksum database (sum.golang.org)
# ---- verifies every module, so a tampered release cannot slip in.
FROM ${GO_IMAGE} AS gotools
ARG GITLEAKS_VERSION=v8.30.1
ARG OSV_SCANNER_VERSION=v2.7.1
ARG TRIVY_VERSION=v0.77.0
ENV CGO_ENABLED=0 GOBIN=/out GOFLAGS=-trimpath
# One layer per tool (better caching), each retried: trivy pulls hundreds of modules and a single
# dropped proxy stream should not fail the whole image build.
RUN for i in 1 2 3; do go install -ldflags "-s -w -X=github.com/zricethezav/gitleaks/v8/version.Version=${GITLEAKS_VERSION}" \
      github.com/zricethezav/gitleaks/v8@${GITLEAKS_VERSION} && break || { [ $i = 3 ] && exit 1; sleep 10; }; done
RUN for i in 1 2 3; do go install github.com/google/osv-scanner/v2/cmd/osv-scanner@${OSV_SCANNER_VERSION} \
      && break || { [ $i = 3 ] && exit 1; sleep 10; }; done
RUN for i in 1 2 3; do go install -ldflags "-s -w -X=github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION#v}" \
      github.com/aquasecurity/trivy/cmd/trivy@${TRIVY_VERSION} && break || { [ $i = 3 ] && exit 1; sleep 10; }; done

# ---- Runtime
FROM ${PYTHON_IMAGE}
ARG SEMGREP_VERSION=1.188.0
ARG BANDIT_VERSION=1.9.4
ARG CHECKOV_VERSION=3.4.14
ARG PICKLESCAN_VERSION=1.0.5
ARG MODELSCAN_VERSION=0.8.8
LABEL org.opencontainers.image.source="https://github.com/RileyF04/SecAudit" \
      org.opencontainers.image.description="One-command security audit pipeline for AI/LLM apps" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update && apt-get install -y --no-install-recommends git dnsutils ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory '*'

COPY --from=gotools /out/ /usr/local/bin/

RUN pip install --no-cache-dir \
      semgrep==${SEMGREP_VERSION} bandit==${BANDIT_VERSION} checkov==${CHECKOV_VERSION} \
      picklescan==${PICKLESCAN_VERSION} modelscan==${MODELSCAN_VERSION}

# Pre-download Semgrep registry packs at build time so scans need no network and send nothing.
ENV SECAUDIT_SEMGREP_PACKS=/opt/secaudit/semgrep-packs
RUN mkdir -p ${SECAUDIT_SEMGREP_PACKS} && cd ${SECAUDIT_SEMGREP_PACKS} \
 && for p in owasp-top-ten secrets python javascript typescript react nextjs flask django jwt; do \
      python -c "import urllib.request,sys; urllib.request.urlretrieve('https://semgrep.dev/c/p/'+sys.argv[1], sys.argv[1]+'.yml')" $p || echo "pack $p unavailable"; \
    done

WORKDIR /opt/secaudit/src
COPY pyproject.toml README.md LICENSE ./
COPY secaudit ./secaudit
RUN pip install --no-cache-dir . && rm -rf /opt/secaudit/src

# Warm the vulnerability databases so the first scan is fast (refreshed on every image build).
ENV TRIVY_CACHE_DIR=/opt/secaudit/trivy-cache HOME=/tmp
RUN trivy fs --download-db-only --cache-dir ${TRIVY_CACHE_DIR} --quiet || true \
 && chmod -R a+rwX /opt/secaudit

RUN useradd --create-home --uid 10001 secaudit
USER secaudit
WORKDIR /src
ENTRYPOINT ["secaudit"]
CMD ["scan", "/src"]
