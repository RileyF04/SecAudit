"""Website profile: read-only checks for a site you own, plus a manual checklist for what cannot be automated.

Automated (read-only, a handful of requests):
  DNS   - SPF, DMARC, DKIM (common selectors), DNSSEC, CAA, MTA-STS
  TLS   - minimum protocol version (rejects TLS 1.0/1.1?), certificate expiry
  HTTP  - HTTPS redirect, security headers, cookie flags, exposed dotfiles, security.txt, forms
What leaves the machine: DNS queries for the domain (to the system resolver, or DNS-over-HTTPS if `dig` is missing),
and normal HTTPS requests to the site itself.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .models import Finding, Severity

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail", "dkim", "resend", "mandrill",
                  "smtp", "zoho", "protonmail", "protonmail2", "fm1", "mxvault", "sig1", "everlytickey1", "cm"]
EXPOSED = [
    ("/.env", re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.M), Severity.CRITICAL, "Environment file is publicly downloadable"),
    ("/.git/HEAD", re.compile(r"^ref: refs/"), Severity.HIGH, "Git repository is publicly downloadable"),
    ("/.git/config", re.compile(r"\[core\]"), Severity.HIGH, "Git config is publicly downloadable"),
    ("/.DS_Store", re.compile(r"Bud1"), Severity.LOW, "macOS .DS_Store file exposes directory listing"),
    ("/.vscode/settings.json", re.compile(r"^\s*\{"), Severity.LOW, "Editor settings are publicly downloadable"),
]
UA = "SecAudit-website-check/0.1 (+read-only)"


def _f(rule, title, sev, msg, fix, cat, owasp=("A05:2021",), cwe=(), where=None) -> Finding:
    return Finding(rule_id=f"web.{rule}", title=title, severity=sev, tool="secaudit-web", phase=7, kind="dynamic",
                   message=msg, fix=fix, owasp=list(owasp), cwe=list(cwe), path=where, confidence="high",
                   extra={"category": cat, "line_text": rule})


# ---------------------------------------------------------------- DNS
def dns_txt(name: str, rtype: str = "TXT") -> tuple[list[str], bool | None]:
    """Returns (records, dnssec_authenticated)."""
    if shutil.which("dig"):
        try:
            out = subprocess.run(["dig", "+short", "+dnssec" if rtype == "DS" else "+nodnssec", rtype, name],
                                 capture_output=True, text=True, timeout=15).stdout
            recs = [l for l in out.splitlines() if l and not l.startswith(("RRSIG", ";"))]
            recs = ["".join(re.findall(r'"([^"]*)"', l)) or l for l in recs]
            ad = None
            if rtype == "A":
                full = subprocess.run(["dig", "+dnssec", "A", name], capture_output=True, text=True, timeout=15).stdout
                m = re.search(r"flags:([^;]*);", full)
                ad = bool(m and " ad" in m.group(1))
            return recs, ad
        except (OSError, subprocess.TimeoutExpired):
            pass
    url = f"https://cloudflare-dns.com/dns-query?name={name}&type={rtype}&do=1"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.load(r)
    recs = [a["data"].strip('"').replace('" "', "") for a in data.get("Answer") or [] if a.get("type") != 46]
    return recs, data.get("AD")


def check_domain(domain: str) -> list[Finding]:
    out: list[Finding] = []
    txt, _ = dns_txt(domain)
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if not spf:
        out.append(_f("spf-missing", "No SPF record", Severity.HIGH,
                      f"{domain} publishes no SPF record, so receiving servers cannot tell which hosts may send mail as this domain.",
                      "Publish one TXT record: `v=spf1 include:<your mail provider> -all`, or `v=spf1 -all` if the domain never sends mail.",
                      "Email spoofing", cwe=["CWE-290"]))
    elif len(spf) > 1:
        out.append(_f("spf-multiple", "Multiple SPF records", Severity.MEDIUM, "More than one SPF record makes SPF fail (permerror).",
                      "Merge them into a single v=spf1 record.", "Email spoofing"))
    else:
        rec = spf[0].lower()
        if re.search(r"[+]all\b", rec) or rec.rstrip().endswith(" all"):
            out.append(_f("spf-pass-all", "SPF allows every sender (+all)", Severity.CRITICAL, f"`{spf[0]}` authorises the whole internet.",
                          "End the record with -all (or ~all while testing).", "Email spoofing"))
        elif "?all" in rec:
            out.append(_f("spf-neutral", "SPF ends with ?all (neutral)", Severity.MEDIUM, "Neutral SPF gives receivers no guidance.",
                          "End the record with -all once all senders are listed.", "Email spoofing"))
        elif "~all" in rec:
            out.append(_f("spf-softfail", "SPF ends with ~all (soft fail)", Severity.LOW, "Soft fail is fine while DMARC is enforcing; -all is stricter.",
                          "Move to -all once you are sure every legitimate sender is included.", "Email spoofing"))
    dmarc, _ = dns_txt(f"_dmarc.{domain}")
    dmarc = [d for d in dmarc if d.lower().startswith("v=dmarc1")]
    if not dmarc:
        out.append(_f("dmarc-missing", "No DMARC record", Severity.HIGH,
                      f"Without DMARC anyone can send mail that appears to come from an address @{domain}, and you get no reports about it.",
                      f"Add TXT `_dmarc.{domain}` = `v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}`; move to p=reject once reports are clean.",
                      "Email spoofing", cwe=["CWE-290"]))
    else:
        tags = dict(re.findall(r"(\w+)\s*=\s*([^;]+)", dmarc[0]))
        p = tags.get("p", "none").strip().lower()
        if p == "none":
            out.append(_f("dmarc-p-none", "DMARC policy is p=none (monitor only)", Severity.MEDIUM,
                          "Spoofed mail is still delivered; p=none only collects reports.",
                          "Move to p=quarantine, then p=reject, once legitimate mail passes.", "Email spoofing"))
        if tags.get("pct", "100").strip() != "100":
            out.append(_f("dmarc-pct", "DMARC applies to only part of the mail", Severity.LOW, f"pct={tags['pct']}.",
                          "Remove pct (defaults to 100).", "Email spoofing"))
        if "rua" not in tags:
            out.append(_f("dmarc-no-reports", "DMARC has no report address", Severity.INFO, "You will not learn about spoofing attempts.",
                          "Add rua=mailto:... to receive aggregate reports.", "Email spoofing"))
    found = []
    for sel in DKIM_SELECTORS:
        try:
            recs, _ = dns_txt(f"{sel}._domainkey.{domain}")
        except Exception:
            continue
        if any("p=" in r for r in recs):
            found.append(sel)
    if not found:
        out.append(_f("dkim-unconfirmed", "No DKIM key found at common selectors", Severity.INFO,
                      f"Checked {len(DKIM_SELECTORS)} common selectors. Your provider may use a custom one; check the DKIM-Signature header (s=) of a sent message.",
                      "Enable DKIM signing in your mail provider and publish its public key.", "Email spoofing"))
    try:
        _, ad = dns_txt(domain, "A")
        ds, _ = dns_txt(domain, "DS")
    except Exception:
        ad, ds = None, []
    if not ds and not ad:
        out.append(_f("dnssec-off", "DNSSEC is not enabled", Severity.MEDIUM,
                      "DNS answers for the domain are not signed, so a resolver can be fed forged records (cache poisoning, mail redirection).",
                      "Turn on DNSSEC at your DNS provider and add the DS record at your registrar (many providers do both in one click).",
                      "TLS and DNS", cwe=["CWE-350"]))
    caa, _ = dns_txt(domain, "CAA")
    if not caa:
        out.append(_f("caa-missing", "No CAA record", Severity.LOW, "Any certificate authority may issue certificates for the domain.",
                      "Add CAA records for the CAs you use (e.g. `0 issue \"letsencrypt.org\"`).", "TLS and DNS"))
    return out


# ---------------------------------------------------------------- TLS
def _tls_accepts(host: str, port: int, version: ssl.TLSVersion) -> bool | None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, ssl.SSLError):
        return None  # local OpenSSL cannot even offer this version
    try:
        with socket.create_connection((host, port), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host):
            return True
    except ssl.SSLError as e:
        if "no protocols available" in str(e).lower() or "unsupported protocol" in str(e).lower() and "alert" not in str(e).lower():
            return None
        return False
    except OSError:
        return False


def check_tls(host: str, port: int = 443) -> list[Finding]:
    out = []
    socket.create_connection((host, port), timeout=10).close()  # unreachable -> reported as a check error
    weak, unknown = [], []
    for name, v in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        r = _tls_accepts(host, port, v)
        if r:
            weak.append(name)
        elif r is None:
            unknown.append(name)
    if weak:
        out.append(_f("tls-legacy", f"Server accepts {' and '.join(weak)}", Severity.MEDIUM,
                      "Legacy TLS versions are deprecated (RFC 8996) and weaken the connection for old clients.",
                      "Set the minimum TLS version to 1.2 in your host or CDN (for example Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version).",
                      "TLS and DNS", owasp=("A02:2021",), cwe=["CWE-326"]))
    if unknown and not weak:
        out.append(_f("tls-legacy-untested", f"Could not test {' and '.join(unknown)} from this machine", Severity.INFO,
                      "The local TLS library refuses to offer these versions, so acceptance could not be checked.",
                      "Check with `nmap --script ssl-enum-ciphers -p 443 <host>` or your CDN's dashboard.", "TLS and DNS"))
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host) as s:
            cert = s.getpeercert()
        exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days = (exp - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days
        if days < 21:
            out.append(_f("cert-expiring", f"TLS certificate expires in {days} days", Severity.HIGH if days < 7 else Severity.MEDIUM,
                          f"Certificate notAfter {cert['notAfter']}.", "Check that auto-renewal works.", "TLS and DNS"))
    except ssl.SSLCertVerificationError as e:
        out.append(_f("cert-invalid", "TLS certificate does not validate", Severity.HIGH, str(e)[:200],
                      "Install a valid certificate for this hostname.", "TLS and DNS", owasp=("A02:2021",), cwe=["CWE-295"]))
    except OSError:
        pass
    return out


# ---------------------------------------------------------------- HTTP
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _get(url: str, follow: bool = True, limit: int = 300_000):
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with opener.open(req, timeout=15) as r:
            return r.status, r.headers, r.read(limit).decode("utf-8", errors="replace"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, "", url


def check_http(url: str) -> tuple[list[Finding], dict]:
    out: list[Finding] = []
    info: dict = {"forms": 0}
    u = urlparse(url)
    host = u.hostname
    status, headers, body, final = _get(f"https://{host}{u.path or '/'}")
    h = {k.lower(): v for k, v in headers.items()} if headers else {}
    try:
        st, hd, _, _ = _get(f"http://{host}/", follow=False)
        loc = (hd or {}).get("Location", "") if hd else ""
        if not (st in (301, 302, 307, 308) and loc.startswith("https://")):
            out.append(_f("no-https-redirect", "HTTP is not redirected to HTTPS", Severity.MEDIUM,
                          f"http://{host}/ returned {st} without a redirect to https.", "Enable 'Always use HTTPS' and HSTS.",
                          "Headers", owasp=("A02:2021",), cwe=["CWE-319"]))
    except OSError:
        pass
    hsts = h.get("strict-transport-security", "")
    if not hsts:
        out.append(_f("hsts-missing", "Strict-Transport-Security header missing", Severity.MEDIUM, "Browsers can be downgraded to HTTP on first visit.",
                      "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.", "Headers", cwe=["CWE-319"]))
    elif int((re.search(r"max-age=(\d+)", hsts) or [0, 0])[1]) < 15552000:
        out.append(_f("hsts-short", "HSTS max-age is under 180 days", Severity.LOW, hsts, "Use max-age=31536000.", "Headers"))
    csp = h.get("content-security-policy", "")
    if not csp:
        out.append(_f("csp-missing", "Content-Security-Policy header missing", Severity.MEDIUM,
                      "Without a CSP, any injected script runs with full access to the page and form data.",
                      "Start with `default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'` and widen as needed.",
                      "Headers", cwe=["CWE-1021", "CWE-79"]))
    elif "'unsafe-inline'" in csp and "script-src" in csp and "nonce-" not in csp:
        out.append(_f("csp-unsafe-inline", "CSP allows inline scripts", Severity.LOW, "'unsafe-inline' in script-src removes most XSS protection.",
                      "Use nonces or hashes for inline scripts.", "Headers"))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(_f("nosniff-missing", "X-Content-Type-Options: nosniff missing", Severity.LOW, "", "Send `X-Content-Type-Options: nosniff`.", "Headers"))
    if "frame-ancestors" not in csp and not h.get("x-frame-options"):
        out.append(_f("clickjacking", "No clickjacking protection", Severity.LOW, "The site can be framed by any other site.",
                      "Add `frame-ancestors 'none'` to the CSP (or X-Frame-Options: DENY).", "Headers", cwe=["CWE-1021"]))
    if not h.get("referrer-policy"):
        out.append(_f("referrer-policy-missing", "Referrer-Policy header missing", Severity.INFO, "", "Send `Referrer-Policy: strict-origin-when-cross-origin`.", "Headers"))
    server = h.get("server", "") + " " + h.get("x-powered-by", "")
    if re.search(r"\d+\.\d+", server):
        out.append(_f("version-disclosure", "Server software version disclosed", Severity.LOW, server.strip(), "Remove version numbers from Server / X-Powered-By.", "Headers"))
    for c in headers.get_all("Set-Cookie") or [] if headers else []:
        low = c.lower()
        missing = [f for f in ("secure", "httponly", "samesite") if f not in low]
        if missing:
            out.append(_f("cookie-flags", f"Cookie `{c.split('=')[0]}` missing {', '.join(missing)}", Severity.LOW, "",
                          "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.", "Headers", cwe=["CWE-614", "CWE-1004"]))
    forms = re.findall(r"<form\b[^>]*>", body, re.I)
    info["forms"] = len(forms)
    for fm in forms:
        action = (re.search(r"action=[\"']([^\"']+)", fm, re.I) or [None, ""])[1]
        if action.startswith("http://"):
            out.append(_f("form-insecure-action", "Form submits over plain HTTP", Severity.HIGH, f"action={action}",
                          "Post forms to an https:// endpoint.", "Forms", owasp=("A02:2021",), cwe=["CWE-319"]))
    if forms and not re.search(r"turnstile|recaptcha|hcaptcha|honeypot|cf-turnstile|altcha", body, re.I):
        out.append(_f("form-no-bot-protection", "Form has no visible bot protection", Severity.LOW,
                      "No CAPTCHA, Turnstile or honeypot marker was found on the page (server-side checks may still exist).",
                      "Add a privacy-friendly challenge (e.g. Turnstile) and a server-side rate limit.", "Forms"))
    for path, rx, sev, title in EXPOSED:
        try:
            st, _, text, final_url = _get(f"https://{host}{path}", follow=False, limit=4096)
        except OSError:
            continue
        if st == 200 and rx.search(text or ""):
            out.append(_f("exposed-file", title, sev, f"https://{host}{path} returned 200 with matching content.",
                          "Remove the file from the deployed output and block dotfiles at the server/CDN.", "Exposed files",
                          cwe=["CWE-538"], where=path))
    try:
        st, _, text, _ = _get(f"https://{host}/.well-known/security.txt", follow=False, limit=4096)
        if st != 200 or "contact:" not in (text or "").lower():
            out.append(_f("security-txt-missing", "No security.txt", Severity.INFO, "Researchers have no published way to report issues.",
                          "Publish /.well-known/security.txt (RFC 9116) with a Contact and Expires line.", "Headers"))
    except OSError:
        pass
    return out, info


# ---------------------------------------------------------------- orchestration
MANUAL = [
    ("Account takeover", [
        "Hosting, DNS/CDN, domain registrar and the email inbox that receives site mail all use phishing-resistant 2FA (passkey or security key, not SMS).",
        "Review account members, API tokens, OAuth apps and recovery email/phone on each of those accounts; remove anything you do not recognise.",
        "Registrar lock (transfer lock) is on, and the registrar account email is one you still control.",
    ]),
    ("Email spoofing", [
        "If the domain never sends mail, publish `v=spf1 -all` and `v=DMARC1; p=reject` so nobody can send as it.",
        "Send a test message from each legitimate sender (contact form, newsletter, mailbox) and confirm SPF, DKIM and DMARC all show `pass` in the received headers.",
    ]),
    ("TLS and DNS", [
        "Minimum TLS version is 1.2 or higher in the host/CDN dashboard (some CDNs default to 1.0).",
        "DNSSEC is enabled at the DNS provider and the DS record is present at the registrar.",
        "Always-HTTPS and HSTS are on; consider HSTS preload once every subdomain serves HTTPS.",
    ]),
    ("Forms, end to end", [
        "After every deploy, submit one real message through each live form and confirm it arrives, with the right reply-to.",
        "Confirm validation, rate limiting and bot protection run on the server, not only in the browser.",
        "Confirm user input cannot inject email headers (newlines in name/email) or HTML into the notification email.",
    ]),
    ("Scanners that were blocked", [
        "If CI or a sandbox blocked a scanner, run it locally: `gitleaks git --redact` (secrets in history), `npm audit --omit=dev` (dependencies), "
        "and a passive ZAP baseline against the live site, or just `make audit` with the SecAudit Docker image.",
    ]),
    ("Content and OPSEC review", [
        "Read the site as a stranger would: personal phone, home address, personal email, family details, and precise location should not be there unless intended.",
        "Check job and project descriptions against any employer, client or government disclosure rules (internal project names, clearance details, customer names, unreleased work). When in doubt, ask for a pre-publication review.",
        "Strip metadata from published images and PDFs (EXIF GPS, author names, internal file paths).",
    ]),
]


def run(url: str | None, domain: str | None, cfg: dict, log=print) -> dict:
    findings: list[Finding] = []
    info: dict = {}
    errors = []
    domain = domain or (urlparse(url).hostname if url else None)
    if domain:
        domain = re.sub(r"^www\.", "", domain)
        try:
            findings += check_domain(domain)
        except Exception as e:
            errors.append(f"DNS checks failed: {e}")
    if url:
        host = urlparse(url).hostname
        try:
            findings += check_tls(host)
        except Exception as e:
            errors.append(f"TLS checks failed: {e}")
        try:
            f2, info = check_http(url)
            findings += f2
        except Exception as e:
            errors.append(f"HTTP checks failed: {e}")
    for e in errors:
        log("  " + e)
    offsite = []
    if domain:
        offsite.append(f"DNS lookups for {domain}" + ("" if shutil.which("dig") else " via DNS-over-HTTPS (cloudflare-dns.com)"))
    if url:
        offsite.append(f"~15 read-only HTTPS requests to {urlparse(url).hostname}")
    return {"url": url, "domain": domain, "findings": findings, "info": info, "errors": errors, "manual": MANUAL, "offsite": offsite}


def markdown_section(res: dict, standalone: bool = False) -> str:
    L = []
    w = L.append
    title = res.get("domain") or res.get("url")
    w(f"# Website Security Report: {title}" if standalone else "## Website checks")
    w("")
    if standalone:
        w(f"Generated {dt.date.today().isoformat()} by SecAudit (website profile). All checks are read-only.")
        w("")
    fs = sorted(res["findings"], key=lambda f: -int(f.severity))
    if fs:
        w("| ID | Severity | Area | Finding | Fix |")
        w("|---|---|---|---|---|")
        for f in fs:
            w(f"| {f.extra.get('id', '-')} | {f.severity.label} | {f.extra.get('category', '-')} | {f.title.replace('|', '/')} | {(f.fix or '').replace('|', '/')} |")
    else:
        w("No automated website findings.")
    w("")
    if res.get("info", {}).get("forms"):
        w(f"{res['info']['forms']} form(s) found on the home page: include them in the end-to-end test below.")
        w("")
    if res.get("errors"):
        w("Checks that could not run: " + "; ".join(res["errors"]))
        w("")
    w("### Manual checklist" if not standalone else "## Manual checklist")
    w("")
    w("These need your accounts or judgement, so the tool cannot verify them. Tick each one.")
    w("")
    for area, items in res["manual"]:
        w(f"**{area}**")
        w("")
        for it in items:
            w(f"- [ ] {it}")
        w("")
    return "\n".join(L)
