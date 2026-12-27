# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""`trafficlight audit --ingress` — migration-risk audit of ingress-nginx manifests.

Reads Kubernetes Ingress YAML, and annotation blocks kept in Helm values files
or other YAML, and reports every ``nginx.ingress.kubernetes.io/*``
annotation whose behaviour does not carry over to the Gateway API on its own.

This is a static catalogue check, not a simulation. It says *what needs a
decision* before cutover; it does not prove equivalence. That is what `diff`
is for. Statuses describe the upstream Gateway API spec, not any one
implementation, and were checked against the Standard and Experimental CRDs
of Gateway API v1.7.0 (December 2026):

  core      a Standard-channel resource or field covers it
  partial   covered only in part, or only by an Extended / Experimental feature
  impl      no spec field; needs an implementation-specific policy (Envoy
            Gateway, Traefik, NGINX Gateway Fabric, ...)
  none      no equivalent; behaviour is lost unless rebuilt by hand
"""

from __future__ import annotations

import glob as _glob
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

import yaml

STDIN = "-"
YAML_SUFFIXES = (".yaml", ".yml", ".yaml.gotmpl", ".yml.gotmpl")
MAX_LISTED = 10   # error / skipped lines shown in text output; JSON has all

PREFIX = "nginx.ingress.kubernetes.io/"
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
GATEWAY_API_REF = "v1.7.0"   # bump when the catalogue is re-checked


@dataclass(frozen=True)
class Rule:
    status: str     # core | partial | impl | none
    severity: str   # low | medium | high | critical
    note: str


# Keys are annotation names without the prefix. Severity reflects the cost of
# getting it wrong silently: security controls and arbitrary nginx config rank
# highest; tuning knobs lowest.
CATALOGUE: dict[str, Rule] = {
    # --- arbitrary nginx config: nothing can translate these -----------------
    "configuration-snippet": Rule("none", "critical", "raw nginx inside the location block; must be read and rebuilt by hand"),
    "server-snippet": Rule("none", "critical", "raw nginx inside the server block; must be read and rebuilt by hand"),
    "stream-snippet": Rule("none", "critical", "raw nginx stream config; no Gateway API equivalent"),
    "modsecurity-snippet": Rule("none", "critical", "custom WAF rules; need an implementation WAF extension or are lost"),
    # --- auth and access control: security regressions ----------------------
    "auth-url": Rule("partial", "critical", "the HTTPRoute externalAuth filter is still Experimental; otherwise an implementation policy"),
    "auth-signin": Rule("none", "critical", "login redirect for external auth; no spec field"),
    "auth-response-headers": Rule("impl", "high", "headers copied from the auth response; implementation-specific"),
    "auth-type": Rule("none", "critical", "basic/digest auth; no spec field"),
    "auth-secret": Rule("none", "critical", "basic/digest auth credentials; no spec field"),
    "auth-realm": Rule("none", "medium", "basic auth realm; no spec field"),
    "auth-tls-secret": Rule("partial", "critical", "client-certificate validation is Standard (Gateway spec.tls.frontend) but set per Gateway or per port, not per host as here; every host on that listener is affected"),
    "auth-tls-verify-client": Rule("partial", "critical", "validation mode (AllowValidOnly / AllowInsecureFallback) is set per Gateway or per port, not per host; map on/optional values by hand"),
    "auth-tls-verify-depth": Rule("impl", "medium", "mTLS chain depth; implementation-specific"),
    "auth-tls-pass-certificate-to-upstream": Rule("impl", "high", "client cert forwarded upstream; implementation-specific"),
    "whitelist-source-range": Rule("impl", "critical", "IP allow-list; no spec field, so services become reachable from anywhere if dropped"),
    "denylist-source-range": Rule("impl", "critical", "IP deny-list; no spec field"),
    "enable-modsecurity": Rule("impl", "high", "WAF on/off; needs an implementation WAF extension"),
    "enable-owasp-core-rules": Rule("impl", "high", "OWASP CRS; needs an implementation WAF extension"),
    "limit-rps": Rule("impl", "high", "rate limit; implementation-specific policy"),
    "limit-rpm": Rule("impl", "high", "rate limit; implementation-specific policy"),
    "limit-connections": Rule("impl", "high", "connection limit; implementation-specific policy"),
    "limit-whitelist": Rule("impl", "medium", "rate-limit exemptions; implementation-specific"),
    # --- routing semantics: requests silently go somewhere else --------------
    "use-regex": Rule("partial", "high", "regex path match is implementation-specific in the spec; in ingress-nginx it also switches EVERY path on the same host to regex"),
    "rewrite-target": Rule("partial", "critical", "URLRewrite covers prefix/full-path replacement only; capture groups ($1, $2) do not translate, so upstreams get the wrong path"),
    "app-root": Rule("partial", "medium", "RequestRedirect on an exact '/' match works, but its precedence against other rules on the host must be checked"),
    "permanent-redirect": Rule("core", "low", "RequestRedirect filter"),
    "permanent-redirect-code": Rule("partial", "low", "spec redirect codes are limited to 301/302 (more as Extended)"),
    "temporal-redirect": Rule("core", "low", "RequestRedirect filter"),
    "temporal-redirect-code": Rule("partial", "low", "spec redirect codes are limited"),
    "from-to-www-redirect": Rule("partial", "medium", "needs a separate HTTPRoute per hostname with a redirect"),
    "ssl-redirect": Rule("partial", "medium", "ingress-nginx redirects HTTP to HTTPS by default when TLS is set; Gateway API needs an explicit redirect route on the HTTP listener"),
    "force-ssl-redirect": Rule("partial", "medium", "needs an explicit redirect route on the HTTP listener"),
    "custom-http-errors": Rule("impl", "high", "error-page interception; no spec field, but implementation policies exist (e.g. Envoy Gateway BackendTrafficPolicy responseOverride)"),
    "default-backend": Rule("impl", "high", "serves requests when the Service has no ready endpoints, and the custom-http-errors pages; no spec field, implementation policies only"),
    "canary": Rule("core", "low", "weighted or matched backendRefs"),
    "canary-weight": Rule("core", "low", "backendRefs weight"),
    "canary-weight-total": Rule("core", "low", "backendRefs weights are relative"),
    "canary-by-header": Rule("core", "low", "header match"),
    "canary-by-header-value": Rule("core", "low", "header match"),
    "canary-by-header-pattern": Rule("partial", "medium", "regex header match is implementation-specific"),
    "canary-by-cookie": Rule("none", "critical", "no cookie match in the spec; cookie-based canaries stop working"),
    "mirror-target": Rule("partial", "low", "RequestMirror filter (Extended)"),
    "mirror-uri": Rule("partial", "low", "RequestMirror filter (Extended)"),
    # --- upstream and headers -------------------------------------------------
    "upstream-vhost": Rule("partial", "low", "URLRewrite hostname (Extended)"),
    "x-forwarded-prefix": Rule("none", "medium", "header carrying the stripped prefix; add with a header filter by hand"),
    "custom-headers": Rule("partial", "medium", "header modifier filters cover static headers only"),
    "connection-proxy-header": Rule("impl", "low", "implementation-specific"),
    "backend-protocol": Rule("partial", "medium", "GRPC means GRPCRoute; HTTPS means BackendTLSPolicy"),
    "proxy-ssl-secret": Rule("partial", "medium", "BackendTLSPolicy"),
    "proxy-ssl-verify": Rule("partial", "medium", "BackendTLSPolicy"),
    "proxy-ssl-name": Rule("partial", "low", "BackendTLSPolicy hostname"),
    "proxy-ssl-server-name": Rule("partial", "low", "BackendTLSPolicy"),
    "proxy-ssl-verify-depth": Rule("impl", "low", "implementation-specific"),
    "proxy-ssl-protocols": Rule("impl", "low", "implementation-specific"),
    "ssl-passthrough": Rule("core", "medium", "TLSRoute (Standard since Gateway API v1.5) on a Passthrough TLS listener; check your implementation reports TLSRoute support"),
    "service-upstream": Rule("impl", "medium", "ClusterIP vs endpoint routing; implementation-specific"),
    "upstream-hash-by": Rule("impl", "medium", "consistent hashing; implementation-specific"),
    "load-balance": Rule("impl", "low", "LB algorithm; implementation-specific"),
    "affinity": Rule("partial", "medium", "session persistence is still Experimental"),
    "affinity-mode": Rule("partial", "medium", "session persistence is still Experimental"),
    "session-cookie-name": Rule("partial", "medium", "session persistence is still Experimental"),
    "session-cookie-expires": Rule("partial", "low", "session persistence is still Experimental"),
    "session-cookie-max-age": Rule("partial", "low", "session persistence is still Experimental"),
    "session-cookie-path": Rule("partial", "low", "session persistence is still Experimental"),
    # --- CORS -----------------------------------------------------------------
    "enable-cors": Rule("partial", "medium", "CORS filter (Standard since v1.5, Extended support); check your implementation"),
    "cors-allow-origin": Rule("partial", "medium", "CORS filter (Standard since v1.5, Extended support)"),
    "cors-allow-methods": Rule("partial", "low", "CORS filter (Standard since v1.5, Extended support)"),
    "cors-allow-headers": Rule("partial", "low", "CORS filter (Standard since v1.5, Extended support)"),
    "cors-allow-credentials": Rule("partial", "medium", "CORS filter (Standard since v1.5, Extended support)"),
    "cors-expose-headers": Rule("partial", "low", "CORS filter (Standard since v1.5, Extended support)"),
    "cors-max-age": Rule("partial", "low", "CORS filter (Standard since v1.5, Extended support)"),
    # --- tuning ---------------------------------------------------------------
    "proxy-body-size": Rule("impl", "medium", "request size limit; implementation policy, or large uploads start failing or stop being limited"),
    "client-body-buffer-size": Rule("impl", "low", "implementation-specific"),
    "proxy-buffering": Rule("impl", "low", "implementation-specific"),
    "proxy-buffer-size": Rule("impl", "low", "implementation-specific"),
    "proxy-connect-timeout": Rule("impl", "medium", "spec timeouts cover request/backendRequest only, not connect"),
    "proxy-read-timeout": Rule("partial", "medium", "HTTPRoute timeouts.backendRequest is the closest match, not identical"),
    "proxy-send-timeout": Rule("impl", "medium", "no spec field"),
    "proxy-next-upstream": Rule("partial", "medium", "HTTPRoute retry is Standard (Extended support) but covers attempts and status codes, not nginx's per-error conditions"),
    "proxy-next-upstream-tries": Rule("partial", "medium", "HTTPRoute retry attempts (Standard, Extended support); nginx counts tries per upstream server"),
    "proxy-http-version": Rule("impl", "low", "implementation-specific"),
    "enable-access-log": Rule("impl", "low", "implementation-specific"),
    # --- completed against every annotation ingress-nginx v1.15.1 defines ------
    # (docs and code; tests/ingress_nginx_v1.15.1_annotations.txt)
    "allowlist-source-range": Rule("impl", "critical", "IP allow-list (newer name for whitelist-source-range); no spec field, so services become reachable from anywhere if dropped"),
    "limit-allowlist": Rule("impl", "medium", "rate-limit exemptions (newer name for limit-whitelist); implementation-specific"),
    "auth-snippet": Rule("none", "critical", "raw nginx inside the external-auth location; must be read and rebuilt by hand"),
    "satisfy": Rule("none", "high", "any/all between auth methods (e.g. IP allow-list OR basic auth); no spec field"),
    "enable-global-auth": Rule("impl", "high", "opts this Ingress in or out of the controller-wide external auth; make sure that global auth is rebuilt too"),
    "auth-proxy-set-headers": Rule("impl", "high", "extra headers sent to the auth service; implementation-specific"),
    "auth-tls-match-cn": Rule("impl", "high", "client-certificate CN must match a pattern; implementation-specific"),
    "auth-tls-error-page": Rule("impl", "medium", "redirect when client-certificate validation fails; implementation-specific"),
    "auth-method": Rule("partial", "medium", "HTTP method of the auth request; part of the still-Experimental externalAuth filter or an implementation policy"),
    "auth-request-redirect": Rule("impl", "medium", "X-Auth-Request-Redirect sent to the auth service; implementation-specific"),
    "auth-signin-redirect-param": Rule("none", "medium", "name of the redirect parameter on the sign-in URL; no spec field"),
    "auth-always-set-cookie": Rule("impl", "medium", "sets auth cookies on every response, not only 2xx; implementation-specific"),
    "auth-cache-key": Rule("impl", "medium", "auth result caching; implementation-specific"),
    "auth-cache-duration": Rule("impl", "medium", "auth result caching; implementation-specific"),
    "auth-keepalive": Rule("impl", "low", "keepalive to the auth service; implementation-specific"),
    "auth-keepalive-requests": Rule("impl", "low", "keepalive to the auth service; implementation-specific"),
    "auth-keepalive-timeout": Rule("impl", "low", "keepalive to the auth service; implementation-specific"),
    "auth-keepalive-share-vars": Rule("impl", "low", "keepalive to the auth service; implementation-specific"),
    "auth-secret-type": Rule("none", "medium", "format of the basic/digest auth secret (goes with auth-type); no spec field"),
    "modsecurity-transaction-id": Rule("impl", "medium", "WAF transaction ID; needs an implementation WAF extension"),
    "affinity-canary-behavior": Rule("partial", "low", "sticky sessions vs canary; session persistence is still Experimental"),
    "session-cookie-secure": Rule("partial", "medium", "sticky-session cookie attribute; session persistence is still Experimental"),
    "session-cookie-samesite": Rule("partial", "medium", "sticky-session cookie attribute; session persistence is still Experimental"),
    "session-cookie-conditional-samesite-none": Rule("partial", "low", "sticky-session cookie attribute; session persistence is still Experimental"),
    "session-cookie-domain": Rule("partial", "low", "sticky-session cookie attribute; session persistence is still Experimental"),
    "session-cookie-change-on-failure": Rule("partial", "low", "sticky-session behaviour; session persistence is still Experimental"),
    "limit-burst-multiplier": Rule("impl", "medium", "rate-limit burst size; implementation-specific"),
    "limit-rate": Rule("impl", "medium", "response bandwidth limit per connection; implementation-specific"),
    "limit-rate-after": Rule("impl", "low", "response bandwidth limit per connection; implementation-specific"),
    "mirror-host": Rule("partial", "low", "RequestMirror filter (Extended)"),
    "mirror-request-body": Rule("partial", "low", "RequestMirror filter (Extended); body mirroring is implementation-specific"),
    "enable-opentelemetry": Rule("impl", "low", "tracing; implementation-specific"),
    "opentelemetry-trust-incoming-span": Rule("impl", "low", "tracing; implementation-specific"),
    "opentelemetry-operation-name": Rule("impl", "low", "tracing; implementation-specific"),
    "enable-rewrite-log": Rule("impl", "low", "debug logging; implementation-specific"),
    "proxy-cookie-domain": Rule("none", "medium", "rewrites the Domain of Set-Cookie headers from the backend; no spec field"),
    "proxy-cookie-path": Rule("none", "medium", "rewrites the Path of Set-Cookie headers from the backend; no spec field"),
    "proxy-redirect-from": Rule("none", "medium", "rewrites Location headers from the backend; no spec field"),
    "proxy-redirect-to": Rule("none", "medium", "rewrites Location headers from the backend; no spec field"),
    "proxy-request-buffering": Rule("impl", "medium", "request buffering on/off (streaming uploads); check the implementation's default"),
    "proxy-next-upstream-timeout": Rule("partial", "medium", "HTTPRoute retry is Standard (Extended support) but has no overall retry time limit like this"),
    "proxy-buffers-number": Rule("impl", "low", "implementation-specific"),
    "proxy-busy-buffers-size": Rule("impl", "low", "implementation-specific"),
    "proxy-max-temp-file-size": Rule("impl", "low", "implementation-specific"),
    "proxy-ssl-ciphers": Rule("impl", "low", "backend TLS ciphers; implementation-specific"),
    "disable-proxy-intercept-errors": Rule("impl", "medium", "whether custom-http-errors intercepts backend errors; no spec field"),
    "http2-push-preload": Rule("none", "low", "HTTP/2 server push; browsers have dropped it"),
    "preserve-trailing-slash": Rule("partial", "medium", "keeps the trailing slash in the HTTPS redirect; check redirect URLs after the move"),
    "use-port-in-redirects": Rule("partial", "medium", "port number in redirect Location headers; check redirects after the move"),
    "fastcgi-index": Rule("none", "medium", "FastCGI backend; no Gateway API equivalent"),
    "fastcgi-params-configmap": Rule("none", "medium", "FastCGI backend; no Gateway API equivalent"),
    "server-alias": Rule("core", "medium", "extra hostnames for this Ingress: add them to the HTTPRoute hostnames (and the certificate)"),
    "ssl-ciphers": Rule("impl", "medium", "TLS cipher policy for this host; listener/implementation policy"),
    "ssl-prefer-server-ciphers": Rule("impl", "low", "TLS cipher preference; listener/implementation policy"),
    "upstream-hash-by-subset": Rule("impl", "low", "consistent hashing within subsets; implementation-specific"),
    "upstream-hash-by-subset-size": Rule("impl", "low", "consistent hashing within subsets; implementation-specific"),
}

UNKNOWN = Rule("impl", "medium", "not in the catalogue; check it by hand")


@dataclass
class Finding:
    file: str
    namespace: str
    ingress: str
    annotation: str
    value: str
    status: str
    severity: str
    note: str
    # "ingress": an Ingress object. "values": an annotation block elsewhere in
    # the YAML (Helm values, ...); `ingress` is then its place in the file.
    source: str = "ingress"


@dataclass
class Report:
    files: list[str] = field(default_factory=list)
    ingresses: int = 0
    values_blocks: int = 0   # annotation blocks outside Ingress objects
    read: int = 0          # inputs that were read and parsed
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)   # Helm / Go templates
    # Files that name ingress-nginx annotations in a form that is not read.
    unread: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        """True only when every input was read and audited."""
        return not (self.errors or self.skipped or self.unread)

    def worst(self) -> str | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=SEVERITY_ORDER.index)


# nginx answers a `rewrite` whose replacement starts like this with a 302.
_REDIRECT_TARGET = re.compile(r"(?:https?://|\$scheme)")
_KEEPS_PATH_TARGET = re.compile(r"(?:https?|\$scheme)://[^/$]+(?:/[^$]*)?/\$([1-9])")
# A literal prefix, then one group that takes the rest of the path.
_REST_OF_PATH = re.compile(r"\^?(?:/[\w.~-]+)*(?:/\(\.\*\)|(\(/\|\$\))\(\.\*\))\$?")


def _redirect_rule(value: str, paths: list[str]) -> Rule:
    """An absolute rewrite-target: a redirect, and never a path rewrite."""
    if "$" not in value.replace("$scheme", "", 1):
        return Rule("partial", "medium",
                    "a 302 redirect to one fixed URL, not a path rewrite; use a "
                    "RequestRedirect filter (ReplaceFullPath is Extended support)")
    target = _KEEPS_PATH_TARGET.fullmatch(value)
    shapes = [_REST_OF_PATH.fullmatch(p) for p in paths]
    if target and shapes and all(
            m and target[1] == ("2" if m[1] else "1") for m in shapes):
        return Rule("partial", "medium",
                    "a 302 redirect that keeps the rest of the path, not a path rewrite; use a "
                    "RequestRedirect filter (a changed path prefix is Extended support)")
    return Rule("partial", "high",
                "a 302 redirect, not a path rewrite; RequestRedirect has no capture groups "
                "($1, $2), so check that each path still redirects to the right URL")


def _classify(key: str, value: str, paths: list[str]) -> Rule:
    rule = CATALOGUE.get(key, UNKNOWN)
    if key == "rewrite-target" and _REDIRECT_TARGET.match(value):
        return _redirect_rule(value, paths)
    # A rewrite with no capture group is plain prefix replacement, which
    # URLRewrite does cover.
    if key == "rewrite-target" and "$" not in value:
        return Rule("core", "low", "URLRewrite ReplacePrefixMatch/ReplaceFullPath")
    if key == "ssl-redirect" and value.strip().lower() == "false":
        return Rule("core", "low", "redirect disabled; nothing to carry over")
    if key in ("use-regex", "enable-cors", "enable-modsecurity", "canary",
               "ssl-passthrough") \
            and value.strip().lower() == "false":
        return Rule("core", "low", "set to false; no behaviour to carry over")
    return rule


def _has_annotations(node: object) -> bool:
    return isinstance(node, dict) and any(
        isinstance(k, str) and k.startswith(PREFIX) for k in node)


def _embedded(text: str) -> list | None:
    """YAML kept inside a string, such as Argo CD's `helm.values: |`."""
    if PREFIX not in text or "\n" not in text.strip():
        return None
    try:
        return [d for d in yaml.safe_load_all(text) if isinstance(d, (dict, list))]
    except yaml.YAMLError:
        return None


def _blocks(docs: list) -> Iterator[tuple[str, str, dict, object]]:
    """Yield (source, place, annotations, owner) for every annotation block.

    `owner` is what the block belongs to: the Ingress object, or the mapping
    beside the block in a values file, which is where its paths are.
    """
    seen: set[int] = set()   # YAML aliases share nodes, and can form cycles
    stack: list[tuple[object, str]] = [(d, "") for d in reversed(docs)]
    while stack:
        node, place = stack.pop()
        if isinstance(node, str):
            stack += [(d, place) for d in reversed(_embedded(node) or [])]
            continue
        if not isinstance(node, (dict, list)) or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, list):
            stack += [(v, f"{place}[{i}]") for i, v in reversed(list(enumerate(node)))]
            continue
        # `kind: Ingress` alone can also be an entry of an allow-list.
        if node.get("kind") == "Ingress" and (
                not place or isinstance(node.get("metadata"), dict)):
            meta = node.get("metadata")
            ann = meta.get("annotations") if isinstance(meta, dict) else None
            yield "ingress", place, ann if isinstance(ann, dict) else {}, node
            continue
        if not place and _has_annotations(node):
            yield "values", "(top level)", node, node
        children = [(v, f"{place}.{k}" if place else str(k)) for k, v in node.items()]
        for value, where in children:
            if _has_annotations(value):
                yield "values", where.removesuffix(".annotations"), value, node
        stack += reversed(children)


def _paths(owner: object) -> list[str]:
    """Every request path under `owner`: `path: /x`, or `paths: [/x]`."""
    found: list[str] = []
    seen: set[int] = set()
    stack = [owner]
    while stack:
        node = stack.pop()
        if not isinstance(node, (dict, list)) or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, list):
            stack += node
            continue
        for key, value in node.items():
            if key == "path" and isinstance(value, str):
                found.append(value)
            elif key == "paths" and isinstance(value, list):
                found += [v for v in value if isinstance(v, str)]
            if key != "annotations":
                stack.append(value)
    return found


def _names_annotation(text: str) -> bool:
    """True if a line that is not a comment names an ingress-nginx annotation,
    also as `nginx\\.ingress...` (helm --set) or `...io~1` (JSON patch)."""
    return any(re.search(r"nginx\\*\.ingress\\*\.kubernetes\\*\.io(?:/|~1)", line)
               for line in text.splitlines() if not line.lstrip().startswith("#"))


def expand_inputs(args: Iterable[str]) -> tuple[list[str], list[str]]:
    """Turn command-line inputs into (files, errors).

    A folder is searched for *.yaml / *.yml (hidden folders such as .git are
    skipped). A glob pattern is expanded here as well, so `k8s/*.yaml` also
    works in shells that pass it through unexpanded (PowerShell, cmd).
    `-` means standard input.
    """
    files: list[str] = []
    errors: list[str] = []
    for arg in args:
        if arg == STDIN:
            files.append(STDIN)
        elif os.path.isdir(arg):
            found = []
            for root, dirs, names in os.walk(arg):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                found += [os.path.join(root, n) for n in sorted(names)
                          if n.lower().endswith(YAML_SUFFIXES)]
            if not found:
                errors.append(f"{arg}: no .yaml or .yml files in this folder")
            files += found
        elif not os.path.exists(arg) and any(c in arg for c in "*?["):
            matches = sorted(_glob.glob(arg, recursive=True))
            if not matches:
                errors.append(f"{arg}: no files match this pattern")
            sub_files, sub_errors = expand_inputs(matches)
            files += sub_files
            errors += sub_errors
        else:
            files.append(arg)
    return list(dict.fromkeys(files)), errors


def _label(path: str) -> str:
    return "<stdin>" if path == STDIN else path


def _yaml_problem(exc: yaml.YAMLError) -> str:
    mark = getattr(exc, "problem_mark", None)
    where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
    problem = getattr(exc, "problem", None) or str(exc).splitlines()[0]
    return f"invalid YAML: {problem}{where}"


def _read(path: str) -> str:
    if path == STDIN:
        if sys.stdin is None or sys.stdin.isatty():
            raise OSError("nothing on standard input; pipe manifests in, e.g. "
                          "kubectl get ingress -A -o yaml | trafficlight audit --ingress -")
        text = sys.stdin.read()
        if not text.strip():
            # e.g. `kubectl get ingress ... |` failed and printed nothing:
            # auditing nothing must not look like a pass.
            raise OSError("standard input was empty; did the command before the pipe fail?")
        return text
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _one_line(value: str, limit: int = 80) -> str:
    lines = value.strip().splitlines() or [""]
    text = lines[0].strip() + (" ..." if len(lines) > 1 else "")
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _audit(annotations: dict, owner: object) -> Iterator[tuple[str, str, Rule]]:
    """Yield (annotation, value, rule) for each one that needs a decision."""
    ann = {str(k)[len(PREFIX):]: str(v) for k, v in annotations.items()
           if str(k).startswith(PREFIX)}
    paths = _paths(owner) if "rewrite-target" in ann else []
    passthrough = ann.get("ssl-passthrough", "").strip().lower() == "true"
    for short, value in ann.items():
        rule = _classify(short, value, paths)
        if passthrough and short == "backend-protocol":
            # Verified against ingress-nginx v1.15.1: TLS connections
            # for a passthrough host are piped raw by the controller's
            # Go TCP proxy after reading SNI (pkg/tcpproxy/tcp.go), and
            # buildProxyPass forces an https:// upstream for passthrough
            # backends on the plain-HTTP path (template.go).
            if value.strip().upper() in ("", "HTTP", "HTTPS", "AUTO_HTTP"):
                rule = Rule("none", "low",
                            "no effect under ssl-passthrough (TLS is piped raw by SNI; "
                            "nginx forces https:// upstream anyway); do NOT translate it "
                            "into a BackendTLSPolicy -- the TLSRoute alone is the equivalent")
            else:
                rule = Rule("partial", "medium",
                            "ignored for TLS traffic under ssl-passthrough; only shapes "
                            "the plain-HTTP path, where nginx still forces an https/grpcs "
                            "upstream; check by hand")
        if passthrough and short == "ssl-passthrough":
            rule = Rule("core", "medium",
                        "TLSRoute (Standard since Gateway API v1.5) on a Passthrough TLS listener. In "
                        "ingress-nginx it takes effect only with the controller's "
                        "--enable-ssl-passthrough flag, only for the '/' path, and dials "
                        "the Service ClusterIP; without the flag nginx terminates TLS and "
                        "re-encrypts to the backend instead -- check which one production has")
        if rule.status == "core" and rule.severity == "low":
            continue  # translates cleanly; not a risk
        yield short, value, rule


def audit_files(paths: Iterable[str]) -> Report:
    report = Report()
    files, report.errors = expand_inputs(paths)
    for p in files:
        report.files.append(_label(p))
        try:
            text = _read(p)
        except OSError as exc:
            report.errors.append(f"{_label(p)}: {exc.strerror or exc}")
            continue
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            if "{{" in text or p.lower().endswith(".gotmpl"):
                # A Helm / Go template is not YAML until it is rendered.
                report.skipped.append(_label(p))
            else:
                report.errors.append(f"{_label(p)}: {_yaml_problem(exc)}")
            continue
        report.read += 1
        blocks = 0
        for source, place, annotations, owner in _blocks(docs):
            if source == "ingress":
                report.ingresses += 1
                meta = owner.get("metadata") or {}
                namespace, name = meta.get("namespace", "default"), meta.get("name", "?")
            else:
                report.values_blocks += 1
                namespace, name = "", place
            blocks += bool(_has_annotations(annotations))
            for short, value, rule in _audit(annotations, owner):
                report.findings.append(Finding(
                    file=_label(p), namespace=namespace, ingress=name,
                    annotation=short, value=_one_line(value), status=rule.status,
                    severity=rule.severity, note=rule.note, source=source))
        if not blocks and _names_annotation(text):
            report.unread.append(_label(p))
    report.findings.sort(key=lambda f: (-SEVERITY_ORDER.index(f.severity), str(f.namespace),
                                        str(f.ingress), f.file, f.annotation))
    return report


def _listed(items: list[str]) -> list[str]:
    lines = [f"    {i}" for i in items[:MAX_LISTED]]
    if len(items) > MAX_LISTED:
        lines.append(f"    ... and {len(items) - MAX_LISTED} more (use --json for all)")
    return lines


def render_text(report: Report) -> str:
    audited = f"{report.ingresses} Ingress object(s)"
    if report.values_blocks:
        audited += f" and {report.values_blocks} annotation block(s) in Helm values or other YAML"
    out = [f"trafficlight audit --ingress: {audited} in {len(report.files)} file(s)"]
    if report.errors:
        out.append(f"  could not read {len(report.errors)} input(s):")
        out += _listed(report.errors)
    if report.skipped:
        out.append(f"  skipped {len(report.skipped)} templated file(s); Helm templates "
                   "are not YAML until rendered, so audit them with "
                   "`helm template <chart> | trafficlight audit --ingress -`:")
        out += _listed(report.skipped)
    if report.unread:
        out.append(f"  {len(report.unread)} file(s) name ingress-nginx annotations in a form "
                   "this audit does not read (a patch, a --set value, a string); check them by hand:")
        out += _listed(report.unread)
    if not report.findings:
        # Never print an all-clear for inputs that were not read.
        if not report.complete and not report.read:
            out.append("Nothing was audited.")
        elif not report.complete and not report.ingresses + report.values_blocks:
            out.append(f"No Ingress objects in the {report.read} file(s) that could be "
                       "read, but the result is incomplete: the inputs listed above "
                       "were not audited.")
        elif not report.complete:
            out.append(f"No risky annotations in the {audited} "
                       "that could be read, but the result is incomplete: the inputs "
                       "listed above were not audited.")
        elif not report.ingresses + report.values_blocks:
            out.append("No Ingress objects found, and no ingress-nginx annotations, so nothing "
                       "was checked. If a Helm chart creates your Ingresses, audit "
                       "`helm template <chart>` or `kubectl get ingress -A -o yaml` instead.")
        else:
            out.append("No annotations that need a migration decision.")
        return "\n".join(out)
    counts = {s: sum(f.severity == s for f in report.findings) for s in SEVERITY_ORDER}
    out.append("  " + "  ".join(f"{s}: {counts[s]}" for s in reversed(SEVERITY_ORDER)))
    out.append("")
    for f in report.findings:
        where = f"{f.file}: {f.ingress}" if f.source == "values" else f"{f.namespace}/{f.ingress}"
        out.append(f"[{f.severity.upper():8}] {where}  "
                   f"{f.annotation}={f.value!s}")
        out.append(f"           {f.status}: {f.note}")
    out.append("")
    if not report.complete:
        out.append("Incomplete: the inputs listed above were not audited.")
    if report.values_blocks:
        out.append("Helm values are read as written: chart defaults and other values files are "
                   "not merged in. `helm template` shows the final Ingress.")
    out.append("Static check only: it lists what needs a decision, it does not "
               "prove routing equivalence. Use `trafficlight diff` for that.")
    out.append(f"Gateway API statuses as of {GATEWAY_API_REF}.")
    return "\n".join(out)


def render_json(report: Report) -> str:
    return json.dumps({
        "gateway_api": GATEWAY_API_REF, "complete": report.complete,
        "files": report.files, "ingresses": report.ingresses,
        "values_blocks": report.values_blocks,
        "worst": report.worst(), "errors": report.errors,
        "skipped": report.skipped, "unread": report.unread,
        "findings": [asdict(f) for f in report.findings]}, indent=2)


def run(paths: list[str], as_json: bool, gate: str) -> int:
    """Exit 2 if any input could not be read (never pass silently), else 1
    when a finding is at or above the gate, else 0. Skipped templates and
    unread mentions are reported but do not change the exit code."""
    report = audit_files(paths)
    print(render_json(report) if as_json else render_text(report))
    if report.errors:
        return 2
    worst = report.worst()
    if gate != "none" and worst and \
            SEVERITY_ORDER.index(worst) >= SEVERITY_ORDER.index(gate):
        return 1
    return 0
