# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""`audit --ingress`: annotations with no clean Gateway API equivalent."""

import json

from routesim.ingress_audit import audit_files
from routesim.trafficlight import main

ING = """\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {name}
  namespace: shop
  annotations:
{ann}
spec: {{}}
"""


def write(tmp_path, name, ann):
    body = "\n".join(f"    {k}: {v!r}" for k, v in ann.items())
    p = tmp_path / f"{name}.yaml"
    p.write_text(ING.format(name=name, ann=body))
    return str(p)


def by_key(report):
    return {f.annotation: f for f in report.findings}


def test_flags_snippets_and_allowlists_as_critical(tmp_path):
    p = write(tmp_path, "api", {
        "nginx.ingress.kubernetes.io/configuration-snippet": "more_set_headers X: y;",
        "nginx.ingress.kubernetes.io/whitelist-source-range": "10.0.0.0/8"})
    f = by_key(audit_files([p]))
    assert f["configuration-snippet"].severity == "critical"
    assert f["whitelist-source-range"].severity == "critical"


def test_rewrite_with_capture_group_is_risky_but_plain_rewrite_is_not(tmp_path):
    a = write(tmp_path, "a", {"nginx.ingress.kubernetes.io/rewrite-target": "/$2"})
    b = write(tmp_path, "b", {"nginx.ingress.kubernetes.io/rewrite-target": "/"})
    assert by_key(audit_files([a]))["rewrite-target"].severity == "critical"
    assert "rewrite-target" not in by_key(audit_files([b]))


def test_clean_annotations_and_other_prefixes_are_ignored(tmp_path):
    p = write(tmp_path, "c", {
        "nginx.ingress.kubernetes.io/canary-weight": "10",
        "cert-manager.io/cluster-issuer": "letsencrypt"})
    assert audit_files([p]).findings == []


def test_unknown_annotation_is_reported(tmp_path):
    p = write(tmp_path, "d", {"nginx.ingress.kubernetes.io/brand-new-thing": "x"})
    assert by_key(audit_files([p]))["brand-new-thing"].severity == "medium"


def test_non_ingress_documents_and_lists(tmp_path):
    p = tmp_path / "multi.yaml"
    p.write_text("kind: Service\nmetadata: {name: s}\n---\n"
                 "kind: List\nitems:\n- kind: Ingress\n  metadata:\n    name: x\n"
                 "    annotations:\n      nginx.ingress.kubernetes.io/auth-url: http://a\n")
    r = audit_files([str(p)])
    assert r.ingresses == 1 and r.findings[0].annotation == "auth-url"


def test_cli_gate_and_json(tmp_path, capsys):
    p = write(tmp_path, "e", {"nginx.ingress.kubernetes.io/proxy-body-size": "25m"})
    assert main(["audit", "--ingress", p]) == 0            # medium < high
    assert main(["audit", "--ingress", p, "--gate", "medium"]) == 1
    capsys.readouterr()
    main(["audit", "--ingress", p, "--json", "--gate", "none"])
    data = json.loads(capsys.readouterr().out)
    assert data["worst"] == "medium" and data["ingresses"] == 1


def test_bad_yaml_is_an_error_not_a_crash(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("kind: [unclosed")
    assert main(["audit", "--ingress", str(p)]) == 2


def test_shopfront_example_matches_ground_truth():
    r = audit_files(["examples/shopfront/01-legacy-ingress-nginx.yaml"])
    f = by_key(r)
    assert f["rewrite-target"].severity == "critical"      # D1
    assert f["canary-by-cookie"].severity == "critical"    # D2
    assert "use-regex" in f                                # D3
    assert "canary-by-header-pattern" in f                 # D4
    assert "app-root" in f                                 # D5
    assert "proxy-body-size" in f                          # D6


def test_backend_protocol_is_downgraded_under_ssl_passthrough(tmp_path):
    p = write(tmp_path, "kafka", {
        "nginx.ingress.kubernetes.io/ssl-passthrough": "true",
        "nginx.ingress.kubernetes.io/backend-protocol": "HTTPS"})
    f = by_key(audit_files([p]))
    assert f["backend-protocol"].severity == "low"
    assert "BackendTLSPolicy" in f["backend-protocol"].note
    assert f["ssl-passthrough"].severity == "medium"


def test_backend_protocol_without_passthrough_is_unchanged(tmp_path):
    p = write(tmp_path, "grpc", {"nginx.ingress.kubernetes.io/backend-protocol": "GRPC"})
    assert by_key(audit_files([p]))["backend-protocol"].severity == "medium"


def test_grpc_backend_protocol_under_passthrough_stays_medium(tmp_path):
    p = write(tmp_path, "g", {
        "nginx.ingress.kubernetes.io/ssl-passthrough": "true",
        "nginx.ingress.kubernetes.io/backend-protocol": "GRPCS"})
    assert by_key(audit_files([p]))["backend-protocol"].severity == "medium"


def test_labels_track_current_gateway_api(tmp_path, capsys):
    p = write(tmp_path, "cur", {
        "nginx.ingress.kubernetes.io/ssl-passthrough": "true",
        "nginx.ingress.kubernetes.io/enable-cors": "true"})
    f = by_key(audit_files([p]))
    assert "Experimental" not in f["ssl-passthrough"].note   # TLSRoute GA in v1.5
    assert "Experimental" not in f["enable-cors"].note       # CORS GA in v1.5
    main(["audit", "--ingress", p, "--json", "--gate", "none"])
    assert json.loads(capsys.readouterr().out)["gateway_api"] == "v1.7.0"


def test_passthrough_false_is_not_reported(tmp_path):
    p = write(tmp_path, "off", {"nginx.ingress.kubernetes.io/ssl-passthrough": "false"})
    assert audit_files([p]).findings == []


# --- inputs: folders, globs, stdin, templates (0.2.1) -----------------------

def test_folder_is_walked_and_hidden_folders_are_skipped(tmp_path):
    (tmp_path / "apps" / "shop").mkdir(parents=True)
    (tmp_path / ".git").mkdir()
    write(tmp_path / "apps" / "shop", "api", {"nginx.ingress.kubernetes.io/auth-url": "http://a"})
    (tmp_path / "apps" / "web.yml").write_text(ING.format(
        name="web", ann="    nginx.ingress.kubernetes.io/whitelist-source-range: '10.0.0.0/8'"))
    write(tmp_path / ".git", "ignored", {"nginx.ingress.kubernetes.io/server-snippet": "x"})
    (tmp_path / "README.md").write_text("not yaml")
    r = audit_files([str(tmp_path)])
    assert r.ingresses == 2 and r.complete
    assert {f.annotation for f in r.findings} == {"auth-url", "whitelist-source-range"}


def test_glob_pattern_is_expanded_even_when_the_shell_does_not(tmp_path):
    write(tmp_path, "a", {"nginx.ingress.kubernetes.io/auth-url": "http://a"})
    write(tmp_path, "b", {"nginx.ingress.kubernetes.io/limit-rps": "5"})
    assert audit_files([str(tmp_path / "*.yaml")]).ingresses == 2
    assert audit_files([str(tmp_path / "*.nothing")]).errors


def test_stdin_takes_kubectl_list_output(monkeypatch, capsys):
    import io
    doc = ("apiVersion: v1\nkind: List\nitems:\n- apiVersion: networking.k8s.io/v1\n"
           "  kind: Ingress\n  metadata:\n    name: live\n    namespace: prod\n"
           "    annotations:\n      nginx.ingress.kubernetes.io/configuration-snippet: x\n")
    monkeypatch.setattr("sys.stdin", io.StringIO(doc))
    assert main(["audit", "--ingress", "-"]) == 1
    assert "prod/live  configuration-snippet" in capsys.readouterr().out


def test_helm_template_is_skipped_not_an_error(tmp_path, capsys):
    p = tmp_path / "ingress.yaml"
    p.write_text("{{- if .Values.ingress.enabled }}\napiVersion: networking.k8s.io/v1\n"
                 "kind: Ingress\nmetadata:\n  annotations:\n"
                 "    {{- toYaml .Values.ingress.annotations | nindent 4 }}\n{{- end }}\n")
    r = audit_files([str(p)])
    assert r.skipped and not r.errors and not r.complete
    assert main(["audit", "--ingress", str(p)]) == 0
    out = capsys.readouterr().out
    assert "helm template" in out
    assert "No annotations that need a migration decision" not in out


def test_unreadable_input_never_prints_an_all_clear(tmp_path, capsys):
    assert main(["audit", "--ingress", str(tmp_path / "missing.yaml")]) == 2
    out = capsys.readouterr().out
    assert "Nothing was audited" in out
    assert "No annotations that need a migration decision" not in out


def test_partial_read_exits_2_and_says_incomplete(tmp_path, capsys):
    good = write(tmp_path, "ok", {"nginx.ingress.kubernetes.io/canary-weight": "10"})
    bad = tmp_path / "bad.yaml"
    bad.write_text("kind: [unclosed")
    assert main(["audit", "--ingress", good, str(bad)]) == 2
    out = capsys.readouterr().out
    assert "incomplete" in out.lower()
    assert "No annotations that need a migration decision" not in out


def test_folder_without_ingress_says_so(tmp_path, capsys):
    (tmp_path / "svc.yaml").write_text("kind: Service\nmetadata: {name: s}\n")
    assert main(["audit", "--ingress", str(tmp_path)]) == 0
    assert "No Ingress objects found" in capsys.readouterr().out


def test_empty_stdin_is_an_error_not_a_pass(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["audit", "--ingress", "-"]) == 2
    assert "standard input was empty" in capsys.readouterr().out


def test_partly_templated_folder_reports_what_was_read(tmp_path, capsys):
    (tmp_path / "svc.yaml").write_text("kind: Service\nmetadata: {name: s}\n")
    (tmp_path / "ing.yaml").write_text("{{- if .Values.x }}\nkind: Ingress\n{{- end }}\n")
    assert main(["audit", "--ingress", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "No Ingress objects in the 1 file(s) that could be read" in out
    assert "Nothing was audited" not in out


def test_multiline_values_are_shown_on_one_line(tmp_path):
    p = tmp_path / "snip.yaml"
    p.write_text("kind: Ingress\nmetadata:\n  name: s\n  annotations:\n"
                 "    nginx.ingress.kubernetes.io/configuration-snippet: |\n"
                 "      more_set_headers \"A: b\";\n      more_set_headers \"C: d\";\n")
    f = by_key(audit_files([str(p)]))["configuration-snippet"]
    assert "\n" not in f.value and f.value.endswith("...")


def test_catalogue_covers_every_ingress_nginx_annotation():
    """Every annotation ingress-nginx v1.15.1 defines (docs and code) must
    have a rule: an unknown annotation is only ever reported as 'check by
    hand', which under-rates security controls such as allowlist-source-range."""
    from pathlib import Path
    from routesim.ingress_audit import CATALOGUE
    names = Path(__file__).with_name("ingress_nginx_v1.15.1_annotations.txt").read_text().split()
    assert len(names) > 130
    missing = sorted(set(names) - set(CATALOGUE))
    assert not missing, missing


def test_newer_allowlist_name_is_critical(tmp_path):
    p = write(tmp_path, "ip", {"nginx.ingress.kubernetes.io/allowlist-source-range": "10.0.0.0/8"})
    assert by_key(audit_files([p]))["allowlist-source-range"].severity == "critical"


# --- an absolute rewrite-target is a redirect --------------------------------

RT = "nginx.ingress.kubernetes.io/rewrite-target"


def redirect(tmp_path, target, *paths):
    import yaml
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump({
        "kind": "Ingress", "metadata": {"name": "old-url", "annotations": {RT: target}},
        "spec": {"rules": [{"host": "old.example", "http": {
            "paths": [{"path": x, "pathType": "ImplementationSpecific"} for x in paths]}}]}}))
    return by_key(audit_files([str(p)]))["rewrite-target"]


def test_redirect_that_keeps_the_path_does_not_block(tmp_path):
    for target, path in (("https://new.example/$1", "/(.*)"),
                         ("http://new.example/$1", "/(.*)"),
                         ("$scheme://new.example/$1", "/(.*)"),
                         ("https://new.example/docs/$1", "/help/(.*)"),
                         ("https://new.example/$2", "/app(/|$)(.*)")):
        f = redirect(tmp_path, target, path)
        assert (f.severity, "302 redirect" in f.note) == ("medium", True), (target, path)


def test_redirect_to_one_fixed_url_is_not_called_a_rewrite(tmp_path):
    f = redirect(tmp_path, "https://new.example/moved", "/")
    assert f.severity == "medium" and "RequestRedirect" in f.note


def test_redirect_with_other_captures_still_blocks(tmp_path):
    for target, paths in (("https://new.example/$2/$1", ["/([a-z]+)/(.*)"]),
                          ("https://new.example/$1", ["/v[0-9]+/(.*)"]),
                          ("https://new.example/$1", ["/app(/|$)(.*)"]),   # $1 is the slash
                          ("https://$1.example/", ["/(.*)"]),
                          ("https://new.example/$1", ["/(.*)", "/x/([0-9]+)"]),
                          ("https://new.example/$1", [])):
        assert redirect(tmp_path, target, *paths).severity == "high", (target, paths)


def test_path_that_only_contains_a_url_is_still_a_rewrite(tmp_path):
    assert redirect(tmp_path, "/https://x/$1", "/(.*)").severity == "critical"


# --- annotations outside Ingress objects -------------------------------------

VALUES = """\
ingress:
  enabled: true
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
    nginx.ingress.kubernetes.io/rewrite-target: /$1
  hosts:
    - host: shop.example
      paths: [{path: "/(.*)"}]
"""


def test_helm_values_are_audited(tmp_path, capsys):
    p = tmp_path / "values.yaml"
    p.write_text(VALUES)
    r = audit_files([str(p)])
    f, = r.findings
    assert (r.ingresses, r.values_blocks, f.source, f.ingress, f.severity) == \
        (0, 1, "values", "ingress", "critical")
    assert main(["audit", "--ingress", str(p)]) == 1
    assert "values.yaml: ingress" in capsys.readouterr().out


def test_values_redirect_uses_the_paths_beside_it(tmp_path):
    p = tmp_path / "values.yaml"
    p.write_text(VALUES.replace(": /$1", ": https://new.example/$1"))
    assert by_key(audit_files([str(p)]))["rewrite-target"].severity == "medium"


def test_values_inside_argocd_applications(tmp_path):
    p = tmp_path / "app.yaml"
    body = "".join("        " + line + "\n" for line in VALUES.splitlines())
    p.write_text("kind: Application\nspec:\n  source:\n    helm:\n      values: |\n" + body)
    f, = audit_files([str(p)]).findings
    assert f.ingress == "spec.source.helm.values.ingress"


def test_ingress_inside_values_is_an_ingress(tmp_path):
    p = tmp_path / "values.yaml"
    p.write_text("extraObjects:\n  - kind: Ingress\n    metadata:\n      name: extra\n"
                 "      annotations: {nginx.ingress.kubernetes.io/server-snippet: x}\n")
    r = audit_files([str(p)])
    assert (r.ingresses, r.values_blocks, r.findings[0].ingress) == (1, 0, "extra")


def test_kind_in_an_allow_list_is_not_an_ingress(tmp_path):
    p = tmp_path / "project.yaml"
    p.write_text("kind: AppProject\nspec:\n  allowed:\n    - {group: networking.k8s.io, kind: Ingress}\n")
    assert audit_files([str(p)]).ingresses == 0


def test_aliases_and_cycles_are_safe(tmp_path):
    p = tmp_path / "values.yaml"
    p.write_text("common: &c\n  nginx.ingress.kubernetes.io/server-snippet: x\n"
                 "a: {annotations: *c}\nb: {annotations: *c}\nloop: &l\n  self: *l\n")
    assert {f.ingress for f in audit_files([str(p)]).findings} == {"common", "a", "b"}


def test_gotmpl_values_in_a_folder_are_read_or_listed(tmp_path):
    (tmp_path / "a.yaml.gotmpl").write_text(VALUES)
    (tmp_path / "b.yaml.gotmpl").write_text("{{ if .x }}\n" + VALUES + "{{ end }}\n")
    (tmp_path / "c.yaml.gotmpl").write_text("a: [\n")   # not YAML until rendered
    r = audit_files([str(tmp_path)])
    assert (r.values_blocks, len(r.skipped), r.errors) == (1, 2, [])
    assert not r.complete


def test_annotations_in_an_unread_form_are_never_an_all_clear(tmp_path, capsys):
    for text in ("- op: add\n  path: /metadata/annotations/nginx.ingress.kubernetes.io~1rewrite-target\n  value: /$1\n",
                 "set:\n  - name: ingress.annotations.nginx\\.ingress\\.kubernetes\\.io/rewrite-target\n    value: /$1\n"):
        p = tmp_path / "patch.yaml"
        p.write_text(text)
        r = audit_files([str(p)])
        assert r.unread and not r.complete
        assert main(["audit", "--ingress", str(p)]) == 0
        out = capsys.readouterr().out
        assert "check them by hand" in out and "incomplete" in out


def test_commented_annotations_are_ignored(tmp_path):
    p = tmp_path / "values.yaml"
    p.write_text("ingress:\n  # nginx.ingress.kubernetes.io/rewrite-target: /$1\n  enabled: false\n")
    r = audit_files([str(p)])
    assert r.complete and not r.findings


def test_nothing_found_says_nothing_was_checked(tmp_path, capsys):
    p = tmp_path / "svc.yaml"
    p.write_text("kind: Service\n")
    assert main(["audit", "--ingress", str(p)]) == 0
    assert "nothing was checked" in capsys.readouterr().out
