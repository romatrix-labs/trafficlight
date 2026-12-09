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
