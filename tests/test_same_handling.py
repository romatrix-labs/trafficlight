# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""A new location that handles the request identically is not Critical."""

import pytest

from routesim import load_string
from routesim.equiv import compare_configs

API = """http { server { listen 80; server_name a.com; root /srv; %s
  location /api/ { client_max_body_size 20M; proxy_pass http://api:5050/api/; }
  location / { try_files $uri /index.html; add_header Cache-Control no-cache; }
} }"""


def pair(extra, base=""):
    return compare_configs(load_string(API % base), load_string(API % extra))


def d1(cmp):
    return [f for f in cmp.findings if f.cls in ("D1", "D6")]


UPLOAD = "location = /api/upload { client_max_body_size 200M; proxy_pass http://api:5050/%s; %s }"


def test_raising_one_upload_limit_passes_the_gate():
    cmp = pair(UPLOAD % ("api/upload", ""))
    assert [f.severity for f in d1(cmp)] == ["Low"]
    assert "same handling" in d1(cmp)[0].name
    assert "D10" in {f.cls for f in cmp.findings}      # the limit is still reported
    assert cmp.exit_code("high") == 0 and cmp.exit_code("low") == 1


CACHE = r"location ~* \.(js|css)$ { try_files $uri /index.html; expires 30d; }"


def test_a_caching_regex_that_steals_api_requests_is_critical():
    """/api/x.js stops reaching the API. The same edit is harmless once /api/
    is `^~`, which is exactly the difference the severity has to show."""
    cmp = pair(CACHE)
    assert any(f.severity == "Critical" and w.path.startswith("/api/")
               for f in cmp.findings for w in f.witnesses)
    assert cmp.exit_code("high") == 1


def test_caching_static_files_passes_the_gate_and_names_the_header():
    conf = API.replace("location /api/", "location ^~ /api/")
    cmp = compare_configs(load_string(conf % ""), load_string(conf % CACHE))
    assert {f.severity for f in d1(cmp)} == {"Low"}
    d9 = [f for f in cmp.findings if f.cls == "D9"]
    assert any("expires 30d" in f.after for f in d9)
    assert cmp.exit_code("high") == 0


@pytest.mark.parametrize("location", [
    UPLOAD % ("wrong/path", ""),                                  # other URI
    UPLOAD.replace("api:5050", "other:1") % ("api/upload", ""),    # other upstream
    UPLOAD % ("api/upload", "proxy_cache zone;"),                 # not compared
    UPLOAD % ("api/upload", "error_page 502 /x.html;"),           # unseen path
    UPLOAD % ("api/upload", "deny all;"),                         # not verified
    UPLOAD % ("api/upload", "auth_request /auth;"),
    "location = /api/upload { return 403; }",
    r"location ~* \.(js|css)$ { try_files $uri =404; expires 30d; }",
    r"location ~* \.(js|css)$ { root /other; try_files $uri /index.html; }",
    r"location ~* \.(js|css)$ { try_files $uri /index.html; internal; }",
])
def test_anything_else_that_changed_keeps_it_critical(location):
    cmp = pair(location)
    assert any(f.severity == "Critical" for f in cmp.findings)
    assert cmp.exit_code("high") == 1


def test_expires_inside_the_same_location_is_reported():
    """Previously invisible: the location is the same and nothing else moved."""
    a = "location /css/ { root /srv; }"
    b = "location /css/ { root /srv; expires 1d; }"
    cmp = pair(b, a)
    assert {f.cls for f in cmp.findings} == {"D9"}
    assert cmp.exit_code("high") == 0
