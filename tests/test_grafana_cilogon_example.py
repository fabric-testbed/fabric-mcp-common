"""examples/grafana-behind-cilogon: the access layer deployments copy in front of Grafana.

These are config files, not imported code, so a regression here is copied silently into
every deployment. The tests pin the properties that keep Grafana closed.
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

import pytest

EXAMPLE = pathlib.Path(__file__).resolve().parent.parent / "examples" / "grafana-behind-cilogon"
NGINX = EXAMPLE / "nginx"

pytestmark = pytest.mark.skipif(
    not EXAMPLE.is_dir(), reason="examples/grafana-behind-cilogon not present"
)


def _strip_comments(conf: str) -> str:
    return re.sub(r"#[^\n]*", "", conf)


def _locations(conf: str) -> dict:
    """Map each `location ... {` header to its body (the snippets have no nested blocks)."""
    conf = _strip_comments(conf)
    return {
        m.group(1).strip(): m.group(2)
        for m in re.finditer(r"location\s+([^{]+)\{(.*?)\n\}", conf, re.S)
    }


def _all_nginx() -> str:
    return "\n".join(_strip_comments(p.read_text()) for p in NGINX.glob("*.conf"))


class TestCoreApiLookups:
    def test_both_lookups_verify_the_certificate(self):
        lookups = {
            k: v for k, v in _locations((NGINX / "cilogon_auth.conf").read_text()).items()
            if "uis.fabric-testbed.net" in v
        }

        assert len(lookups) == 2, lookups.keys()
        for name, body in lookups.items():
            assert "proxy_ssl_verify on;" in body, name
            assert "proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;" in body, name
            assert "proxy_ssl_name uis.fabric-testbed.net;" in body, name
            assert "internal;" in body, name

    def test_verification_is_never_turned_off(self):
        assert not re.search(r"proxy_ssl_verify\s+off", _all_nginx())

    def test_the_people_lookup_accepts_only_a_uuid(self):
        names = _locations((NGINX / "cilogon_auth.conf").read_text())
        people = next(k for k in names if "_core_api_people" in k)

        assert "[0-9a-fA-F-]+" in people


class TestGrafanaLocations:
    def test_every_grafana_location_requires_vouch_and_the_role_check(self):
        locations = _locations((NGINX / "grafana_locations.conf").read_text())

        assert set(locations) == {"/grafana/", "/grafana/api/live/"}
        for name, body in locations.items():
            assert "auth_request /validate;" in body, name
            assert "access_by_lua_file /etc/nginx/lua/grafana_role_check.lua;" in body, name

    def test_every_grafana_location_sets_its_own_forwarded_headers(self):
        for name, body in _locations((NGINX / "grafana_locations.conf").read_text()).items():
            for header in ("Host", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto"):
                assert re.search(rf"proxy_set_header\s+{header}\s", body), (name, header)

    def test_no_other_file_proxies_to_grafana(self):
        for path in NGINX.glob("*.conf"):
            if path.name != "grafana_locations.conf":
                assert "grafana:3000" not in _strip_comments(path.read_text()), path.name


class TestRoleCheck:
    def test_allowed_roles(self):
        lua = (NGINX / "grafana_role_check.lua").read_text()
        block = re.search(r"local ALLOWED_ROLES = \{(.*?)\}", lua, re.S).group(1)

        assert set(re.findall(r'\["([^"]+)"\]\s*=\s*true', block)) == {
            "facility-operators",
            "facility-viewers",
        }

    def test_it_denies_unless_a_role_matches(self):
        lua = (NGINX / "grafana_role_check.lua").read_text()

        assert lua.rstrip().endswith('return deny(300, "user ", uuid, " has no allowed role")')

    def test_the_http_block_provides_what_the_snippets_need(self):
        conf = (NGINX / "nginx.conf").read_text()

        assert "lua_shared_dict role_cache" in conf
        assert re.search(r"^\s*resolver\s", conf, re.M)


class TestVouch:
    def test_the_template_holds_placeholders_only(self):
        template = (EXAMPLE / "vouch" / "config_template").read_text()

        assert re.search(r"^\s*client_id: CILOGON_CLIENT_ID$", template, re.M)
        assert re.search(r"^\s*client_secret: CILOGON_CLIENT_SECRET$", template, re.M)
        assert re.search(r"^\s*secret: VOUCH_JWT_SECRET$", template, re.M)

    @pytest.mark.skipif(not (shutil.which("bash") and shutil.which("openssl")), reason="needs bash and openssl")
    def test_render_writes_values_verbatim(self, tmp_path):
        shutil.copy(EXAMPLE / "render_vouch_config.sh", tmp_path)
        (tmp_path / "vouch").mkdir()
        shutil.copy(EXAMPLE / "vouch" / "config_template", tmp_path / "vouch")
        (tmp_path / ".env").write_text(
            "VOUCH_HOSTNAME=svc.example.org\n"
            "CILOGON_CLIENT_ID=cilogon:/client_id/abc\n"
            "CILOGON_CLIENT_SECRET=\"s3cr&t|x/y\"\n"
            "VOUCH_JWT_SECRET=shared&jwt|secret\n"
        )

        subprocess.run(["bash", str(tmp_path / "render_vouch_config.sh")], check=True, capture_output=True)
        config = (tmp_path / "vouch" / "config").read_text()

        assert "client_id: cilogon:/client_id/abc\n" in config
        assert "client_secret: s3cr&t|x/y\n" in config
        assert "domain: fabric-testbed.net\n" in config
        assert "callback_url: https://svc.example.org/auth\n" in config
        assert "        secret: shared&jwt|secret\n" in config
        for placeholder in ("CILOGON_", "VOUCH_"):
            assert placeholder not in config

    @pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
    def test_render_refuses_placeholder_values(self, tmp_path):
        shutil.copy(EXAMPLE / "render_vouch_config.sh", tmp_path)
        (tmp_path / "vouch").mkdir()
        shutil.copy(EXAMPLE / "vouch" / "config_template", tmp_path / "vouch")
        shutil.copy(EXAMPLE / "env.example", tmp_path / ".env")

        result = subprocess.run(["bash", str(tmp_path / "render_vouch_config.sh")], capture_output=True, text=True)

        assert result.returncode != 0 and "CILOGON_CLIENT_ID" in result.stderr
        assert not (tmp_path / "vouch" / "config").exists()

    @pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
    def test_render_never_invents_the_jwt_secret(self, tmp_path):
        """The Core API decodes the cookie with FABRIC's shared secret; a made-up one locks everyone out."""
        shutil.copy(EXAMPLE / "render_vouch_config.sh", tmp_path)
        (tmp_path / "vouch").mkdir()
        shutil.copy(EXAMPLE / "vouch" / "config_template", tmp_path / "vouch")
        (tmp_path / ".env").write_text(
            "VOUCH_HOSTNAME=svc.example.org\nCILOGON_CLIENT_ID=id\nCILOGON_CLIENT_SECRET=secret\nVOUCH_JWT_SECRET=\n"
        )

        result = subprocess.run(["bash", str(tmp_path / "render_vouch_config.sh")], capture_output=True, text=True)

        assert result.returncode != 0 and "VOUCH_JWT_SECRET" in result.stderr
        assert not (tmp_path / "vouch" / "config").exists()
        assert "openssl rand" not in (EXAMPLE / "render_vouch_config.sh").read_text()

    def test_the_cookie_is_the_one_the_core_api_reads(self):
        template = (EXAMPLE / "vouch" / "config_template").read_text()

        assert re.search(r"^\s*name: fabric-service$", template, re.M)
