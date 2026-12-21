# Grafana behind CILogon

The access layer FABRIC services put in front of Grafana: OpenResty serves Grafana at
`https://<host>/grafana/`, Vouch Proxy logs users in with CILogon, and a Lua check admits
only those whose FABRIC Core API roles include `facility-operators` or `facility-viewers`.

```
browser ──https──▶ OpenResty ──/grafana/──▶ Grafana
                     │  auth_request ──▶ Vouch Proxy ──▶ CILogon
                     └─ access_by_lua ──▶ uis.fabric-testbed.net /whoami, /people/{uuid}
```

These are files to copy, not code to import, like `minimal-server/`. They live here so a fix
is made once: the copies in fabric_api_mcp and the NSO diagnostic agent had both left the
Core API lookups' certificate unverified, an unauthenticated upstream that receives the
user's session cookie and decides who gets in.

## What's here

| File | Copy as is? | Purpose |
| :-- | :-- | :-- |
| `nginx/cilogon_auth.conf` | yes | Vouch endpoints, the 401 → login redirect, Core API lookups (certificate verified) |
| `nginx/grafana_locations.conf` | yes | `/grafana/` and its WebSocket, each behind Vouch and the role check |
| `nginx/grafana_role_check.lua` | edit `ALLOWED_ROLES` only | Core API role lookup, cached per cookie |
| `vouch/config_template` | yes | Vouch Proxy CILogon settings with placeholders |
| `render_vouch_config.sh` | yes | Writes `vouch/config` from the template and `.env` |
| `nginx/nginx.conf` | merge | The two `http` settings the snippets need: `resolver`, `lua_shared_dict role_cache` |
| `nginx/default.conf` | merge | A server block that includes the two snippets |
| `docker-compose.yml` | merge | The `grafana`, `vouch-proxy` and `nginx` services and their mounts |
| `env.example` | merge | Settings for `.env` |

The snippets proxy to the Compose service names `vouch-proxy:9090` and `grafana:3000`, so
the same files work in every deployment that keeps those names.

## Use it

```bash
cp -r examples/grafana-behind-cilogon/{nginx,vouch,render_vouch_config.sh} ../my-service/
cd ../my-service
# Merge docker-compose.yml, env.example and nginx/default.conf into your own.
./render_vouch_config.sh                 # after filling in .env
echo vouch/config >> .gitignore
docker compose up -d
```

`VOUCH_JWT_SECRET` must be FABRIC's shared Vouch JWT secret, and the cookie must stay
`fabric-service` on `fabric-testbed.net`: the role check forwards the cookie to the Core API,
which decodes it with that secret. With any other secret CILogon login succeeds and then
every user gets a 403. The render script refuses to run without it rather than invent one.

Then check: `curl -skI https://localhost/grafana/` answers `302` to `/login` without a
session. A `403` after a successful CILogon login means the user has neither role, or the
Core API lookup failed; `docker compose logs nginx | grep "role check"` says which.

## Rules the tests hold

`tests/test_grafana_cilogon_example.py` fails if:

- a Core API lookup stops verifying the certificate, or anything sets `proxy_ssl_verify off`;
- a `/grafana/` location loses `auth_request` or the role check;
- a Grafana location stops setting its forwarded headers (a location that sets any
  `proxy_set_header` inherits none from the server block);
- the Vouch template gains a real value in place of a placeholder;
- `render_vouch_config.sh` mishandles a secret containing `&`, `|`, `/` or quotes, or runs
  without `VOUCH_JWT_SECRET` (it must not generate one).
