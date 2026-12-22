# Running and deployment

Start with the [quick start](../../README.md#quick-start). The services run as **root in the container**.

## docker-compose

See [examples/docker-compose.yml](../../examples/docker-compose.yml).

| Setting | Why |
|---------|-----|
| `network_mode: host` | Needed for NFS and Kerberos |
| `uts: host` | The host name must match the keytab |
| `/config` volume | Keeps your setup |
| `/export` volume | Your data |
| `ganesha-recovery` volume | Clients keep their open files when the container is recreated |
| `SYS_ADMIN` | Serving your folders |
| `DAC_READ_SEARCH` | Walking folders with strict permissions |

Do not set `user:`. Do not use user namespace remapping: the numbers on disk must be the same inside and outside. On SELinux, add `:z` to the persistent volumes (`/config`, `/export`, the Ganesha recovery dir) so a recreated container can read a volume an earlier one wrote (needed for upgrades); the keytab stays `:ro`. If you previously used `:Z` on 1.0, switch those mounts to `:z` before recreating the container so the new container is not locked out of its own volumes. Avoid mounting system directories such as `/media` with `:z` (prefer a dedicated data directory like `/srv/nfs`). If another host service (for example Samba) also serves the `/export` folder, `:z` relabels its files on disk and can break that service; keep `:z` as the default, but in that case drop `:z` on that mount and give the volume a shared SELinux label host-side instead (a `context=` mount option, or a label you manage yourself).

**Staging hooks (`source_path`):** the container image is kept minimal and does not bundle `rsync`. If you use a `post_generate_hook` to stage ACL shares from a `source_path`, run sync tooling from the host or mount/install the tool your hook calls.

## First run

1. Run `docker logs <name>`. Find `Finish setup here: https://<ip>:9630/setup?token=...`.
2. Open the link. Accept the browser warning about the WebUI's own certificate.
3. Say whether you use KLLDAP.
4. With KLLDAP: enter its address, press **Check** and confirm the certificate shown.
5. Enter the name and password of this server's account in KLLDAP. The keytab is found, or you choose the file. You can also do that later in Settings.
6. Choose a password for `localhost`, then press **Finish setup**.

Everything is checked first. If something is wrong, the page says what, and nothing is saved.

Lost the link? It works until setup is finished. Look in the log again.

**From a script:** see [the setup fields](../../nfs-klldap-ui/docs/ui-design.md#first-run-setup).

**Ready-made setup file:** if `/config/nfs-klldap.conf` is already complete, the services start with it, even while KLLDAP is down.

## Keytab

Needed with KLLDAP. It must hold `nfs/<short name>@REALM` and `nfs/<full name>@REALM`. If the host name is short, the full name is `{short}.{realm in lower case}`.

```bash
# host "aurora", realm EXAMPLE.COM
addprinc -randkey nfs/aurora@EXAMPLE.COM
addprinc -randkey nfs/aurora.example.com@EXAMPLE.COM
ktadd -k /tmp/keytab nfs/aurora@EXAMPLE.COM nfs/aurora.example.com@EXAMPLE.COM
```

Mount it at `/etc/krb5.keytab:ro` (mode 0600, owner root). A mounted keytab wins over an uploaded one. An uploaded one is kept as `/config/krb5.keytab`.

The realm is used as the keytab spells it, upper or lower case. Normally you set nothing.

## Check-in with KLLDAP

With KLLDAP 0.8.6 or later, the server tells KLLDAP its name and shares. KLLDAP's web address is found by itself over https. If it is not, set `klldap_web_url` in **System Settings → Core**. If KLLDAP says the account may not check in, add it to the group `lldap_strict_readonly`. The **Overview** page shows the last check-in.

## WebUI (port 9630)

HTTPS by default. Sign in as `localhost`, or as a KLLDAP user in the admin group (`lldap_admin` unless you change `webui_admin_group`). The user and the group need POSIX numbers.

| Page | What it does |
|------|--------------|
| `/` | Folders, owners, permissions, ACLs |
| `/settings` | Overview, settings, shares, raw setup file, Admin (restart, password, session length) |
| `/client-manifest.json` | Which shares use ACLs. No sign-in |

### Behind a reverse proxy

Set `[webui] tls = false` or `NFS_KLLDAP_WEBUI_TLS=off`.

```nginx
location / {
    proxy_pass http://127.0.0.1:9630;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

## Applying changes

| You changed | What to do |
|-------------|------------|
| Shares | **Save changes**. Applied at once, nobody is disconnected |
| Anything else | **System Settings → Admin → Restart and apply** |

From the command line:

```bash
docker kill -s HUP <name>    # shares only
docker kill -s USR1 <name>   # restart all services
```

## Cache profiles

Chosen per share under **System Settings → Shares**.

| Profile | Read | Write | For |
|---------|------|-------|-----|
| Default | 1 MiB | 1 MiB | General use |
| Read - Basic | 4 MiB | 4 MiB | Light to medium reading |
| Read - Heavy | 16 MiB | 8 MiB | Media |
| Mixed Use | 4 MiB | 4 MiB | Everyday read and write |
| Write - Heavy | 2 MiB | 16 MiB | Backups and uploads |

## Environment variables

You normally need none of these. A variable wins over the setup file.

| Variable | Default | Description |
|----------|---------|-------------|
| `NFS_CONFIG` | `/config/nfs-klldap.conf` | TOML path |
| `NFS_KLLDAP_LDAP_URI` | from file | LDAP(S) URI (DNS + port) |
| `NFS_KLLDAP_SSSD_LDAP_DEFAULT_BIND_DN` | from file | Bind DN |
| `NFS_KLLDAP_SSSD_LDAP_DEFAULT_AUTHTOK` | from file | Bind password |
| `NFS_KLLDAP_LLDAP_USER` / `_PW` | — | Compat aliases for bind DN/password |
| `NFS_KLLDAP_KERBEROS_REALM` | from keytab, else ldap_uri | Realm override |
| `NFS_KLLDAP_KLLDAP_WEB_URL` | found by itself | KLLDAP web address for check-in |
| `NFS_KLLDAP_KEYTAB_PATH` | `/etc/krb5.keytab` | Keytab location |
| `NFS_KLLDAP_SERVER_HOSTNAME` | container hostname | Keytab match; prefer `--uts=host` |
| `NFS_KLLDAP_STORAGE_CONTAINER_ROOT` | `/export` | Data mount inside container |
| `NFS_KLLDAP_GANESHA_DEFAULT_SECURITY` | `krb5p` | krb5p / krb5i / krb5 |
| `NFS_KLLDAP_MANAGEMENT_WEBUI_ADMIN_GROUP` | `lldap_admin` | WebUI admin group |
| `NFS_KLLDAP_SSSD_KLLLDAP_IGNORED_ATTRIBUTES` | `true` | Emit KLLDAP ignore blocks |
| `NFS_KLLDAP_SSSD_LDAP_TLS_REQCERT` | — | `never` turns the certificate check off (not recommended) |
| `NFS_KLLDAP_SSSD_LDAP_TLS_CACERT` | — | CA PEM path |
| `NFS_KLLDAP_SSSD_LDAP_ID_USE_START_TLS` | `false` | `ldap://` only |
| `NFS_KLLDAP_WEBUI_TLS` | on | `off` = plain HTTP for proxy |
| `NFS_KLLDAP_WEBUI_TLS_CERT` / `_KEY` | self-signed | Custom PEM paths |
| `NFS_KLLDAP_WEBUI_BIND` | `0.0.0.0:9630` | Listen address |

Operational:

| Variable | Default | Description |
|----------|---------|-------------|
| `LOG_FORMAT` | `text` | `text` or `json` |
| `SSSD_DEBUG_LEVEL` | — | Passed as `-d` to sssd |
| `GANESHA_DEBUG` | — | Emit DEBUG LOG block (troubleshooting) |
| `WATCHER_DEBOUNCE_SECONDS` | `2` | Conf-watcher debounce before SIGHUP |
| `HOST_NFS` / `NFS_KLLDAP_HOST_NFS` | `false` | Management sidecar (no ganesha.nfsd) |
| `NFS_KLLDAP_IDHELPER_REBULK_INTERVAL_SECS` | `180` | Timed reload of users and groups. `0` = no reloads and no change check |
| `NFS_KLLDAP_WEBUI_COOKIE_SECURE` | derived | Force non-Secure cookies |

## HOST_NFS mode

Use this if the Docker host runs NFS itself. The container gives you the WebUI and writes the export files, but starts no NFS server. Set `HOST_NFS=true`, or `[host] host_nfs = true` in the setup file.

```yaml
volumes:
  - /etc/ganesha:/etc/ganesha:rw   # the host's server reads these files; its SELinux label is host-managed (no :z)
  - /media/SSD-01:/export:rw,z
  - ./config:/config:rw,z
  - ./secrets/krb5.keytab:/etc/krb5.keytab:ro
environment:
  - HOST_NFS=true
```

The host's Ganesha needs the same `nfs/` keytab entries.

## Navahi network discovery

Shows shares in the file manager of Linux desktops on your network. **Off by default.** It uses NFSv3 with `sys` security, so use it only for shares that everyone on your network may see. Kerberos mounts are not affected. Client side: [client guide](../client-fedora-immutable.md).

1. Turn on `navahi_discovery` in **System Settings**, then **Restart and apply**.
2. Turn on `navahi_insecure` for each share to show. **Save changes** applies it.
3. Open the firewall: 5353/udp, 111, 20048/tcp, 2049/tcp.

## Problems

| You see | Check |
|---------|-------|
| DNS failure | `getent hosts <klldap name>` on the Docker host |
| Port not reachable | Port in `ldap_uri`, firewall, `nc -zv <host> <port>` |
| Account refused | Name and password; whether KLLDAP locked or limited the account |
| Certificate not trusted | Trust it on the WebUI's overview page |
| Certificate made out to another name | Use that name in `ldap_uri` |

```bash
docker logs <name>
docker exec <name> /container/healthcheck.sh
docker exec <name> verify-ganesha.sh
docker exec <name> ganesha-ctl id-check
docker exec <name> ganesha-ctl fs-warnings
```

More: [users, certificate and Kerberos](../ldap-integration.md).
