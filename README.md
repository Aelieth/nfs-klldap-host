# nfs-klldap-host

<p>
  <a href="https://github.com/Aelieth/nfs-klldap-host/actions/workflows/gate.yml">
    <img src="https://github.com/Aelieth/nfs-klldap-host/actions/workflows/gate.yml/badge.svg" alt="gate"/>
  </a>
  <a href="https://github.com/rust-secure-code/safety-dance/">
    <img src="https://img.shields.io/badge/unsafe-forbidden-success.svg" alt="Unsafe forbidden"/>
  </a>
  <a href="scripts/safety-dance.sh">
    <img src="https://img.shields.io/badge/dead__code-forbidden-success.svg" alt="dead_code forbidden"/>
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"/>
  </a>
</p>

**nfs-klldap-host 1.1** is an NFS server in one container, set up from its own web page. It works with [KLLDAP](https://github.com/Aelieth/klldap) for users, groups and Kerberos mounts, or on its own as a plain NFS server.

- One setup file, `nfs-klldap.conf`. The web page (WebUI) edits it for you.
- Browse folders and set owners, permissions and ACLs in the browser.
- Add and change shares without restarting the server.

<img
  src="share_preferences.png"
  alt="Share Permissions: directory tree and POSIX/ACL panel"
  width="75%"
/>

## Quick start

1. Get the image (amd64 and arm64):

   ```bash
   docker pull aelieth/nfs-klldap-host:1.1
   ```

2. Start it with [examples/docker-compose.yml](examples/docker-compose.yml). First set your own folders, remove the `build:` block, and set `image: aelieth/nfs-klldap-host:1.1`. No keytab file yet, or no KLLDAP? Remove the keytab line too.

   ```bash
   docker compose -f examples/docker-compose.yml up -d
   ```

   Or without compose:

   ```bash
   docker run -d \
     --name nfs-klldap \
     --network=host \
     --uts=host \
     --cap-add SYS_ADMIN --cap-add DAC_READ_SEARCH \
     -v /path/to/config:/config:z \
     -v /srv/nfs:/export:z \
     -v /path/to/ganesha-recovery:/var/lib/nfs/ganesha:z \
     aelieth/nfs-klldap-host:1.1
   ```

   If you already have a keytab file, add `-v /secure/krb5.keytab:/etc/krb5.keytab:ro`.

3. Run `docker logs nfs-klldap` (compose: `docker logs nfs-klldap-host`). Open the link in the line `Finish setup here:` and follow the page. See [First run](docs/run/README.md#first-run).
4. Add your shares under **System Settings → Shares**.

## What you need

- A folder on the Docker host for `/config`.
- `--network=host` and `--uts=host`.

With KLLDAP, also:

- KLLDAP's address as a DNS name, not an IP address. Forward and reverse DNS must work.
- A keytab with `nfs/<hostname>@REALM` for the short and the full host name. See [Keytab](docs/run/README.md#keytab).
- An account in KLLDAP for this server. The group `lldap_strict_readonly` lets it search and check in.
- Users and groups with POSIX numbers (`uidNumber`, `gidNumber`).
- Clocks that are in sync.

## Without KLLDAP

Answer **no** to KLLDAP during setup. This writes `standalone = true`.

- Owners and groups are plain numbers.
- Shares use `sys` security. A share set to a `krb5` mode is not served.
- Only `localhost` signs in to the WebUI.
- No keytab is needed.

You can add KLLDAP later in **System Settings**.

## KLLDAP's certificate

The WebUI shows the fingerprint of KLLDAP's certificate. Check it, then click **Trust this certificate**. See [Certificate](docs/ldap-integration.md#certificate).

## Shares

Use **System Settings → Shares**. **Save changes** applies them right away.

<img
  src="settings_shares.png"
  alt="System Settings Shares: share cards and live [[shares]] TOML"
  width="75%"
/>

In the setup file a share looks like this:

```toml
[[shares]]
name           = "users"
host_path      = "/media/users"      # the folder on the Docker host
container_path = "/export/users"     # the same folder inside the container
# pseudo_path  = "/users"            # what clients mount; default /<name>
```

All other options are explained in the setup file itself. ACLs are turned on by themselves where the filesystem can store them.

## The setup file

`/config/nfs-klldap.conf` is the only file you may need to edit. The first start writes it, with the usual options commented. A file that already exists is not replaced by the template. All other service files are made from it.

## Updates from KLLDAP

With KLLDAP 0.8.6 or later, a change to users or groups reaches this server in about half a minute. With older versions it takes about 3 minutes. The server also tells KLLDAP 0.8.6 or later which shares it has ([check-in](docs/run/README.md#check-in-with-klldap)).

## Upgrading from 1.0

See the [1.1 release notes](docs/release-notes-1.1.md).

## Documentation

| Doc | What is in it |
|-----|---------------|
| [Running and deployment](docs/run/README.md) | First run, keytab, settings, environment variables, problems |
| [Users, certificate, Kerberos](docs/ldap-integration.md) | How KLLDAP users reach the server |
| [Shares and Ganesha](docs/ganesha-architecture.md) | Paths, ACLs, reloads |
| [Client: Fedora Immutable](docs/client-fedora-immutable.md) | Mounting from Bazzite / Silverblue |
| [WebUI security model](nfs-klldap-ui/docs/security.md) | Who can do what |
| [WebUI design notes](nfs-klldap-ui/docs/ui-design.md) | For developers |
| [Testing](TESTING.md) | For developers |
| [Container internals](container/README.md) | For developers |
| [Ganesha packaging](container/ganesha/README.md) | `9.13-1+klldap4` |

## For developers

| Path | Role |
|------|------|
| `nfs-klldap-identity/` | Shared LDAP, Kerberos and user lookup code |
| `nfs-klldap-config/` | Checks the setup file, writes service files, supervises, user helper |
| `nfs-klldap-ui/` | WebUI |
| `container/` | Healthcheck, file watcher, `ganesha-ctl` |

```bash
make test          # build and test
make clippy        # lint
make gate          # everything that must pass before a merge
```

## License

MIT — see LICENSE.
