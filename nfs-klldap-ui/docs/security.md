# Security Model

**Purpose:** WebUI mutation boundary and container deployment assumptions.

The WebUI runs as **root in the container** and mutates bind-mounted `host_path` trees via `privileged.rs` (std/nix APIs, no shell).

## Deployment assumptions

- **Host networking** so Ganesha CLIENT records use host-reachable addresses (not Docker bridge).
- **`uts: host`** for Kerberos NFS principal hostname match.
- Caps `SYS_ADMIN` + `DAC_READ_SEARCH` (see `examples/docker-compose.yml`, [docs/run/README.md](../../docs/run/README.md)).
- Real root (0600 sssd.conf, port 2049, arbitrary numeric UIDs). No userns-remap / rootless uid shift — on-disk owners must match LLDAP numbers on the host.

## Access

| Topic | Rule |
|-------|------|
| First run | The container log has one link with a token. Opening it gives that browser a cookie for one hour. Setup and the first localhost password need it, or an admin's session |
| Account at first run | KLLDAP's certificate is checked or confirmed first, then the account's password is sent |
| End of setup | A finished setup refuses every `/setup` route, only the status still answers. Finishing setup, or setting the localhost password later, ends the token and the cookies |
| Sign-in | localhost password, or a POSIX account in the POSIX group `webui_admin_group`. An unknown user and a wrong password get one answer; other causes are named after the password was right. The log has the real reason |
| Repeated failures | After 5 tries the next one waits 2 to 30 seconds, for each client address and user name. A proxy on this machine must send `X-Forwarded-For`. Behind a proxy on another machine all visitors count as one client |
| Membership | Looked up again during a session, at most every 5 minutes and only before a change. A definite "not a member" ends the session; no answer does not |
| Changes | Must come from our own pages: `Sec-Fetch-Site`, else `Origin` against `Host` or `X-Forwarded-Host`, else a `SameSite=Strict` cookie that our pages set. Requests without browser headers (scripts) pass |
| Stored bind password | Only used with the saved `ldap_uri`. A new address needs the password typed again |
| Private files | `nfs-klldap.conf`, `webui-password`, `webui-sessions` and `webui-setup` are written as 0600 from the start |

## Mutation gates

| Gate | Rule |
|------|------|
| Allow-list | Only under configured share roots (`FsManager`) |
| Symlinks | No WalkDir descent (`follow_links(false)`); symlink inodes skipped |
| setuid | Refused; setgid/sticky allowed on directories |
| uid/gid 0 | First-class owner (nobody/anonymous under root_squash) |
| Directory mode | Server fuses r→x per dir entry; client may submit x-less |
| File mode | Explicit triad only; special bits refused |
| Scope | `ApplyScope` bounds recursive reach |
| ACL capability | `/acl-apply` and `/apply` with `acl_ops` re-probe the selected node's mount — NOACL/incapable refuse ACL writes |
| ACL batch | Parse + gate + LDAP-resolve before any mutation; one bad op rejects the whole apply |

See `fs.rs` and `privileged.rs`.
