# nfs-klldap-ui

Axum + HTMX WebUI (container port **9630**). First run: open the setup link from the container log ([First run](../docs/run/README.md#first-run)), then sign in. Edits `nfs-klldap.conf` and applies chown/chmod/ACL on allow-listed trees.

**Create inheritance:** there is no `umask` setting. Use default ACL **Inherit** tab + setgid. See [docs/ganesha-architecture.md](../docs/ganesha-architecture.md).

## Surfaces

| Path | Role |
|------|------|
| `/setup` | First-run setup, until it is finished |
| `/` | Tree + detached permission panel (dirs + files) |
| `/settings` | TOML / shares / Admin (restart, password, sessions) |
| `/client-manifest.json` | Public share ACL class list (no session) |

- Tree: one-level lazy `/tree`; dirs first; symlinks excluded.
- ACL panel only when the share **effectively** serves ACLs (explicit or auto-promoted + capable FS).
- Shares save → SIGHUP graceful apply (no WebUI bounce). **Restart and apply** → SIGUSR1 full recycle.

## Modules

| Module | Role |
|--------|------|
| `ldap.rs` | Directory queries via shared identity resolver |
| `fs.rs` | Allow-list, listing, POSIX/ACL apply walks |
| `web/` | Handlers: auth, tree, settings, setup, ACL, certificate |
| `check_in.rs` | Reports the shares to KLLDAP |
| `auth.rs` | Sessions + localhost `webui-password` |
| `sign_in.rs` | Directory sign-in and its messages |
| `setup_access.rs` | First-run token and cookie |
| `throttle.rs` | Slows down repeated failures |
| `privileged.rs` | chown/chmod/setfacl boundary |

```bash
cargo build -p nfs-klldap-ui --release --bin nfs-klldap-ui
```

Further: [docs/security.md](docs/security.md), [docs/ui-design.md](docs/ui-design.md), root [README.md](../README.md), [TESTING.md](../TESTING.md).
