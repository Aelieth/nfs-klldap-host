# nfs-klldap-host 1.1

## What is new

- **Setup is one page.** The container log prints a `Finish setup here:` link.
- **Works without KLLDAP.** Choose it during setup, and add KLLDAP later in Settings if you like.
- **Trust KLLDAP's certificate with one click.** The WebUI shows its fingerprint.
- **Faster changes.** With KLLDAP 0.8.6 or later, user and group changes arrive in about half a minute.
- **Check-in.** The server tells KLLDAP 0.8.6 or later which shares it has.
- **Starts without KLLDAP running.** With a complete setup file, services start even while KLLDAP is down.
- **Realm** is taken from your keytab, in the same upper or lower case.
- The variable `NFS_KLLDAP_ALLOW_LDAP_DEGRADED` is gone. Remove it from your compose file.

## Upgrade from 1.0

1. If your compose file used `:Z` on `/config`, `/export`, or the Ganesha recovery volume, change `:Z` to `:z` so the recreated container can read its volumes on SELinux hosts.
2. Pull the image: `docker pull aelieth/nfs-klldap-host:1.1`
3. Recreate the container, keeping the same volumes. With compose: `docker compose up -d`
4. **One-time client remount:** 1.1 derives each share's NFS `Export_Id` stably from the share name instead of list position (so adding, removing, or reordering shares will no longer invalidate other mounts). Clients that were mounted against 1.0 should run a one-time `umount` and `mount` (or reboot) after the server moves to 1.1.
5. Open the WebUI and sign in.
6. Confirm KLLDAP's certificate in the notice on the front page. Your shares keep working meanwhile.

## Downgrading back to 1.0

If you sign in as `localhost` on 1.1 and later decide to roll back to 1.0, delete the `webui-password` file beside `nfs-klldap.conf` before starting 1.0 (1.1 upgrades local passwords to PBKDF2, which 1.0 cannot read), then set a fresh `localhost` password in 1.0.
