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

1. Pull the image: `docker pull aelieth/nfs-klldap-host:1.1`
2. Recreate the container, keeping the same volumes. With compose: `docker compose up -d`
3. Open the WebUI and sign in.
4. Confirm KLLDAP's certificate in the notice on the front page. Your shares keep working meanwhile.
