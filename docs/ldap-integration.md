# Users, certificate and Kerberos

For servers that use KLLDAP. A server with `standalone = true` uses none of this.

SSSD reads `uidNumber` and `gidNumber` from KLLDAP and gives them to the NFS server.

## What KLLDAP needs

| Entry | ObjectClass | Attributes |
|-------|-------------|------------|
| Users (`ou=people`) | `posixAccount` | `uid`, `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell` |
| Groups (`ou=groups`) | `posixGroup` | `cn`, `gidNumber` |

The numbers must match the owners of the files on disk. If this server's account may not search or check in, add it to the group `lldap_strict_readonly`.

## Certificate

KLLDAP's certificate is checked once you confirm it. The WebUI shows what to do on its front and overview pages.

| The WebUI shows | What to do |
|-----------------|------------|
| A fingerprint | Compare it, then **Trust this certificate** |
| "not being checked", with a certificate that is already good | **Turn on the check** |
| An unknown authority and a text box | Paste that authority's certificate, then **Trust this certificate** |

To compare the fingerprint, run this on the KLLDAP server, on the file the page names:

```bash
openssl x509 -in cert.pem -noout -fingerprint -sha256
```

What gets written in `[sssd]`:

- `ldap_tls_certificate`: the certificate you trusted. SSSD gets a file made from it.
- `ldap_tls_cacert`: for a public certificate, the image's own list. You can also point it at your own CA file; it wins over the line above.
- `ldap_tls_reqcert = "never"` turns the check off. Not recommended. Trusting a certificate removes this line.

`ldap://` without StartTLS is not encrypted and has no certificate. Use `ldaps://`.

## What is made from the setup file

`sssd.conf` comes from `[sssd]` and `ldap_uri`. You do not edit it. Defaults worth knowing:

| Setting | Default |
|---------|---------|
| `kllldap_ignored_attributes` | `true` |
| `ldap_schema` | `rfc2307bis` |
| `enumerate` | `false` (keep it off with KLLDAP) |
| `entry_cache_timeout` | `180` |
| `entry_negative_timeout` | `60` |
| Search bases | made from the realm, unless set |

## Changes in KLLDAP

| KLLDAP version | A change arrives in |
|----------------|---------------------|
| 0.8.6 or later | about half a minute (`directoryRevision`) |
| older | about 3 minutes |

To apply it now: `ganesha-ctl refresh-identity [user]`. It fails if any cache could not be cleared.

## Who is who

| Principal | Becomes |
|-----------|---------|
| `alice@REALM` | the KLLDAP user `alice`, with all her groups |
| `host/…`, `nfs/…`, `root/…` `@REALM` | a machine, uid/gid 0 |

A machine is not root on your shares: `root_squash` is the default, and `host/` is not in `Root_Kerberos_Principal = nfs, root`.

```bash
getent passwd alice && id alice
ganesha-ctl id-resolve 'alice@MY.REALM'
nfs-klldap-idhelper resolve 'host/myclient.example.com@MY.REALM'
ganesha-ctl id-check
```

Clients need `scripts/nfsidmap-client-helper` to show owner names ([client guide](client-fedora-immutable.md)).

## Problems

| You see | Likely cause |
|---------|--------------|
| `nobody` / 65534 | Missing POSIX numbers, or other numbers on disk |
| Permission denied with right numbers | Wrong file owner, or SELinux |
| Very large owner numbers on a client | Client is missing the helper above |
