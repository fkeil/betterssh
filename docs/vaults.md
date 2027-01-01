# Vault providers for bssh

Research date: 2026-12-30. Vendor facts come from the linked documentation or vendor/server source as
fetched on that day. Blood facts come from a read-only clone of `blood-src` (v0.0.26). Nothing was
executed against a real or local vault. Anything not confirmed is marked **unconfirmed**.

**What is built (stages 1 to 3, 2026-12-30):** the common base, HTTPS (0.5), `bssh vault add | list | test | remove | favourite` with the keychains
of Linux and Windows, Infisical and Vaultwarden (V1 accounts) for reading and creating, `save key | password | api`, `keygen`, a new key
after a login with a password that goes into a vault and comes from there at the next login, KeePass files for reading with `link` (4), `scan` and import with
the offer to delete the original (7.5, 7.7), stored passwords (10.1, 10.2, 10.6), and Keeper with all of that, through `bssh-ksm` (2.8). Paragraphs that begin with **Built:** say how it is.
Not built yet: replacing and changing what is in a vault, adding a target to an item, the main vault, everything of section 11 that touches a vault.
All tests ran against small servers of our own that behave as the public source of Infisical and of Vaultwarden 1.37.5 and 1.38.0 says, and with KeePass files
that a script of our own writes. For Keeper there is a server of our own that Keeper's own SDKs for Python and Rust agree with (2.9). Outside of the test suite bssh also got 18 sample files of the open source projects keepass-rs and KeePassXC (4.6).
**What only a real server can show has not been tried yet.**

Sections 0 to 6 cover reading; 7 registration, saving, import and scanning; 8 saved targets; 9 the host
list; 10 password login and switching to a key; 11 multi-factor authentication.

**Later decisions:** the user picks the destination vault for each saved credential (an optional favourite,
no fixed default); choosing Infisical shows once that the server can read it; the bssh server accepts a
password for first contact and then offers to register a key; MFA is optional.

## 0. Common ground

### 0.1 The trait and what it cannot express

`VaultProvider` has `load_private_key(resource_id)`, `load_secret(resource_id)` and `zeroize(slice)`.
Two consequences:

- **Passphrase-protected keys.** `load_private_key` should return the key bytes as stored. The SSH key
  parser decrypts them, and asks for the passphrase by prompt or through a second `load_secret` call.
  **Built:** the parser gets the bytes as stored and asks on the terminal.
- **SSH agents.** Bitwarden desktop, Keeper desktop, 1Password and KeePassXC can all serve keys through
  the ssh-agent protocol, so the private key never enters bssh. An agent signs, it does not return
  bytes, so it cannot be a `VaultProvider`. **Recommendation:** add a separate `Signer` abstraction
  (local key or agent). Agent support covers several vaults at once and is the safest route. Blood has
  `std.os.unix_connect` (`std/os/unix.blood`). The Windows named pipe `\\.\pipe\openssh-ssh-agent`
  needs a shim or Win32 bindings (no public client API found).

### 0.2 Blood crypto inventory

Checked in `std/crypto/`, `pkg/tls/`, `pkg/crypto/`, `std/compress/`, `std/enc/`. All of it is
declared early pre-alpha and unaudited (`std/crypto/README.md`).

| Need | Blood | OpenSSL 3 libcrypto |
| --- | --- | --- |
| SHA-1/256/512, HMAC | yes: `sha1`, `sha256`, `sha512`, `hmac_sha*` | yes |
| HKDF | yes: `hkdf_sha256_expand_into` (`hkdf.blood`) | yes |
| PBKDF2-SHA256/512 | yes: `pbkdf2_hmac_sha256_into` (`pbkdf2.blood`) | yes |
| Argon2d / Argon2id | yes: `argon2_into`, `argon2id_into`, `Argon2Variant.Argon2d` (`argon2.blood`). **Built:** this one, for Vaultwarden and KeePass | only 3.2+ |
| scrypt | yes: `scrypt_into` | yes |
| AES-GCM | yes: `aes_gcm_open` (`aes_gcm.blood`) | yes |
| AES-CBC, AES-CTR, AES-ECB, CMAC | **no** (`aes.blood` is a package-internal encrypt-only core) | yes |
| ChaCha20, ChaCha20-Poly1305 | yes: `chacha20_xor`, `chacha20_poly1305_open` | yes |
| HChaCha20 / XChaCha20 | **no** public function found | **no** |
| Salsa20 stream | **no** public function (only inside scrypt) | **no** |
| bcrypt_pbkdf (OpenSSH keys) | **no** | **no** |
| Twofish | **no** | **no** |
| RSA-OAEP decrypt | **no** (`pkg/tls/rsa.blood` has modpow and verify, no OAEP) | yes |
| ECDH / ECDSA P-256 | `pkg/tls/p256.blood`, `ecdsa.blood` (TLS internals) | yes |
| gzip, base64, XML, CBOR, JSON | `std/compress/gzip`, `std/enc/base64.blood`, `pkg/xml`, `pkg/cbor`, `std/json` | n/a |

**Built:** PBKDF2, HMAC and AES-256-CBC go through bssh's own shim on libcrypto (`crypto/c/vault.c`). **Argon2id is always Blood's `argon2id_into`.** OpenSSL has
one since 3.2, but takes its memory from OpenSSL's locked heap whenever there is such a heap. bssh makes one of 1 MiB for its keys (`crypto/c/core.c`), so
every usual setting fails there, and a heap of 1 GiB cannot be locked. Blood's is unaudited, but gives the same results as `openssl kdf` in the tests, and it is
not slower (release build): 64 MiB with 3 rounds, Bitwarden's usual, takes 0.2 to 0.3 s, and the most, 1 GiB with 10 rounds, some 10 s. It wipes
its memory; bssh wipes the stack behind it.

### 0.3 Memory hygiene (all providers)

- Blood has wipe helpers (`std.Vec.zeroize`, `std.bytes.Bytes.zeroize`, `std.crypto.Secret<T>`), but
  `Secret<T>` does not lock pages (`std/crypto/secret.blood`), runtime traps skip `defer`, and register or
  spill copies can remain.
- **Built:** `vault.base.Secret` is a buffer of whole pages that are locked (`mlock` with `MADV_DONTDUMP`, `VirtualLock` on Windows) and wiped when it is
  closed. The language makes sure that it is closed on every way out (a linear type). If the system allows no more locked memory, it works
  without the lock. bssh writes no core dumps anyway (`crypto/c/core.c`). This does not cover hibernation or an attacker running as you.
- **Built:** requests and answers with secrets are made and read in such buffers. bssh's own JSON reader finds a field in the answer and decodes only
  that one, straight into a new buffer. OpenSSL wipes what it has decrypted (`SSL_OP_CLEANSE_PLAINTEXT`). A test on Linux searches the whole memory
  of the running client after a login with a key from a vault, for the client secret, the token, the master password, the keys derived from it
  and the private key: nothing is left.
- What is typed (`client/ask.blood`) is wiped, but not locked while it is being typed.

### 0.4 Supplying the login credential

Order of sources for a vault's own login:

1. **OS keychain** (default when one is available; section 7.2).
2. **Main vault** (optional; section 7.3).
3. **Typed** on the controlling terminal with echo off.
4. For scripts and service managers: an inherited file descriptor / handle (`--credential-fd N`), or a
   user-configured helper command whose stdout is a pipe read by bssh. The argv holds only a reference.

**Built:** 1 and 3. A script therefore needs a vault whose login is in the keychain; with `BatchMode=yes` and a login that has to be typed, bssh says so and goes on
without the key.

Do not accept credentials in argv or environment variables. The keychain is the one permitted place where
a login is stored on disk (encrypted by the OS). The profile config file holds only non-secret data.

### 0.5 HTTPS

**Choice: OpenSSL's libssl, with a small shim (`client/os/tls.c`), and HTTP/1.1 of our own (`vault/http`).** What else there was:

| | Why not |
| --- | --- |
| Blood's `pkg/tls` and `pkg/http` | Blood's own guide calls them early pre-alpha and unaudited, and says not to use them in production. They speak TLS 1.3 only, which leaves out reverse proxies that offer 1.2 at most, and do not know what Windows trusts |
| Schannel or WinHTTP on Windows | A second implementation of the part where a mistake is worst, for one system only |
| libcurl | A new dependency on all systems, and most of it is what must be switched off here |

libssl is no new project: it is built and released together with the libcrypto that bssh uses for everything, and is in the same package of every
distribution. On Linux `libssl.so.3` is loaded when the first vault is asked, and not before: loading it at every start cost everybody 0.2 to 0.4 ms, also
those without a vault. If it is not there, bssh says so, and everything but the vaults works. On Windows both are inside the program.

What the shim makes sure of, without a switch for any of it:

- TLS 1.2 or 1.3, with keys for each connection and authenticated encryption only. No `openssl.cnf`, so that no file or variable changes this (see below).
- **Who is trusted:** the certificates of `ca_file` and only those, or without one what the computer trusts. On Linux that is the list of the distribution;
  `SSL_CERT_FILE` and `SSL_CERT_DIR` do not count. On Windows it is Windows itself (`CertGetCertificateChain`), which knows the certificates of a company and
  fetches those it does not have yet. `ca_file` may also be the certificate of the server itself.
- The name in the certificate has to be the one in `url`, on every system by OpenSSL's rules: no names in the subject, no `w*.example.com`. An address needs an
  entry for this address.
- Whether a certificate was revoked is **not** checked, neither by OpenSSL nor by Windows here.

**`openssl.cnf`.** libcrypto reads this file at its first use, and it can name libraries that then run inside the program. **The client never reads it**, for
nothing that it does, not only for vaults (`crypto.without_configuration`, the first call in `client/main.blood`). It runs in the environment of its
user, where `OPENSSL_CONF` may come from a project's settings or another program, and on Windows the usual place is a fixed directory that somebody else
may be able to make. It loses nothing by that: the client's algorithms are its own fixed list, and what an administrator wants to forbid is said in
`ssh_config`. A system-wide policy for OpenSSL (`update-crypto-policies` on Fedora and RHEL, a FIPS provider) therefore does **not** reach the client. There is
no FIPS mode of it: bssh's own protocol needs X25519, ChaCha20-Poly1305 and Ed25519.

**bssh-server goes on reading it.** Its environment and this file belong to root, so nobody gains anything with it, OpenSSH's sshd does the same, and
whoever sets a policy for a whole machine expects that a server on it keeps to it.

And the HTTP part:

- `https` only, one connection for each request. The secret goes out only after the certificate was checked.
- **No redirect is followed**, not even on the same host: bssh shows where it was sent and says that this address belongs into vaults.toml, if it is right.
- No proxy: `HTTPS_PROXY` and the like are ignored. A vault behind a proxy cannot be used yet.
- Limits: 10 s each for finding the address and connecting, and for the encryption, 30 s for the answer (60 s for the list of all items in Vaultwarden), 32 KiB of headers, 1 MiB of answer
  (32 MiB for that list). No compression.
- What a server says is shown only without control characters and changes of the writing direction, at most 200 letters of it, and not at all if it repeats a secret
  that was sent. What Infisical says to a request that saves something is never shown, because the secret was in it.

While a vault is asked, the connection to the SSH server goes on, so that it does not end because of a slow vault.

---

## 1. Vaultwarden (Bitwarden protocol)

### 1.1 Routes

| Route | Support status |
| --- | --- |
| Client API (`/identity`, `/api`) + local decryption | What Bitwarden clients use. Not a documented third-party contract; follow client and Vaultwarden source |
| `bw` CLI (`bw get item`) | Official Bitwarden CLI ([docs](https://bitwarden.com/help/cli/)) |
| `bw serve` (local REST) | Official, part of the CLI |
| Bitwarden desktop SSH agent | Official ([docs](https://bitwarden.com/help/ssh-agent/)) |

Vaultwarden is a community reimplementation, not a Bitwarden product
([repo](https://github.com/dani-garcia/vaultwarden)). The
[Bitwarden public API](https://bitwarden.com/help/public-api/) is for organization management, not
reading vault items (not re-fetched today: **unconfirmed**).

### 1.2 Login and setup

The user creates a **personal API key** (web vault, Settings, Security, Keys;
[docs](https://bitwarden.com/help/personal-api-key/)). It gives `client_id = user.<uuid>` and a
`client_secret`. The **master password is still required** to decrypt. The API key avoids the interactive
2FA step; password-grant login has to handle 2FA challenges.

From Vaultwarden source
([identity.rs](https://github.com/dani-garcia/vaultwarden/blob/main/src/api/identity.rs)):

```
POST {base}/identity/connect/token            (application/x-www-form-urlencoded)
Bitwarden-Client-Version: 2026.10.1           (required on every login)
grant_type=client_credentials&scope=api&client_id=user.<uuid>&client_secret=<secret>
&device_identifier=<stable uuid>&device_type=<int>&device_name=bssh
```

The response has `access_token`, `Key` (protected user key), `PrivateKey`, `Kdf` (0 PBKDF2, 1 Argon2id),
`KdfIterations`, `KdfMemory`, `KdfParallelism`, `AccountKeys` and `UserDecryptionOptions`. In the source of 1.37.5 and 1.38.0 the answer to `client_credentials`
has all of them (`Key` included). The mail address, which goes into the key derivation, is in `UserDecryptionOptions.MasterPasswordUnlock.Salt`. **Built:**
bssh takes it from there, or from `GET /api/accounts/profile` if a server leaves it out, so nobody has to type it.
Password login first calls `POST /identity/accounts/prelogin` (or
`/prelogin/password`) with `{"email": ...}` to get the KDF settings; bssh does not use it.

**Detecting the account version**, at every login (never cached, because another client can upgrade the
account at any time):

| Signal in the token response | V1 | V2 |
| --- | --- | --- |
| `Key` (protected user key), EncString type prefix | `2.` | `7.` |
| `PrivateKey` prefix (also `AccountKeys...wrappedPrivateKey`) | `2.` | `7.` |
| `AccountKeys.securityState.securityVersion` | null | `2` |

Vaultwarden itself treats an account as V2 when `securityVersion == 2` and the private key is type 7
([user.rs, 1.38.0](https://github.com/dani-garcia/vaultwarden/blob/1.38.0/src/db/models/user.rs)). bssh
proceeds only if every signal says V1; a type 7 value anywhere, or an unknown prefix, fails closed.

**On meeting V2 before V2 is supported:** return `UnsupportedEncryption` for reads *and* writes, write
nothing, wipe the derived keys, and print:
`This account now uses Bitwarden V2 encryption, which bssh cannot read yet. Use the Bitwarden desktop SSH agent, or update bssh.`
An item-level type 7 string or a sealed `data` blob gets the same error.

**Server versions.** 1.37.5 has no V2 support and does not require the client-version header
([1.37.5 source](https://github.com/dani-garcia/vaultwarden/tree/1.37.5/src/api)); 1.38.0 requires the
header on every login and refuses a V2 account from clients older than 2026.10.1. Sending `2026.10.1`
works on both and lets bssh log in far enough to detect V2 and explain it. 1.38.0 also carries security
fixes, so the planned update is worthwhile.

The master password and `client_secret` are both supplied as in 0.4. `device_type` value choice is free but
affects the V2 minimum version (desktop types need 2026.10.2). **Built:** 23, 24 or 25, Bitwarden's numbers for its command line on Windows, macOS and Linux.
The device UUID is in the profile.

**Built:** any single sign of V2 is enough to stop, so also the answer `invalid_client_version`. An item of the new kind in a V1 account is treated alike:
bssh does not touch it, and `vault test` says how many items it cannot read.

### 1.3 Fetching one SSH key

```
GET {base}/api/ciphers/<item-uuid>            Authorization: Bearer <access_token>
GET {base}/api/accounts/profile               (only for organization items: wrapped org keys)
```

An SSH key item is **cipher `type: 5`** with
`"sshKey": {"privateKey", "publicKey", "keyFingerprint"}`, each an EncString
([client model](https://github.com/bitwarden/clients/blob/main/libs/common/src/vault/models/data/ssh-key.data.ts),
[server model](https://github.com/dani-garcia/vaultwarden/blob/main/src/db/models/cipher.rs)).
`GET /api/sync` drops SSH keys unless the `Bitwarden-Client-Version` header is at least 2024.12.0
([ciphers.rs](https://github.com/dani-garcia/vaultwarden/blob/main/src/api/core/ciphers.rs)). Secure
notes, custom fields and login passwords serve `load_secret`.

CLI equivalent (not recommended): `bw get item <id>` returns JSON with `.sshKey.privateKey` in clear.

### 1.4 Client-side cryptography

**V1 accounts** (the classic scheme;
[white paper](https://bitwarden.com/help/bitwarden-security-white-paper/),
[KDFs](https://bitwarden.com/help/kdf-algorithms/),
[sdk-internal](https://github.com/bitwarden/sdk-internal/tree/main/crates/bitwarden-crypto/src/keys)):

1. Master key (32 B): PBKDF2-HMAC-SHA256(password, salt = trimmed lowercased email, iterations), or
   Argon2id v1.3 with salt = SHA-256(email), memory = `KdfMemory` MiB.
2. Password hash (password login only): PBKDF2-SHA256(master key, password, 1 iteration).
3. Stretch: HKDF-Expand(master key, "enc") and HKDF-Expand(master key, "mac").
4. EncString type 2 `2.iv|ct|mac` = AES-256-CBC + HMAC-SHA256 over iv‖ct. Verify the MAC first.
5. Decrypt `Key` to get the 64-byte user key. Organization items: decrypt `PrivateKey` with the user key,
   then RSA-2048-OAEP (types 3 to 6) to get the organization key.
6. If the cipher has its own `key`, unwrap it first; then decrypt the fields.

Bound `iterations`, `memory` and `parallelism` from the server to sane maxima, and refuse values below the
client minimums, since a malicious server can otherwise weaken the password hash or exhaust memory. **Built:** PBKDF2 from 5000 to 2,000,000 rounds;
Argon2id with 2 to 10 rounds, 16 to 1024 MiB and 1 to 16 lanes, which is all that Bitwarden's clients allow. The master password goes nowhere, in no form: with an API key no hash of it is needed.
**Built:** steps 1, 3, 4, 6 and the first half of 5. Items of organizations are refused. Step 1 runs in a thread of its own, because it can take many seconds: the
connection to the SSH server, which may be waiting for the new key, is looked after meanwhile. After a second bssh says that this takes a moment. If the
computer does not give the memory that the account needs, bssh says so and goes on without the vault.

**What a seal does not say.** An EncString proves that somebody with the key has written the text, and not for which place in the item. So a hostile server can exchange the texts of one item among
its places, drop some, give the item another `type`, and answer with an older version, and every MAC is right. **The rule of bssh: what comes out of an item is a secret whatever its place is called,
until its form or a check beside it proves that it is something else.** For each text that an item can have:

| Text | What bssh does with it | If another text of the item is there |
| --- | --- | --- |
| `name` | compares it with the name that is looked for | another name; it is shown nowhere |
| `login.username`, `sshKey.keyFingerprint`, `login.totp` | never reads them | nothing |
| `login.uris[].uri` | whom a password is for; shown if it is for another login | it does not count without its `uriChecksum`, which nobody can make without the key. bssh says only how many do not count, and shows only addresses that are logins |
| `fields[]` named `bssh.target` | whom a key is for (type 5 only) | it counts only if it looks exactly as bssh writes it, `ssh://user@host:port` |
| `sshKey.publicKey` | compares it after saving with what was saved | only a text that is a public key comes out, written anew from its numbers. At a login the public half is made from the private one |
| `sshKey.privateKey` | signs with it | it is no key, and bssh says only that |
| `login.password` | sent to the login that an address names | not sent if it is a private key in any format, or has more than one line |
| `notes`, other fields | read for an API key, or if the address of the item names the field (`?field=`) | never the password of a login |

What is left: another text of one line in the same item, such as an older password or a hidden field, could go to the server of that login as its password. Nothing in the format of Bitwarden
prevents that. The items that bssh makes have no such text. So keep no other secret in the item of a login's password.

**V2 accounts are a moving target and the main risk.** Vaultwarden 1.38.0 (released 2026-12-20,
[release notes](https://github.com/dani-garcia/vaultwarden/releases/tag/1.38.0)) makes new accounts V2 by
default and says clients will upgrade existing accounts later. V2 uses EncString type 7 (`CoseEncrypt0`,
CBOR/COSE) with XAES-256-GCM or XChaCha20-Poly1305
([enum](https://github.com/bitwarden/clients/blob/main/libs/legacy-crypto/src/enums/encryption-type.enum.ts),
[COSE ids](https://github.com/bitwarden/sdk-internal/blob/main/crates/bitwarden-crypto/src/cose/mod.rs)).
The current SDK also has a "sealed blob" cipher format where all sensitive item data is in one `data`
field ([cipher.rs](https://github.com/bitwarden/sdk-internal/blob/main/crates/bitwarden-vault/src/cipher/cipher.rs)).
[XAES-256-GCM](https://c2sp.org/XAES-256-GCM) can be built from OpenSSL AES-256 + AES-256-GCM.
XChaCha20-Poly1305 needs HChaCha20, which neither side provides. Which algorithms and item formats a live
V2 account actually contains is **unconfirmed**.

### 1.5 Exposure risks

- API route: the access token and keys live in bssh memory only. The token grants the whole vault, and so
  does the decrypted user key: fetch one item, then wipe.
- `bw` CLI: keeps an encrypted vault copy and tokens in its `data.json` on disk; the session key is meant
  to live in `BW_SESSION` (env) or `--session` (argv), both forbidden here; `--passwordenv` and
  `--passwordfile` are also forbidden. Output is plaintext over a pipe.
- `bw serve`: once unlocked, a local HTTP port that serves the whole vault without authentication of
  its own (authentication absence **unconfirmed** from today's fetch). Never start it from bssh.

### 1.6 Local testing

Run `docker run -p 127.0.0.1:8000:80 vaultwarden/server:<pinned tag>`, register a throwaway account in the
web vault on `http://localhost`, create an SSH key item and an API key. Test **both** 1.37.5 and 1.38.0:
a V1 account (created on 1.37.5, then reuse the data volume on 1.38.0) and a V2 account (new on 1.38.0).
Old images have security advisories, so localhost only. Record the JSON responses as fixtures for offline unit tests.

### 1.7 v1 recommendation

Native HTTP API, API-key login, V1 decryption, single-item fetch and create (7.4). Detect V2 as in 1.2 and
fail closed. Because clients will upgrade existing accounts, treat V2 as the first item after v1. Do not depend on `bw`.
Users with the desktop app should prefer its SSH agent.

---

## 2. Keeper

### 2.1 Routes

| Route | Support status |
| --- | --- |
| Keeper Secrets Manager (KSM) SDKs | Official, open source ([repo](https://github.com/Keeper-Security/secrets-manager), [docs](https://docs.keeper.io/en/keeperpam/secrets-manager/about)) |
| KSM CLI `ksm` | Official ([docs](https://docs.keeper.io/en/keeperpam/secrets-manager/secrets-manager-command-line-interface)) |
| KSM REST endpoint spoken directly | **Not a published specification**; taken from the SDK source |
| Keeper Commander | Official admin CLI with full-vault access; too broad for this use (not researched) |
| Keeper Desktop SSH agent | Official ([docs](https://docs.keeper.io/en/keeperpam/privileged-access-manager/ssh-agent)) |

### 2.2 Login and setup

KSM needs a Keeper Business account
([quick start](https://docs.keeper.io/en/keeperpam/secrets-manager/quick-start-guide)) with the Secrets
Manager add-on ([subscriptions](https://docs.keeper.io/en/enterprise-guide/subscriptions)).

Setup: create a Secrets Manager application, share the SSH key records or a folder with it (read-only),
and generate a **One-Time Access Token** (`US:...`;
[docs](https://docs.keeper.io/en/keeperpam/secrets-manager/about/one-time-token)). IP lock is on by default.

The token is consumed once. Binding produces a long-lived configuration: `hostname`, `clientId`,
`privateKey` (P-256), `appKey`, `serverPublicKeyId`
([configuration](https://docs.keeper.io/en/keeperpam/secrets-manager/about/secrets-manager-configuration)).
**This configuration is itself a secret** that the SDK normally writes to a file. bssh keeps it in the OS
keychain (7.2) and never in a file. Without a keychain or main vault, the user must paste the base64
configuration each time: the one-time token cannot be reused.

**IP lock**, "Lock external WAN IP Address of device for initial request", restricts the device to the first address that a request of it comes from. Binding works
from anywhere; requests that come from another address afterwards are refused. So a configuration that was bound elsewhere may be refused here, and a notebook that moves
needs a device without that lock.

### 2.3 Fetching one SSH key

From [core.py](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/python/core/keeper_secrets_manager_core/core.py):

```
POST https://<host>/api/rest/sm/v1/get_secret
Content-Type: application/octet-stream
PublicKeyId: <id>
TransmissionKey: base64(ECIES(32 random bytes, Keeper server public key))
Authorization: Signature base64(ECDSA-P256-SHA256(encryptedTransmissionKey || body))
body = AES-256-GCM(transmissionKey, {"clientVersion":..., "clientId":..., "requestedRecords":["<uid>"]})
```

The response is AES-GCM under the transmission key. It holds `records[]` and `folders[]`; each record's
`recordKey` and `data` are AES-GCM encrypted (record key under the app key, or under a folder key for
folder shares).

#### The `clientVersion` identifier

What the official SDKs send (read on 2026-12-30):

| SDK | Value | Source |
| --- | --- | --- |
| Python | `mp<package version>` | [keeper_globals.py](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/python/core/keeper_secrets_manager_core/keeper_globals.py) |
| Java/Kotlin | `mj18.0.0` | [SecretsManager.kt](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/java/core/src/main/kotlin/com/keepersecurity/secretsManager/core/SecretsManager.kt) |
| JavaScript | `ms<package version>` | [keeper.ts](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/javascript/packages/core/src/keeper.ts) |
| Ruby | `mb<version>` | [keeper_globals.rb](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/ruby/lib/keeper_secrets_manager/keeper_globals.rb) |
| Rust | `mr<version>` | [keeper_globals.rs](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/rust/src/keeper_globals.rs) |
| Go | `mg17.0.0` | [keeper_globals.go](https://github.com/Keeper-Security/secrets-manager-go/blob/master/core/keeper_globals.go) |

So the value is a two-letter SDK family plus a version, assigned by Keeper, and the server rejects others
with `invalid_client_version`. No public process for a third party to register one was found. Whether the
server accepts an unknown prefix, and whether Keeper's terms allow reusing an SDK's prefix, are both
**unconfirmed**. The SDKs being MIT-licensed covers the code, not permission to identify as them.

Plan:

1. Ask Keeper (the SDK headers list `sm@keepersecurity.com`) for a bssh identifier.
2. **Accepted until they answer, and built (2.8):** a small helper, `bssh-ksm`, built on the **official Rust
   SDK** (MIT). It sends its own `mr...` identifier because it *is* that SDK. bssh talks to it over
   pipes, passing the configuration on stdin; the SDK has `InMemoryKeyValueStorage`, so nothing need be
   written (verify that no cache file is enabled). Cost: a Rust toolchain at build time and a second
   process that sees secrets.
3. Last resort, read-only: a user-initialized `ksm` CLI.

Keep the native implementation behind the same interface so it can replace the helper. Do not ship a
borrowed identifier.

The built-in record type `sshKeys` has a `keyPair` field (`value[0].publicKey`, `value[0].privateKey`), a
`password` field used as passphrase, plus `login` and `host`
([field types](https://docs.keeper.io/en/keeperpam/secrets-manager/about/field-record-types)). Keys may
also be file attachments.

CLI equivalent: `ksm secret get <uid> --json`, or
[Keeper notation](https://docs.keeper.io/en/keeperpam/secrets-manager/about/keeper-notation)
`keeper://<uid>/field/keyPair` with `ksm secret notation`.

### 2.4 Cryptography

ECIES = ephemeral P-256 ECDH, key = SHA-256(shared X), AES-256-GCM, output = ephemeral point ‖ iv ‖ ct ‖
tag. Binding: `clientId` = base64(HMAC-SHA512(token key, "KEEPER_SECRETS_MANAGER_CLIENT_ID")), and the
app key is AES-GCM-decrypted with the token key
([crypto.py](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/python/core/keeper_secrets_manager_core/crypto.py)).
No password KDF. AES-GCM, SHA and HMAC are in `std.crypto`; P-256 ECDH and ECDSA signing should come from
OpenSSL. The SDK embeds server public keys per region (`keeper_globals.py`), which bssh must copy.

### 2.5 Exposure risks

- Native: the app key decrypts everything shared with the application. Share only what is needed.
- `ksm`: stores its profile in the OS keyring or in `keeper.ini` (0600); accepts `KSM_CONFIG` in the
  environment (forbidden here); `ksm profile init <token>` puts the token in argv. Its cache options can
  write data to disk (details **unconfirmed**). If the user has already initialized a profile, running
  `ksm secret get <uid> --json` and reading stdout passes no secret in argv or env.

### 2.6 Local testing

No self-hosted Keeper server exists. **Built:** 2.9. Write a mock that implements `get_secret` with its own P-256 key; the
SDK supports a custom server public key, so the real Python SDK can validate the mock and produce test
vectors. One manual test against a real tenant or trial is still required.

### 2.7 v1 recommendation

In v1. Write the native KSM protocol if Keeper grants a client identifier; otherwise ship the `bssh-ksm`
helper (2.3). Where Keeper Desktop is running, its SSH agent needs no Keeper code in bssh.

### 2.8 What is built

**bssh-ksm** (`ksm/`) is a small Rust program on `keeper-secrets-manager-core` 18.0.1 from crates.io (MIT; the exact version and every crate below it are in `ksm/Cargo.lock`). It answers
one question and ends: a frame with a length and JSON on stdin, the same on stdout, at most 512 KiB in and 4 MiB out. The questions are `hello`, `look` (what somebody has typed),
`bind`, `folders`, `list`, `read`, `create` and `delete`. It takes no arguments and no settings.

- **bssh starts only the program beside itself**, by its absolute path, never through `PATH` or the current directory, with an empty environment (on Windows only `SystemRoot`),
  stdin and stdout, and nothing else that is open. On Linux it ends with bssh, on Windows a
  job object does that. bssh waits 3 seconds longer than the time that it has given it, takes no longer answer than it asked for, and then ends it. Whatever goes wrong is
  `HelperFailed` with one sentence, and what the program says on stderr goes nowhere.
- **What bssh looked at is what it starts**, because the program gets the configuration with the first question. It has to be a file and no link, and nobody may be able to change it who cannot
  change bssh as well. *Linux:* the file belongs to root, to the user or to the owner of bssh; not everybody may write to it or to its directory; if a group may write to it, the same group may write to
  bssh. It is opened once, looked at and started from that descriptor (`execveat`), so its name does not matter any more. *Windows:* it is held open, so that nobody can write to it, rename
  it or replace it until it runs, and is started under the name that Windows gives for the open file. Its libraries come only from the system's directory. A package works wherever somebody unpacks it: in a home directory, also with umask 002, in Downloads, in
  `/usr/local/bin`, or in a directory with a link to bssh from somewhere else. **What is left:** whoever may change bssh itself needs no helper for anything. On Windows a directory
  such as `C:\tools` often lets every user of the computer change everything in it, bssh too, and bssh does not refuse to work there. In a directory on a server, a link in the way to the file could
  still be changed at the last moment. A drive without rights for users (FAT, `/mnt/c` in WSL) looks on Linux as if everybody could write to it, so there bssh does not use the helper.
- **Without the program** everything else in bssh works. `bssh vault add` says so before anybody has to look for a token.
- **In the helper:** no core dump, no other process of the user can look into it (`PR_SET_DUMPABLE`; not on Windows), nothing to stderr after a crash, every block of memory is wiped when it is
  given back, and the whole question may take only so long.
- **A crash on Windows.** An exception ends the helper without a report. Rust's `abort` goes past every handler: tried on Windows 11, `WerFault.exe` started and took a picture of the process. No file with a secret was
  found there afterwards, but a computer that is set up to keep dumps would have kept one. So the helper ends itself before Rust gets to that point (a second panic while the first one is cleaned up, a panic that may not go on, no
  more memory), and `abort` of the C libraries tells nobody. **What is left:** Windows itself reports a damaged stack or heap, and a crate that calls `abort` on its own would be reported, too; then the memory of the heap stays out of the
  report (`WerSetFlags`), and the stack does not.
- **Only Keeper's own hosts** (`keepersecurity.com`, `.eu`, `.com.au`, `.jp`, `.ca`, `govcloud.` and `il5.keepersecurity.us`): the helper checks what is in the token or the configuration, and bssh what
  is in `vaults.toml`. Only a bssh with `BSSH_TEST_HOME` can be told another server (`BSSH_TEST_KEEPER`), only one on this computer, and without one a test asks nobody.
- **A token is used by one request.** The SDK would make a second one at once; the helper refuses that one, so that the configuration is saved before anything else. If the answer gets
  lost, the helper asks once more with the same key, which the SDKs do as well. What is good in the first answer is kept, whatever else is wrong with it: without a usable key of the owner the configuration
  is good for reading only. If nothing can be made of it, bssh says whether the token is used up, or may be.

**What the source of the SDK says** (18.0.1, git `70cc17e5818013b865fb546fc0d2bb8752bbcd9d`, `sdk/rust/src`):

| Question | Answer | Where | What bssh-ksm does |
| --- | --- | --- | --- |
| Is anything written to disk? | Not with `InMemoryKeyValueStorage`. The file storage, the cache and files in records do | `storage.rs:279`; `storage.rs:46`, `cache.rs:152`, `caching.rs:57`, `dto/dtos.rs:1786` | always hands it the storage in memory. Without one and without `KSM_CONFIG` the SDK would make a file (`core/core.rs:566`). The cache is off unless somebody sets it (`core/core.rs:465`) |
| Is anything logged? | Through the crate `log`, whole requests too (`core/core.rs:1114`, `:1170`) | the feature `tracing-init` writes it | that feature is off, and the compiler leaves out every message (`release_max_level_off`): none is in the program |
| Which variables does it listen to? | `KSM_CONFIG`, `KSM_SKIP_VERIFY`, `KSM_TOKEN`, `KSM_HOSTNAME`, `KSM_CONFIG_FILE`, `KSM_CACHE_DIR`, `KSM_PROXY_URL`, `KSM_CONFIG_SKIP_MODE`; the library below it to `HTTPS_PROXY` and others, `SSL_CERT_FILE`, `SSL_CERT_DIR` | `core/core.rs:477`, `:554`, `:885`, `helpers.rs:24`, `storage.rs:55`, `cache.rs:152`, `caching.rs:180`, `utils.rs:847` | bssh gives it none of them, and it empties its environment itself before anything else |
| Are certificates checked? | Yes, against the roots of the system (rustls with its platform verifier) | `core/core.rs:663` | the requests are made by the helper itself, with the same library, only over `https`, without a proxy. So a proxy that a network needs is **not supported** for Keeper yet |
| Redirects, time, size? | Up to 10 redirects, 30 seconds for each step, no limit for the size | `core/core.rs:1089` | no redirects, the time that bssh gives, 16 MiB |
| What if there are too many requests? | It sleeps 11, 22, 44, 88 and 176 seconds and tries again | `core/core.rs:113`, `:1462` | no waiting: bssh says that Keeper wants a pause |
| Can it hang? | It asks again for as long as a server sends other key numbers | `core/core.rs:1427` | at most 8 requests |
| Does it get along with bad answers? | It panics on some | `core/core.rs:1545`, `dto/dtos.rs:2059` | every answer is taken apart and written anew before the SDK sees it, and a panic is an answer without details |
| What does it leave out in silence? | Records and folders that it cannot decrypt | `core/core.rs:1606`, `dto/dtos.rs:2121` | counts them, and `test` says how many |
| What stays in memory? | The SDK wipes nothing and copies the configuration and the records many times | `storage.rs:279` | its memory from the heap is wiped when it is given back. **What is left:** copies on its stack and in registers, until the process ends, some tenths of a second later. Memory that is not locked can go to the swap file: an ordinary user may lock only 8 MiB on most Linux systems, which is not enough for the SDK, so the helper does not try |

**Building it.** `ksm/build.sh FILE` needs Rust 1.88 or newer. `ksm/rust.sh` puts a Rust into `.rust/` of this directory that nothing else uses, `windows/rust.ps1` does the same on Windows. A computer without Rust builds bssh all
the same, and the packages then say that Keeper is missing. The 203 crates below it are under MIT, Apache-2.0, ISC, BSD, Zlib, Unicode-3.0 or Unlicense, none under a licence that asks for more than its text.
Those texts are in `ksm/LICENCES.txt` (`ksm/licences.py` writes it, and `ksm/build.sh --test` compares it) and go into the packages as `bssh-ksm-licences.txt`.

| | bssh-ksm | needs |
| --- | --- | --- |
| Linux x86_64 | 5.2 MB | glibc 2.34 |
| Windows x86_64 | 5.0 MB | nothing that does not come with Windows |
| Windows arm64 | 4.5 MB | the same. **Built, never started:** there is no such computer here |

### 2.9 What the tests show, and what only Keeper can show

`client/keeper_server.py` stands for Keeper, with a P-256 key and a certificate of its own. `ksm/against_sdk.py` tries it with Keeper's official SDK for Python (18.0.0): what one side writes the other can read, both ways, with
shared folders, folders in them, and Keeper Drive. `ksm/test.py` tries the helper with bad answers, slow ones and long ones, and `client/keeper.py` tries bssh: the cases that Infisical and Vaultwarden have to pass, and those of the token,
the keychain, and a helper that is missing, hangs, crashes, talks too much, or is one that somebody else could have changed. On Windows x64 `client/keeper.py` ran, too, without the cases that need a keychain, look into another
process or put a script in the place of the helper, and with one of its own for the rights of files there. `test.sh` runs all of it but `ksm/against_sdk.py`, which needs Keeper's SDK, if the computer has Rust and Python's `cryptography`, and otherwise says that it did not.

**Nothing of this has ever spoken to Keeper.** Only the real service can show:

- that it takes a token from this helper, and what it says about one that is spent, too old, or used from another address. bssh shows its words after a sentence of its own that names the usual reasons;
- whether a token may be sent again after its answer got lost;
- whether `isEditable` tells reliably that a folder is only for reading;
- the change of the server's key: with a key of our own the SDK ignores it, so the tests show only that the helper gives up after 8 requests;
- how Keeper's own programs show the records, and that `bssh.target` survives when somebody edits them there;
- where a record goes that bssh deletes, and how long that takes;
- whether Keeper wants the application or the folder to be set up in another way than section 2.2 says.

**The first try with a real account**, with an application and a shared folder made for it, and nothing else in them:

1. In Keeper: make a shared folder `bssh-test`. Secrets Manager, a new application, share this folder with it, "Can Edit". Add a device and copy the token.
2. `bssh vault add`, 4, a name, the token. Then the keychain, and the folder. If it fails, the sentence that starts with "It says:" is what we want to know.
3. `bssh vault test NAME` has to ask for nothing, and to name the folder.
4. `bssh vault keygen NAME-OF-A-KEY --to NAME --target you@a-test-server`, and look at the record in Keeper: type, host, login, the key pair, `bssh.target`.
5. `bssh vault save password PROBE --to NAME --target you@a-test-server` with a password that opens nothing, then the same with the same name once more: bssh has to say that there is such a record.
6. A login to a test server with a password, and `yes` to the key. The next login has to work with the key.
7. The same token in `bssh vault add` once more, under another name: bssh has to say that a token is good once.
8. Share the folder only for reading, then `bssh vault test NAME` and a `save`: both have to say so.
9. Remove the device in Keeper, then `bssh vault test NAME`: "Keeper refuses this device". Then `bssh vault remove NAME`.

---

## 3. Infisical

### 3.1 Routes

| Route | Support status |
| --- | --- |
| REST API | Official and documented ([API reference](https://infisical.com/docs/api-reference/endpoints/secrets/read)) |
| `infisical` CLI | Official ([docs](https://infisical.com/docs/cli/commands/secrets)) |
| SDKs, Infisical Agent | Official; not needed |

### 3.2 Login and setup

The user creates a **machine identity** with
[Universal Auth](https://infisical.com/docs/documentation/platform/identities/universal-auth), attaches it
to the project with a read-only role, and notes client ID, client secret and project ID. Restrict trusted
IPs and secret lifetime where possible.
[Token Auth](https://infisical.com/docs/documentation/platform/identities/token-auth) (a ready access
token) also works with the same request.

The client ID is config; the client secret is supplied per 0.4 and is never stored. The access token stays
in memory.

### 3.3 Fetching one SSH key

[Login](https://infisical.com/docs/api-reference/endpoints/universal-auth/login), then
[read](https://infisical.com/docs/api-reference/endpoints/secrets/read):

```
POST {base}/api/v1/auth/universal-auth/login      {"clientId":"...","clientSecret":"..."}
  -> {"accessToken":"...","expiresIn":...}

GET  {base}/api/v4/secrets/<NAME>?projectId=<id>&environment=<slug>&secretPath=/ssh
Authorization: Bearer <accessToken>
  -> {"secret":{"secretKey":"<NAME>","secretValue":"...", ...}}
```

**Self-hosted.** The profile needs `url` (base URL, `https` only, a path prefix is
allowed) and optionally `ca_file` (0.5). There is no default to the SaaS hosts, and no plain `http`, not even for the tests.
Assume no paid features. [Approval workflows](https://infisical.com/docs/documentation/platform/pr-workflows)
need an enterprise licence when self-hosted.

**Built.** Every reading also sends `viewSecretValue=true`, `type=shared`, `expandSecretReferences=false` and `includeImports=false`: by default the server replaces
`${...}` in a value by other secrets, and looks into other folders. If the answer says `secretValueHidden`, the login may see the name but not the value, and
bssh says that. If the server knows no `/api/v4/secrets` ("Route ... not found"), bssh uses `/api/v3/secrets/raw` with `workspaceId` and `include_imports` instead, and
`vault test` says that the server is an older one. Both ways were written from the source. If a server has both routes, bssh uses version 4.

There is no SSH-key secret type for this: the key is a **multiline string secret** by convention. (Infisical's
separate SSH product deals in certificates and was not researched.) Whether the web UI preserves line endings
and the trailing newline exactly is **unconfirmed**; the key parser should tolerate CRLF and a missing final
newline. An optional passphrase is a second secret.

CLI equivalent (not recommended): `infisical secrets get <NAME> --plain --env=<slug> --path=/ssh`
(flag set for `secrets get` **unconfirmed**).

### 3.4 Cryptography

None on the client for machine identities: the server decrypts and returns plaintext over TLS.

### 3.5 Exposure risks

- The server (and whoever runs it) can read the keys. TLS is the only protection in transit.
- `secretValue` passes through HTTP, TLS and JSON buffers.
- CLI: the docs say it saves fetched secrets for offline use on disk; tokens come from `--token` (argv) or
  `INFISICAL_TOKEN` (env). Both conflict with the rules.

### 3.6 Local testing

[Docker Compose](https://infisical.com/docs/self-hosting/deployment-options/docker-compose) with PostgreSQL
and Redis on localhost; set fresh `ENCRYPTION_KEY`, `AUTH_SECRET` and database password. A small HTTP mock
of the two endpoints covers unit tests.

### 3.7 v1 recommendation

**Do it first of the remote vaults.** Documented API, two requests, no client crypto. Skip the CLI.

---

## 4. KeePass (.kdbx)

### 4.1 Routes

| Route | Support status |
| --- | --- |
| Parse the file | [KDBX 4.1 specification](https://keepass.info/help/kb/kdbx.html), [KDBX 4 changes](https://keepass.info/help/kb/kdbx_4.html) published by KeePass |
| `keepassxc-cli` | Official for KeePassXC ([man page](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/man/keepassxc-cli.1.adoc)) |
| KeePassXC SSH agent | Official KeePassXC feature; pushes keys into a running agent |

### 4.2 Login and setup

The user uses a **password only**, so v1 needs no key file or challenge-response support; reject such
databases with `UnsupportedFormat`. The user sets nothing up beyond the database path. The password is
supplied per 0.4.

### 4.3 Reading one SSH key

No network. Open read-only, decrypt, find the entry by UUID or group path. SSH keys have **no native item
type**. The convention (KeeAgent, also read by KeePassXC) is:

- the private key is an **entry attachment**;
- an attachment named `KeeAgent.settings` (XML) has `AllowUseOfSshKey` and a location with
  `SelectedType` (`attachment` or `file`), `AttachmentName`, `FileName`
  ([KeeAgentSettings.cpp](https://github.com/keepassxreboot/keepassxc/blob/develop/src/sshagent/KeeAgentSettings.cpp));
- the entry's Password field is the key passphrase.

The settings XML may be UTF-16; honour the byte order mark (**unconfirmed**). Accept an explicit attachment
name too, and fall back to a single key-like attachment. Treat `SelectedType=file` as a local file
reference subject to the checks in section 5.

CLI equivalent: `keepassxc-cli attachment-export --stdout <db> <entry> <attachment>`; the password is read
from stdin.

### 4.4 Cryptography and format

| Layer | Algorithm | Source |
| --- | --- | --- |
| Composite key | SHA-256 over SHA-256(password) ‖ key-file key | Blood |
| KDF | Argon2d, Argon2id, or AES-KDF | `argon2_into`; AES-KDF needs AES-ECB from the shim |
| Keys | SHA-256(seed‖T); HMAC key from SHA-512(seed‖T‖0x01) | Blood |
| Integrity | SHA-256 and HMAC-SHA256 of header; HMAC-SHA256 per block | Blood |
| Outer cipher | AES-256-CBC (shim) or ChaCha20 (Blood). Twofish is a KeePassXC option | |
| Compression | gzip | `std/compress/gzip` |
| Protected values | ChaCha20 (Blood); Salsa20 in older files | |
| Attachments | in the KDBX 4 inner header; in XML `Meta/Binaries` for KDBX 3.1 | |

Key files: XML v1/v2, 32 raw bytes, 64 hex characters, otherwise SHA-256 of the file
([FileKey.cpp](https://github.com/keepassxreboot/keepassxc/blob/develop/src/keys/FileKey.cpp)).

**Built** (`vault/kdbx/`): KDBX 4.0 and 4.1 with a password, Argon2d, Argon2id and AES-KDF, AES-256 and ChaCha20, with and without gzip. Twofish, KDBX 3 and KDB are refused
with a sentence that says which setting to change in KeePass. bssh cannot tell a file that also wants a key file or a security key from a wrong password, and says both.
`KeeAgent.settings` may be UTF-8 or UTF-16. Without it the only attachment that looks like a private key is the one, and `?field=NAME` in the address chooses another.
The password of an entry with a key is the passphrase of that key, also if bssh cannot read the key or it is a file somewhere else. bssh never sends it to a server as a password.
References to other entries (`{REF:...}`) are not followed, and neither is a key in a file outside. What is in the recycle bin counts as gone.

### 4.5 Exposure risks

- The whole database is decrypted in memory. Extract the one value, wipe the rest. Gzip and XML make
  several copies: use wipeable buffers.
- A hostile file can request enormous KDF memory or a decompression bomb: cap both, and bound every length.
- Do not follow external references or XML entities.
- **Built:** nothing is decrypted before its HMAC was right. The limits are 32 MiB for the file, 64 MiB for what is in it, 50000 entries, and for the key 1 GiB of memory and some forty
  seconds. Whoever writes a file chooses what the key costs and needs no password for that, so above 512 MiB or some ten seconds bssh says what the file asks for and asks whether to go on,
  once in each run. Where nobody can be asked, it does not open such a file. Ctrl+C stops the work. bssh asks for the memory before it begins, so too little of it is a sentence and no crash. The XML stays in one locked buffer, and in it the protected values stay
  encrypted: only the field that somebody asks for is decrypted. The key is made beside the connections, which go on meanwhile.
- `keepassxc-cli`: the password over stdin and plaintext over stdout are acceptable pipes, but it adds a
  dependency and another process holding the whole database.

### 4.6 Local testing

Commit small fixture databases with a public test password, made with KeePassXC or
`keepassxc-cli db-create`: Argon2d, Argon2id, AES-KDF; AES and ChaCha20; with and without key file; one
KDBX 3.1; a key-file database that must be rejected; truncated and tampered files. Use throwaway SSH keys
only.

**Built:** `vault/kdbx/testdata/make_files.py` writes the files of the tests with Python and `openssl` alone, without any code of bssh, after KeePass's own description of the format.
The tests cut them and change them at hundreds of places. Once, outside of the test suite, bssh also got 18 sample files of
[keepass-rs](https://github.com/sseemayer/keepass-rs/tree/master/tests/resources) and [KeePassXC](https://github.com/keepassxreboot/keepassxc/tree/develop/tests/data): it opened all
11 that it should, and refused the others for the right reason (4 KDBX 3, one Twofish, one with a key file, one with a version that does not exist). They are not in this
repository. A file with a real person's many entries has not been tried.

### 4.7 v1 recommendation

**Native read-only parser, KDBX 4.x**, AES-256-CBC and ChaCha20. Return `UnsupportedFormat` for KDBX 3.1
and Twofish at first. Fully offline and specified. Fuzz the parser. **Built** like this. What is behind the HMAC can come only from somebody who knows the password.
Once, outside of the test suite, it got 180000 damaged headers and damaged insides made at random: each was read or refused, and nothing ended the program.

---

## 5. Local key files

### 5.1 Formats

| Format | Recognise by | Encryption and source |
| --- | --- | --- |
| OpenSSH `openssh-key-v1` | `BEGIN OPENSSH PRIVATE KEY` | bcrypt_pbkdf + aes256-ctr by default ([PROTOCOL.key](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key), [sshkey.c](https://github.com/openssh/openssh-portable/blob/master/sshkey.c)) |
| PKCS#8 | `BEGIN (ENCRYPTED) PRIVATE KEY` | PBES2 ([RFC 5958](https://www.rfc-editor.org/rfc/rfc5958), [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018)); OpenSSL can decode it |
| Legacy PEM (PKCS#1, SEC1) | `BEGIN RSA/EC PRIVATE KEY` | `DEK-Info` header with an MD5-based KDF; OpenSSL can decode it |

No integration or login is involved; the passphrase is supplied per 0.4. **bcrypt_pbkdf is in neither
Blood nor libcrypto** and is needed for every encrypted OpenSSH key: compile OpenBSD's `bcrypt_pbkdf.c`
and `blowfish.c` (BSD-licensed) into the shim. Also handle `aes256-gcm@openssh.com` and
`chacha20-poly1305@openssh.com` if the protocol layer does (the latter is OpenSSH's own construction, not
RFC 8439).

### 5.2 Permission checks

**Unix** (as [authfile.c](https://github.com/openssh/openssh-portable/blob/master/authfile.c)): open once,
`fstat` the open descriptor, require a regular file, reject if owned by the current user and
`mode & 077 != 0`. Stricter option for bssh: also require owner to be the current user or root. Cap size
(for example 64 KiB). macOS extended ACLs are not covered by the mode check.

**Windows** (as
[w32-sshfileperm.c](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/win32compat/w32-sshfileperm.c)):
the owner must be the current user, Administrators, SYSTEM (or TrustedInstaller), and no allow ACE may
grant access to any other SID; for private keys even read access by others fails. Also reject a null DACL.
Use `GetSecurityInfo` on the open handle. No ACL API was found in Blood `std`, so this goes in the shim.
Guidance for users:
[Microsoft key management](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement).

### 5.3 Exposure, testing, recommendation

Risks: swap and dumps; TOCTOU if checking by path instead of handle. Test with `ssh-keygen` and `openssl`
generated fixtures of each type, plus `chmod`/`icacls` variations (permissions must be set by the test,
since Git does not preserve them). **v1: required, first.**

---

## 6. 1Password (low priority)

Official routes are the [`op` CLI](https://developer.1password.com/docs/cli/ssh-keys/)
(`op read "op://<vault>/<item>/private key?ssh-format=openssh"`, pipe only, desktop-app unlock keeps
credentials out of argv and env), the SDKs, and the
[SSH agent](https://developer.1password.com/docs/ssh/agent/), where keys never leave the app. Recommendation:
support it through ssh-agent only; add an `op read` provider later if someone needs the key bytes. Service
account tokens are normally passed in an environment variable, so do not use that mode. Test with a mock
`op` script.

---

## 7. Vault registration and the saving helper

Commands:

```
bssh vault add | list | test [vault] | remove vault | favourite vault | favourite --none
bssh vault save key file [--to vault] [--target user@host[:port]] [--name name]
bssh vault save password [name] [--to vault] [--target user@host[:port]] [--stdin]
bssh vault save api [name] [--to vault] [--target https://service] [--account name] [--stdin]
bssh vault keygen [name] [--to vault] [--target user@host[:port]]
bssh vault scan [directory] [--to vault]
bssh vault link vault
```

Later: `save totp`, `test-key <host>` (10.4).

`--target` can be given several times; without `--to` and `--target` bssh asks. **The
user chooses the destination for every saved credential.** A favourite can be marked
(`bssh vault favourite <name>`): Enter picks it. With only one vault Enter picks that one, and otherwise Enter picks nothing. Every
save needs at least one target (section 8). No command takes a secret as an argument. KeePass profiles are
never offered as a destination.

Exit status: 0 it is done, 1 it is not, and bssh has said why, 255 the command makes no sense. On stdout there is only what another program could use: the list, the
`resource_id` of what was saved, and for `keygen` the line for `authorized_keys`.

### 7.1 Config file

`$XDG_CONFIG_HOME/bssh/vaults.toml` (Linux), `~/Library/Application Support/bssh/vaults.toml` (macOS),
`%APPDATA%\bssh\vaults.toml` (Windows). Created `0600` / owner-only, written by atomic replace.

**Built:** bssh reads a strict part of TOML of its own (`vault/base/toml.blood`: tables, texts, whole numbers, true and false, lists of texts), because
`pkg/toml` would be one more package to fetch. When bssh changes the file it changes only the lines it means, so comments and the order stay.
In the example `main` and `main_vault` are for later: this version says that it does not know them, and uses nothing of the file. A `kdbx` profile has
`path` and `login`, a `keeper` profile `url`, `folder` and `login`, and nothing else.

```toml
version = 1
# favourite = "home"               # optional; preselected, never automatic; not kdbx
# main_vault = "home"              # optional, 7.3

[vault.personal]
type  = "kdbx"
path  = "/home/u/passwords.kdbx"
login = "keychain"                 # keychain | main | prompt

[vault.home]
type      = "vaultwarden"
url       = "https://vw.example.lan"
client_id = "user.<uuid>"
device_id = "<uuid>"
login     = "keychain"

[vault.lab]
type       = "infisical"
url        = "https://infisical.example.lan"
ca_file    = "/etc/bssh/lab-ca.pem"
client_id  = "<id>"
project_id = "<id>"
env        = "prod"
path       = "/ssh"
login      = "keychain"             # keychain | prompt
# server_can_read_ack = true       # set after the one-time notice below

[vault.work]
type   = "keeper"
url    = "https://keepersecurity.eu"   # the region; only Keeper's own hosts
folder = "<shared-folder-uid>"     # where new records go, or a folder in it
login  = "keychain"
```

Never in this file: passwords, client secrets, one-time tokens, KSM configuration, access tokens, keys.
The parser rejects unknown keys, so a pasted secret is not silently kept. URLs with user-info are rejected.
The first time an Infisical profile is chosen as a destination, bssh says once:

```
Infisical keeps this so that its server can read it: the names of users and hosts, and the secrets themselves. Whoever runs "lab", the members of its project
and its backups have access. Go on? (yes/no):
```

The answer is remembered per profile (`server_can_read_ack`).

The file is security relevant (a changed `url` would send credentials elsewhere), so apply the same
ownership and permission checks as for key files. **Built:** the directory and the file have to belong to the user, nobody else may write to them, and a symbolic link
in place of the file is refused. `ca_file` may also belong to root. On Windows SYSTEM and the Administrators may own and write them, too. A file that fails this is not used, and bssh says so.

### 7.2 Where each vault's login lives

| Provider | Secret(s) stored |
| --- | --- |
| Vaultwarden | master password, API `client_secret` |
| Keeper | the bound KSM configuration (the one-time token is discarded after binding) |
| Infisical | machine identity client secret |
| KeePass | database password |

| OS | Store | Notes |
| --- | --- | --- |
| macOS | Keychain ([Keychain Services](https://developer.apple.com/documentation/security/keychain-services)) | Access is tied to the calling binary; behaviour for unsigned or rebuilt binaries **unconfirmed** |
| Windows | Credential Manager, `CredWriteW` | At most 2560 bytes per blob ([CREDENTIALW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw)); a KSM configuration has about 800 |
| Linux | [Secret Service](https://specifications.freedesktop.org/secret-service-spec/latest/) via libsecret, loaded at run time | Needs a D-Bus session and an unlockable collection |

Keychain entries use service `bssh` and account `<profile>/<secret-name>`, where the name is `client-secret`, `master-password`, `database-password` or `configuration`; on Windows the entry is called
`bssh:<profile>/<secret-name>`.

**Built** (`client/os/keychain.c`): Linux and Windows, not macOS. On Linux `libsecret-1.so.0` is loaded when it is needed and does not have to be there; bssh asks it only
if there is a D-Bus session. A keychain that is locked may open a window to unlock it, so the call runs beside everything else for up to two
minutes, bssh says after three seconds what it is waiting for, and the connection goes on meanwhile.
On Windows a login over the network, as with `sshd` and a key, has no Credential Manager: there it is as if there were no keychain.

**No keychain** (servers, containers, plain SSH sessions): bssh says
`There is no keychain that bssh can use here, so it asks for this login each time.` and records `login = "prompt"`.
It never falls back to a file, encrypted or not. For unattended use, `--credential-fd` or a helper (0.4, not built).
A kernel-keyring cache is possible later; it is not in v1. A locked keychain that cannot be unlocked
falls back to the prompt for that run without changing the config. If the vault refuses the login from the keychain, bssh says so, asks for it, and offers to
keep the new one there.

**Shown at `vault add`:** storing a master password in the keychain means that software
running as you, with the keychain unlocked, may be able to read it and so open the whole vault. `prompt`
avoids that.

### 7.3 Main vault (optional)

One vault's login unlocks the others: their logins are entries inside it, under a `bssh-logins` group or
prefix, and their profiles say `login = "main"`.

**Verdict: include in v1, off by default.** It helps headless machines (one typed password) and keeps
logins portable between machines. It adds a single point of failure, and on a desktop with a keychain it
gains little. A KeePass main vault works offline with one password, but bssh cannot write to it, so the user
creates the login entries by hand; otherwise use Vaultwarden.

Rules:

- One main vault per config. Its own login is `keychain` or `prompt`, never `main`. Depth is exactly one,
  so loops cannot exist; a config that violates this fails with `CredentialCycle` before any network call.
- A read-only main vault (KeePass) is allowed; bssh then shows what entry to create instead of saving.
- Unlock it lazily, once per process; read only the entry needed; lock and wipe after login.

| Failure | Behaviour |
| --- | --- |
| Main vault unreachable or locked | Offer to type the target vault's login once; never change the config |
| Wrong main password (3 tries) | Stop; do not fall through to other sources silently |
| Entry missing | Ask for the login, then offer to save it in the main vault (KeePass: show the entry to create) |
| Entry stale (target rejects it) | Ask for the new one; update only after it works and after confirmation |
| `vault remove` of the main vault while others use it | Refuse (`VaultInUse`) and list them |
| Main vault moved to V2 encryption | Same `UnsupportedEncryption`; dependents fall back to typing |

A copy of the main vault's password exposes every vault behind it. Say so when it is enabled.

### 7.4 Writing: support per provider

| Provider | Officially supported write | Item types used | Permission needed |
| --- | --- | --- | --- |
| Vaultwarden | No third-party contract (client API); `bw create` is official but rejected (1.5) | SSH key (5), Login (1), Secure note (2) | full account (the API key cannot be narrowed) |
| Keeper | Yes through the SDKs; the raw wire format is not published | `sshKeys`, `login`, `databaseCredentials` or `encryptedNotes` | app has **Can Edit** on a shared folder |
| Infisical | Yes, documented API | secret (string) | identity can create (and edit, to replace) secrets; create folders |
| KeePass | **no: read-only in v1** | entries the user writes (8.1) | read access and the password |
| 1Password | `op item create` | none in v1 | |
| Local files | not a vault: read-only provider | | |

#### Vaultwarden

```
POST {base}/api/ciphers                  (create)
PUT  {base}/api/ciphers/<id>             (replace)
{"type":5,"name":"<enc>","notes":null,"favorite":false,"reprompt":0,
 "organizationId":null,"folderId":null,"encryptedFor":"<own user id>",
 "sshKey":{"privateKey":"<enc>","publicKey":"<enc>","keyFingerprint":"<enc>"},
 "fields":[{"type":0,"name":"<enc>","value":"<enc>"}]}
```

Password or API key: `"type":1,"login":{"username":"<enc>","password":"<enc>","uris":[...]}`, or a secure
note `"type":2,"secureNote":{"type":0}` with a hidden custom field.
([ciphers.rs](https://github.com/dani-garcia/vaultwarden/blob/1.38.0/src/api/core/ciphers.rs))

- Every `<enc>` is an EncString type 2 with a fresh random IV. **Built:** each new item gets a random key of its own, sent as `"key":"<enc>"` under the user
  key, and all its texts are under that one. Bitwarden's clients do the same since server version 2024.2.0, and read such items always; Vaultwarden keeps
  the field as it is. With the user key alone a hostile server could put a text of one item in the place of another one's, and nobody would notice. With a
  key per item it can only exchange whole items, or texts within one.
- `encryptedFor` is **required by 1.37.5** and optional in 1.38.0: always send it. The user id is the one in `client_id` (`user.<uuid>`).
- `PUT` replaces the whole item. Send `lastKnownRevisionDate`, and preserve every field bssh does not
  understand. If that cannot be done (attachments, passkeys, unknown types), refuse to replace and offer a
  new item instead.
- All three `sshKey` fields are mandatory. Bitwarden stores no passphrase, so an imported encrypted key is
  stored decrypted inside the encrypted item: say so. Store OpenSSH format. ECDSA support in Bitwarden
  clients is behind a feature flag (`ssh-ecdsa` in Vaultwarden's `.env.template`).
- Names are not unique: check for an existing name with `GET /api/sync` first.
- **Built:** creating and deleting (`PUT /api/ciphers/<id>/delete`, which moves to the trash; only for what bssh itself has just made). No replacing.
- Never write to a V2 account. Organization items: not in v1.

#### Keeper

`create_secret` and `update_secret` on the same endpoint as 2.3
([core.py](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/python/core/keeper_secrets_manager_core/core.py)).
Create payload for a legacy shared folder:

```
{clientVersion, clientId, recordUid: <random>, folderUid, subFolderUid,
 recordKey: ECIES(recordKey, appOwnerPublicKey), folderKey: AES-GCM(recordKey, folderKey),
 data: AES-GCM(recordJson, recordKey)}
```

- The newer "Keeper Drive" (NSF) folders use a different payload (record key wrapped by the folder key
  only, padded data). The `bssh-ksm` helper gets this from the SDK; a native writer must implement both.
- Records can only be created inside a folder shared to the application. `appOwnerPublicKey` comes from
  binding; applications made with old clients lack it.
- `sshKeys` record: `keyPair` = `[{"publicKey","privateKey"}]`, `password` = passphrase. API keys:
  `encryptedNotes`, or `login` with the key in the password field.
- **Built** as in 8.1, API keys as `login`. A key file with a passphrase is saved as it is, and bssh asks for the passphrase at each login; one that somebody has written into the record is used.
  After saving, bssh reads the record back and compares it. If the answer to the saving got lost, bssh looks for the title instead of saving twice.
- **What a record can make bssh do.** A record is one piece of ciphertext, so a server cannot put one text of it into the place of another, as with Vaultwarden (1.4). Whoever may write into the shared folder can write any
  record, though. So the same rules hold: a password goes only to a login that the record names, in `bssh.target`, or if there is none in the one `host` and the one `login`; a record with a key pair never gives a password, because its
  `password` is the passphrase; no private key goes out as a password; two fields of the same type are an error and not a guess.
- Do **not** write through the `ksm` CLI: `ksm secret add field` takes values in argv and `add file` reads
  a plaintext template from disk ([docs](https://docs.keeper.io/en/keeperpam/secrets-manager/secrets-manager-command-line-interface/secret-command)).

#### Infisical

```
POST  {base}/api/v4/secrets/<NAME>    {"projectId","environment","secretPath","secretValue"}
PATCH {base}/api/v4/secrets/<NAME>    same body, to replace
POST  {base}/api/v2/folders           {"projectId","environment","name":"ssh","path":"/"}
```

([create](https://infisical.com/docs/api-reference/endpoints/secrets/create),
[update](https://infisical.com/docs/api-reference/endpoints/secrets/update),
[folder](https://infisical.com/docs/api-reference/endpoints/folders/create))

- **The server trims values.** Current source applies
  `val.at(-1) === "\n" ? val.trim() + "\n" : val.trim()`
  ([secret-router.ts](https://github.com/Infisical/infisical/blob/main/backend/src/server/routes/v4/secret-router.ts);
  since which version is **unconfirmed**). PEM keys survive. A password with leading or trailing whitespace
  would be altered: refuse to save it there.
- The effect of `skipMultilineEncoding` is **unconfirmed**; omit it and let the read-back decide.
- A response containing `approval` instead of `secret` means nothing was saved yet: `PendingApproval`.
- Check with `GET` before `POST`.
- **Built:** a key with a passphrase is saved as it is, and its passphrase is asked for at each login. It is not saved as `<NAME>_PASSPHRASE`: both beside each other
  would protect nothing. Also built: making the folder with everything on the way to it, and deleting what bssh itself has just made. No replacing.

#### Generating a key into a vault

`keygen` creates an Ed25519 key in locked memory with OpenSSL, serializes it
as unencrypted OpenSSH in that buffer (the vault encrypts it), saves, reads back, wipes, and prints only
the public key. The private key never touches disk. KeePass is not a destination (7.6). The line for `authorized_keys` goes to stdout, so
`bssh vault keygen ... > key.pub` makes the file, if somebody wants one.

### 7.5 Safe import

1. Read the source once through an open handle; parse it; if encrypted, ask for the passphrase and prove
   it decrypts. Derive public key and fingerprint.
2. Look for an existing item. If one exists, default to a new name; replacing needs typing the item name.
3. Write.
4. **Fetch again from the server or reopen the file** (no cache). Compare private key bytes, public key and
   passphrase in constant time. Allow no normalization beyond a documented final newline. Then sign a
   random challenge with the returned key and verify it with the original public key.
5. Only now print "Saved". On mismatch: `VerifyFailed`, keep the original, name the item left behind, and
   offer to delete it only if bssh created it in this run.
   **Built:** 1 to 5, for `save key`, `keygen` and the key offer. The value has to come back byte for byte, without any exception, and so do the targets. If there is an item of
   the same name, bssh writes nothing over it: it proposes another name, and with `--stdin` it stops. A
new key after a login takes the next free name by itself, up to nine for one login. If the answer to
   the request that saves is lost, bssh looks for the item instead of sending it again.
6. Then offer removal of the original. Default **No**; never automatic; never in non-interactive mode. Also
   refuse if the file changed since step 1 (compare identity, size and hash).
   **Built**, for `save key FILE` and `scan`, each file with a question of its own that only a typed `yes` answers. bssh looks at the file before the question and again after
   the answer: if it is another file by then, has other content, is a link, or has a second name on the disk (a hard link), it stays, and bssh says why.

```
The key is in the vault, and the file ~/.ssh/work is still there. ssh, scp and git use this file. They cannot use the vault, so without the file they do not
get in any more.
Deleting it does not make sure that the key is gone from this computer: an SSD, a file system with snapshots, a cloud folder or a backup may keep copies. The
file has no passphrase. If somebody else may have read it, a new key is better than a deleted file: bssh vault keygen
Delete ~/.ssh/work? (yes/no): yes
~/.ssh/work is deleted. Its public half, ~/.ssh/work.pub, is still there.
```

The sentence about `ssh`, `scp` and `git` comes if the file has one of the usual names or `~/.ssh/config` names it, the one about the passphrase if there is none.
bssh does not overwrite the file with random data, and claims nothing of the kind. The `.pub` file stays.

### 7.6 KeePass is read-only

v1 writes no `.kdbx` file, by native code or through `keepassxc-cli`: the user does not have KeePassXC, and a
faulty writer could destroy the whole password database. The KeePass provider implements only the read
interface, so no save, keygen or import screen lists it. Users add entries in KeePass with the fields of 8.1.
**Built:** `bssh vault link VAULT` lists the entries that are for logins with ssh, and says of those that it cannot use why. The ones that the user chooses
are noted in hosts.toml with their logins, as if bssh had saved them. No entry is used without that, so a KeePass file is never opened to look whether there is something for a host.
Writing can be reconsidered after the native reader has been fuzzed and round-trips a large corpus without
loss.

### 7.7 Scan

`bssh vault scan [dir]`, default `~/.ssh`, run only when typed. Not recursive, no symlink following,
regular files up to 64 KiB.

Reports private keys that are unencrypted: OpenSSH with cipher `none`, `BEGIN PRIVATE KEY`, PEM
`RSA/EC PRIVATE KEY` without `Proc-Type: 4,ENCRYPTED`. It prints name, type and fingerprint, and whether others may read the file, never key
material. Encrypted keys are counted, not offered. PuTTY's `.ppk` files are named, with a hint that PuTTYgen can export them.
**Built** like this. Without a terminal, or if no vault is registered, it is only the list. Otherwise it asks which ones should go into a vault, once for the vault and its login, and then
goes through 7.5 for each key. For whom a key is, bssh proposes from the name that it gave the file itself, and from the hosts in `~/.ssh/config` that name it.

**`.env` files and similar: not in v1.** Finding them needs broad directory walks and guessing which values
are secrets, with many false positives. A later `--env <file>` would take an explicit file, show variable
**names** only, let the user pick, and never print values. Until then, `vault save api` covers single
values.

### 7.8 Interfaces and errors

The design had a trait for reading and a second one for writing, so that a read-only provider has nothing to write with. **Built** (`vault/`), it is plain functions, because Blood has
no trait objects: a value that is an Infisical or a Vaultwarden vault at run time cannot be a trait.

```
Vault.open(profile, secrets, net)                  -> Vault        // logs in; closed after one use
Vault.read(id, what, net)                          -> Found        // the secret, its targets, and for a key its public half
Vault.find(name, net)                              -> ids and targets of what has this name
Vault.probe(net)                                   -> a remark     // may this login look into its place; nothing secret is read
Vault.folders(net)                                 -> the shared folders, for choosing one (Keeper only)
Vault.save(name, NewItem, passphrase, left, net)   -> resource_id  // the only way to write
Vault.delete(id, net)                              -> ()           // only for what bssh itself has just made
NewItem = { what: Key | Password | ApiKey, secret, public, fingerprint, targets }
```

- `Vault.save` is shared code: it looks for the name, creates, reads back, compares in constant time, and lets a key sign and verify something. No provider can skip a part of
  it, and none has a `create` that the client can reach. `left` tells the caller what stayed in the vault although it did not work.
- `what` is what the caller expects. An item of another kind is `WrongItemType`, never a guess.
- `net` sends one request and brings the answer, so the providers know nothing of sockets, and their tests need no network.
  For Keeper it is one question to `bssh-ksm` instead of a request (`vault/keeper/`). A native version would replace that file and nothing above it.
- KeePass has `open_file`, `read`, `find` and `logins` (for `link`) only, `save` and `delete` refuse it, and the list of destinations leaves it out by its kind.
- `Vault` and everything that holds a secret are linear types: the compiler refuses a path on which one is not closed and wiped.
- Not built: `replace` and `set_targets`, `Totp` and `RecoveryCodes`.

Added `VaultError` variants (**built:** `WriteUnsupported`, `AlreadyExists`, `PendingApproval`, `VerifyFailed`, `KeychainUnavailable`,
`ValueNotStorable`): `ReadOnlyProvider`, `WriteUnsupported` (this platform or item kind),
`AlreadyExists`, `Conflict` (changed since read), `VaultBusy` (open or locked elsewhere),
`PendingApproval`, `VerifyFailed`, `PartialWrite`, `KeychainUnavailable`, `CredentialCycle`, `VaultInUse`,
`ValueNotStorable` (for example whitespace Infisical would trim).

### 7.9 Screens

Questions show what Enter means in brackets. Secrets are typed without echo. Ctrl-C and Ctrl-D stop with nothing written. These are the real screens of what is built.

**Add**

```
$ bssh vault add
Which kind of vault is it?
  1  Infisical
  2  Vaultwarden
  3  KeePass file (KDBX 4), which bssh only reads
  4  Keeper (Secrets Manager)
The number: 1
A short name for it: lab
Address of the server, as in https://vault.example.com: https://infisical.example.lan
File with the certificate of a private authority, or nothing for what this computer trusts:
Client ID of the machine identity: 0b7c...
Project ID (in the settings of the project): 5f3a...
Environment [prod]:
Folder [/ssh]:
Logging in to infisical.example.lan.
client secret of the vault "lab":
The login works, and so does reading. Whether this login may save something shows when it does.
Keep this login in the keychain of this computer? (yes/no) [yes]
The vault "lab" is registered. New keys go there if you like, and: bssh vault save
```

Vaultwarden asks for `client_id of your API key`, `API client_secret` and `master password` instead, and the question about the keychain says that
the master password opens everything in that vault, and that whatever runs as the user may be able to read it while the keychain is open.
For KeePass it asks only for the file with its whole path and for the `database password`.
The file is written only after the login has worked. If it does not, bssh says why and asks everything again, with the old answers in brackets, except for the secrets.
A login that was put into the keychain is taken out again if the file cannot be written.

**Keeper** asks for a token and a folder. The token is good once, so bssh tries first whether `bssh-ksm` works and whether the keychain keeps something of that size:

```
A short name for it: work
In Keeper: Secrets Manager, your application, Devices, Add Device. The one-time token that it shows is good for this computer only, and once. If "Lock external WAN IP
Address" stays on there, Keeper lets this computer in only from the address that it has now.
One-time token, or a configuration in base64:
bssh makes a configuration out of the token, which uses it up. The configuration opens everything that is shared with the application: whatever runs as you may be able to
read it in the keychain while that is open. Keep it in the keychain of this computer? (yes/no) [yes]
Using the token at keepersecurity.eu.
Which folder do new keys and passwords go into?
  1  Servers (3 records)
  2  Servers/Databases (0 records)
  3  Old ones (12 records, only for reading)
The number: 1
The login works, and so does reading. The application sees 15 records. New ones go into the folder "Servers". Whether bssh may save something there shows when it does.
The vault "work" is registered. New keys go there if you like, and: bssh vault save
```

Right before the token is used bssh tries whether `vaults.toml` could be written with this vault in it. The configuration goes into the keychain and is read back before anything else happens. If something fails after that, such as a
folder that is not shared yet, it stays there, and the next `bssh vault add` with the same name goes on with it. Whoever does not want that is asked whether it should be deleted. When `add` ends without a vault it says that the
configuration is still there, and `bssh vault remove NAME` deletes it. `bssh vault list` does not show it: that reads only `vaults.toml`, and does not open the keychain, which could ask for a password. Without a keychain bssh says before it uses the token that the configuration will be shown once, on a page of its own that is not on the screen any more
afterwards, that it is saved nowhere, and that it has to be pasted at each login; `no` leaves the token unused. Only a typed `yes` takes the page away, and not Enter or Ctrl-D. The same page comes if the keychain fails after the token is spent.
A configuration in base64, as Keeper's own programs make it, is taken in place of a token.

**List, test, remove**

```
$ bssh vault list
NAME    TYPE         LOGIN     ADDRESS
lab     infisical    keychain  https://infisical.example.lan
home *  vaultwarden  prompt    https://vw.example.lan
work    keeper       keychain  https://keepersecurity.eu

* the favourite

$ bssh vault test lab
lab: the certificate, the login and reading are fine. Saving was not tried.

$ bssh vault remove lab
Remove "lab" from bssh, and its login from the keychain? What is in the vault stays there, but bssh does not find it any more. (yes/no):
```

Write permission often cannot be proven without writing, so bssh does not claim it.
For Keeper, removing also discards the configuration, so a new one-time token will be needed. The question says so. The device stays in the application until somebody removes it there.

**Save a key**

```
$ bssh vault save key ~/deploy
For which login is it? user@host or user@host:port: deploy@web1
For another one as well? Or nothing:
Where should it be kept?
  1  the vault "lab" (Infisical, infisical.example.lan)
  2  the vault "home" (Vaultwarden, vw.example.lan), your favourite
The number, or the name of a vault [home]: lab
The key: ssh-ed25519 SHA256:G3kJ...
client secret of the vault "lab":
Name in the vault [SSH_KEY_DEPLOY_WEB1_22_1BFC0D07]:
Saved in the vault "lab", and it came back from there as it was.
bssh uses it for deploy@web1:22 from now on.
infisical://lab/5f3a.../prod/ssh/SSH_KEY_DEPLOY_WEB1_22_1BFC0D07
The key is in the vault, and the file ~/deploy is still there.
Deleting it does not make sure that the key is gone from this computer: ... (7.5)
Delete ~/deploy? (yes/no):
The file ~/deploy stays as it is.
```

If hosts in `~/.ssh/config` name the file, or bssh has made it for a login, the first question is `It seems to be for deploy@web1:22. Is that right? (yes/no) [yes]`.

If the login has a key in a vault already, bssh asks whether it should use the new one from now on. An encrypted key: bssh asks for its passphrase first, to prove
that it opens. Infisical then keeps the file as it is; Vaultwarden, which has no place for a passphrase, gets the key without it, and bssh says so.

Later: replacing (`Type the item name to replace it:`).

**A new key**

```
$ bssh vault keygen deploy --to home --target deploy@web2
The new key: ssh-ed25519 SHA256:NrlX...
API client_secret of the vault "home":
master password of the vault "home":
Saved in the vault "home", and it came back from there as it was.
bssh uses it for deploy@web2:22 from now on.
This line belongs into ~/.ssh/authorized_keys on each server:
ssh-ed25519 AAAA... deploy
```

**Save a password or API key**

```
$ bssh vault save api github --to home
Address of the service, as in https://api.example.com: https://api.github.com
Name of the account there, or nothing: ci-bot
The API key:
The same again:
API client_secret of the vault "home":
master password of the vault "home":
Saved in the vault "home", and it came back from there as it was.
vaultwarden://home/0b7c1f3e-0000-4000-8000-000000000003

$ bssh vault save password db-admin --to home
For which login is it? user@host or user@host:port: admin@db1
For another one as well? Or nothing:
The password:
The same again:
...
bssh uses it for admin@db1:22 from now on. Before it sends it for the first time, it shows the server's host key and asks.
```

With `--stdin`, the value is read from a pipe (refused if stdin is a terminal), no question is asked,
one trailing newline is removed, and `--to` and `--target` are required. `--stdin` never replaces an existing item. The login of the vault comes from the keychain or
the controlling terminal.

**Scan**

```
$ bssh vault scan
These private keys in ~/.ssh have no passphrase, so whoever gets the file has the key:
  1  id_rsa  ssh-rsa SHA256:...  (others on this computer may read it)
  2  work  ssh-ed25519 SHA256:...
2 more have a passphrase. To put one into a vault as well: bssh vault save key FILE
Which ones should go into a vault? The numbers, "all", or nothing: 2
Where should it be kept?
...

~/.ssh/work:
It seems to be for anna@web1.example.com:2222. Is that right? (yes/no) [yes]
```

Each key then goes the way of `save key`, with a question of its own at the end whether to delete the file. The list is on stdout.

**Entries of KeePass**

```
$ bssh vault link mine
database password of the vault "mine":
old server: The entry does not say for which user it is.
These entries of "mine" are for logins with ssh:
  1  web  (SSH key for deploy@web1:2222)
  2  db  (password for admin@db1:22, admin@db2:22)
Which ones should bssh use? The numbers, "all", or nothing: all
bssh uses it for deploy@web1:2222 from now on.
bssh uses it for admin@db1:22 from now on. Before it sends it for the first time, it shows the server's host key and asks.
...
```

---

## 8. Saved targets

Every credential bssh saves carries **who and where**: a non-empty list of targets, written both into the
vault item and into bssh's host list (section 9). There is no way to save one without it.

A target is a URI:

```
ssh://<user>@<host>:<port>          user percent-encoded, port always written, IPv6 in brackets
<service-url>  +  <account>         for API keys, for example https://api.example.com and ci-bot
```

A user or an account must not have letters in it that a terminal acts on or that turn the direction of writing around (control characters, also U+0080 to U+009F, and U+202E and its kind).

Canonical form before storing or comparing: host name in ASCII lowercase without a trailing dot
(international names must be given in punycode in v1), IPv6 in
[RFC 5952](https://www.rfc-editor.org/rfc/rfc5952) form, user name byte for byte. A name and an IP address
are **different targets**, even when they reach the same machine.

### 8.1 Fields per vault

**Vaultwarden.** All names and values below are encrypted on the client (EncString type 2).

| Saved thing | Item | Fields |
| --- | --- | --- |
| SSH password | Login (1) | name `ssh user@host:port`; `login.username`, `login.password`; one `login.uris[]` entry per target with `uri` and `uriChecksum` (base64 SHA-256 of the URI) |
| SSH key | SSH key (5) | **no URI field exists**: one custom text field `bssh.target` per target, repeated; value is the target URI |
| API key | Login (1) | name `api <label>`; `login.username` = account, `login.password` = key, `login.uris[]` = service address |

Bitwarden clients drop URIs whose checksum does not match on items that have their own item key
([login.rs](https://github.com/bitwarden/sdk-internal/blob/main/crates/bitwarden-vault/src/cipher/login.rs),
[cipher.rs](https://github.com/bitwarden/sdk-internal/blob/main/crates/bitwarden-vault/src/cipher/cipher.rs)),
so always write it. bssh drops them as well, on every item (1.4). An item that an old client has made may have an address without a checksum. bssh then says so, and that opening
the item in a Bitwarden client of today and saving it there helps, or `bssh vault save password`. Whether the custom fields of an SSH key item and `ssh://` URIs survive editing in every
official client is **unconfirmed**: test it.

**Keeper** ([field types](https://docs.keeper.io/en/keeperpam/secrets-manager/about/field-record-types)).
`host` is `{"hostName","port"}`.

| Saved thing | Record type | Standard fields | Custom fields |
| --- | --- | --- | --- |
| SSH password | `serverCredentials` | `host`, `login`, `password`; title `ssh user@host:port` | `text` labelled `bssh.target`, one per target |
| SSH key | `sshKeys` | `login`, `keyPair`, `password` (passphrase), `host` | same |
| API key | `login` | `login` = account, `password` = key, `url` = service | none |

The standard `host` and `login` hold the first target for people reading the record; `bssh.target` is the
full list, so one key can serve different users on different hosts.
If somebody has made a record by hand and it has no `bssh.target`, its one `host` and one `login` count (port 22 if none is there). A host with an `@` in it is no target.

**Built:** exactly this. Names can be chosen with `[name]` or `--name`; those in the table are what bssh proposes. Targets of an SSH key without the field, or of a login without an address
that is a target, are simply unknown: only a password needs one (10.1).

**Infisical.** A secret is only a name and a value, so the target goes into `secretMetadata`, a list of
`{key (1 to 255), value (up to 1020), isEncrypted}` accepted by create and update and returned by read
([create](https://infisical.com/docs/api-reference/endpoints/secrets/create),
[read](https://infisical.com/docs/api-reference/endpoints/secrets/read)):

```
secretMetadata: [ {"key":"bssh.target.1","value":"ssh://root@web1:22","isEncrypted":true},
                  {"key":"bssh.target.2","value":"ssh://root@10.0.0.5:22","isEncrypted":true} ]
```

- Tags need separately created tag IDs and are not used. `secretComment` (up to 10000) is the fallback if
  read-back shows the self-hosted server does not keep metadata: one `bssh.target=<uri>` line per target.
  **Built:** both are always written, because people read the comment in the web page. Targets are read from the metadata, or from the comment if there are none. The account of an API
  key is `bssh.account`. `isEncrypted` is set: according to the source such values are encrypted in the database and hidden in the audit log.
- `PATCH` sends the whole list, so read, change and write, keeping entries that are not `bssh.*`.
- Names are unique per folder. Readable part plus a hash of the exact text, so that `web-1` and `web_1`
  cannot collide:

```
SSH_PW_<USER>_<HOST>_<PORT>_<h8>       password
SSH_KEY_<USER>_<HOST>_<PORT>_<h8>      key for one host
SSH_KEY_<LABEL>_<h8>                   shared key, named by label
API_<SERVICE>_<ACCOUNT>_<h8>
h8 = first 8 hex digits of SHA-256(canonical first target, or the label), other characters become _
```

The name is fixed at creation and is not renamed when targets change. If it already exists, never
overwrite: the next name has `_2` behind it (in Vaultwarden ` (2)`).

**KeePass (read only).** bssh reads entries the user wrote:

| Field | Use |
| --- | --- |
| `URL` | `ssh://[user@]host[:port]`; port defaults to 22 |
| extra attributes `KP2A_URL`, `KP2A_URL_1`, ... | more targets (KeePassXC "additional URLs", [source](https://github.com/keepassxreboot/keepassxc/blob/develop/src/core/EntryAttributes.cpp)) |
| `UserName` | user when the URL has none; if both exist and differ, the entry is rejected |
| `Password` | login password, or key passphrase on a key entry |
| attachment + `KeeAgent.settings` | private key (4.3) |

A password entry without a user and a matching URL is never sent. For API keys, `URL` is the service and
`UserName` the account.

**Built** for passwords and keys. A user name in the URL may be percent-encoded; a password in it (`ssh://user:password@host`) is refused. bssh does not read API keys back from any vault yet.

### 8.2 Lists and updates

One item, many targets (at most 100). A target is added only after a successful, host-key-verified login
there and after the user confirms. The update is read, modify, write with the revision seen at read, then
read-back; a concurrent change gives `Conflict`. Removing a host removes that target; removing the last
target asks whether to delete the item. For KeePass, bssh tells the user what to edit.

### 8.3 What this reveals

- **Someone who can read the vault** gets a map: host names, ports, user names and which credential opens
  each. A shared key item lists everything it opens.
- **Infisical** is the weakest here: the server decrypts, so its operator, project members and backups see
  names, targets and values; secret names (which contain user and host) may appear in audit logs.
- **Vaultwarden, Keeper and KeePass** encrypt these fields on the client side.
- **Someone who can read hosts.toml** gets the inventory, the authentication type per host and vault item
  identifiers, but no secret. This also defeats `HashKnownHosts`, which hides host names in `known_hosts`.

## 9. Host list: hosts.toml

Next to `vaults.toml`, same ownership and permission checks, atomic replace, unknown keys rejected.
**Never a secret.**

**Built for vaults:** `credential` of a login, for `auth = "key"` and `auth = "password"`, and `password_fallback` for the password of a login that has a key. bssh looks for the entry with exactly this user, address (after `HostName` of ssh_config) and port. Only if there is one with
a `resource_id`, a vault is asked at all; for all other logins no vault hears anything. bssh writes `address`, `port`, `user`, `auth`, `credential`, `password_fallback` and `secret_host_keys`, changes no other line of the file, and does not mind keys that it does
not know, since the host list may have more. If the file is damaged, bssh says so and logs in without it. The same goes for a file that somebody else owns or may
write to, or whose directory is such a one: wherever bssh reads this file, it checks the same.

If the server does not take the new key, the file becomes what it was, letter by letter, or goes if there was none. If something else changed it in the
meantime, only `auth` and `credential` of this login get the values back that they had. Before bssh writes `hosts.toml` or `vaults.toml`, it reads the new text as
it would read the file, and writes nothing that it could not read again. Files that begin with a byte order mark, as Notepad makes them, stay so.

The key of the entry is tried first, before the files in `~/.ssh` and the agent. Because bssh keeps no public halves here, it has to fetch the key before it can ask the server
whether it takes it. It is left out if `-i` was given together with `IdentitiesOnly`, and with `PubkeyAuthentication=no`.

```toml
version = 1

[host.web1]
address    = "web1.example.lan"
port       = 22
user       = "deploy"
protocol   = "auto"              # auto | bssh | ssh2
auth       = "key"               # key | password | agent
credential = "infisical://lab/<project>/prod/ssh/SSH_KEY_DEPLOY_WEB1_EXAMPLE_LAN_22_1A2B3C4D"
aliases    = ["web"]
# passphrase = "<resource_id>"   # optional, for an encrypted key
# password_fallback = "<resource_id>"   # kept password after switching to a key (10.6)
# suggest_key = false            # "don't ask again for this host"
# totp = "<resource_id>"         # one-time code seed (11.2)
# totp_fill = "ask"              # ask (default) | auto
# secret_host_keys = ["SHA256:..."]   # server keys that may get the saved password or code (10.1)
```

The list of hosts (`bssh` without arguments, [cli.md](cli.md) section 13) reads and writes this file as well. It shows which vault has the key of a host, and leaves
`credential` as it is when a host is changed: right before it writes, it reads the file again. It knows these
keys more, all optional: `group = "prod"` and `tags = ["eu", "db"]` to find hosts by, and `jump = "[user@]host[:port]"`, which is `-J` for
this host. It writes `address`, `port`, `user`, `jump`, `group`, `tags` and `aliases`, and keeps every other line of an entry as it is, comments
too. `panel = true` or `false` in an entry, or in front of the first entry for all hosts, says whether a session there begins with the
panel beside its shell ([cli.md](cli.md) section 15.1); `theme = "name"` in the same two places names the colour theme
([cli.md](cli.md) section 16), and `compression = true` or `false` there says whether output comes compressed ([cli.md](cli.md) section 3.1).
`x11 = true`, `false` or `"trusted"` in the same two places says whether graphical programs show their windows here ([cli.md](cli.md) section 17), and
`x11_clipboard = true` or `false` whether they get to the clipboard of Windows (the same section). A value of `compression`, `x11` or `x11_clipboard` that is none of these counts as `false`, and bssh says so.
`desktop = false`, `desktop_port = 3390` and `desktop_clipboard = true`, in the same two places, are about the remote desktop of a host ([cli.md](cli.md) section 18).
The form of the list sets `x11` and, on Windows, `x11_clipboard` for a host; it keeps all the other lines. The file is `$XDG_CONFIG_HOME/bssh/hosts.toml` (`~/.config/bssh`), on macOS `~/Library/Application Support/bssh`, on Windows
`%APPDATA%\bssh`. A file that cannot be understood is not used and never written over: the list names the line.

`secret_host_keys` is written when a password or code seed is saved after a login, with the key that server showed. At most the last eight stay.
Without it a saved secret would follow the host **name**: whoever cleans up `known_hosts` after a "changed key"
warning would hand the password to the new key's owner without noticing.

`credential` is a `resource_id` (section 13), a `file://` path, `agent:SHA256:...`, or `"prompt"` (type the
password each time).

**Relation to `~/.ssh/config`: read, never rewritten.**

1. A name or alias in hosts.toml wins, and its stated fields override ssh_config.
2. Otherwise ssh_config resolves the typed name to `HostName`, `Port` and `User`; hosts.toml is then searched
   for that exact target to find the credential.
3. Command-line options override both.

Which ssh_config options count, and when bssh stops instead of connecting differently than `ssh` would, is in
[cli.md](cli.md) section 4. Other SSH clients do not know
about vault keys: bssh can print a suggested ssh_config block, but does not write it.

## 10. Password login and switching to a key

The rules for bssh servers are in [auth.md](auth.md): password policy (A2), messages (A3) and guessing limits
(A5). For SSH-2 servers see "Password login" in section 13 of [protocol.md](protocol.md). In both cases it is opt-in,
after the host key was verified, and the password is offered for **first contact**, followed by the offer to
register a key.

### 10.1 Which password is sent where

A stored password is sent only if **all** hold: the resolved user, host and port equal a target in the vault
item; they equal the hosts.toml entry that references it; `known_hosts` already has a matching key for
that host (stricter than the protocol, which also allows first-use acceptance for typed passwords); and the
server's key is one of the `secret_host_keys` in that entry.
Otherwise `TargetMismatch`: nothing is sent and the user is told which values differ.

| Situation | Behaviour |
| --- | --- |
| Address, port or user changed (hosts.toml, ssh_config or command line) | Stored password not used. Prompt. After success, offer to add the new target |
| Same machine by name and by IP | Two targets. Using the second asks once. Add it only after confirmation, and say whether its host key equals the first one |
| Same host key on another address | A hint only (cloned machines share keys): never adds a target automatically |
| DNS now points elsewhere | Target unchanged; the host key check stops a wrong machine |
| Host key changed | Connection stops (protocol.md 4.9); nothing is sent |
| Host key replaced in `known_hosts` since the password was saved, or a new computer without `secret_host_keys` | Stored password not sent unasked. Show the old and new fingerprint and ask: "Send the saved password to this server? [y/N]". After a successful login the new key is added |
| Stored password rejected | No automatic retry. Prompt; after success offer to update the item |

Keys are different: a signature is bound to the session and reveals no secret, so a key may be offered to a
target that is not on its list. After success, offer to add the target.

**Built**, stricter in some places and simpler in others:

- hosts.toml has to name the item for exactly this user, address and port, or no vault is asked. Then the item itself has to name the same login: whoever can change only one of the two
  gets nothing. If it does not, bssh says for whom the password is and that it was not sent, and asks for one.
- bssh asks before it fetches the password if the server's key is not one of `secret_host_keys`, and shows the fingerprints, the old ones and the one now. That is so after every change
  of the key, also if the user has just accepted it for `known_hosts`, and at the first login after `bssh vault save password` or `link`, which know no server yet. A yes is noted only after the
  login has worked.
- If the login has a key in a vault as well, the password is only a way back in: `The key for anna@web1 was not enough. Send the saved password as well?`
- It is sent once. If the server does not take it, bssh says so and asks for one as always. It is also the answer if the server asks in its own words (`keyboard-interactive`): only to a
  single question without echo that is about a password and not about a code or a one-time password, and never to one after that.
- With `BatchMode=yes`, or where there is no terminal to ask at (a service, cron), bssh tries only keys, as it always does there, so a saved password is not sent. A program that somebody
  starts in a terminal, such as `rsync -e bssh`, can use it, and the questions appear in that terminal.
- **An item in Vaultwarden without a key of its own is refused for passwords.** Bitwarden's older clients make such items. All their texts are under the one key of the account, so a hostile server could put
  another item's password in this one's place, and bssh would send it to the wrong host. Saving it again with bssh helps, or editing it with a current client.
  Infisical gives no such protection: its server has the values in the clear (3.5), so it could change them as it likes. A KeePass file is checked as a whole.
- **A private key is never a password.** Whatever the vault says, a text that is a private key in any format (PEM and OpenSSH, with a passphrase or without, and PuTTY), or that has more than one line,
  is not sent as a password, and not saved as one. Otherwise a vault and an SSH server that work together could get a key that also opens other servers (1.4).
- In Vaultwarden only a login item (type 1) has the password of a login, and only its addresses with the right checksum say for whom it is. A place that says something else is counted and not shown.
- Not built: adding a target to an item (rows 1 and 2 offer it). bssh offers to save another item instead.

### 10.2 Saving after success

Offer to save only after the server accepted the password. Show user, host and port and let the user choose
the vault (7). KeePass is never offered. If no writable vault is registered, record the host with
`credential = "prompt"`.

**Built:** the question comes before the shell, once, and only after a login for a shell on a terminal in which a person typed the password. First comes the one about a key, which is safer; the one about
the password only if the answer to that was no, or if a key is not possible. Enter means no. `never` writes the account to `no_password_offer`, beside `no_key_offer` (cli.md section 11). What was
typed is kept in locked memory until then, for the last server of the way only, and wiped when the shell begins. If the saved password was wrong and the typed one right,
bssh offers to save that one in its place, and takes the old one out of the same vault if it was for no other login. Without a writable vault there is no question, and nothing is recorded.

### 10.3 Switching to a key

**What the client does is in cli.md**, with a file in `~/.ssh` in section 11, with a vault in section 14. 10.4 and 10.5 describe it as it is built, except for `test-key` and targets that are added to an item.

After a successful password login, recommend a key: yes, no, or never for this account. `never` sets
`suggest_key = false`. Never offered in non-interactive runs. Nothing runs on the server before the user says yes. A bssh server says in `AuthSuccess` whether this connection may register a key
and whether it recommends doing so (protocol.md §5.1).

**Which key.** With a registered vault, Enter means **a new Ed25519 key for this login**, generated into a vault (7.4), and the user chooses which one; a file in `~/.ssh` stays a choice.
Without a vault, a key that the user has already and that fits is the default (cli.md section 11). Keys in files and in the agent are listed in both cases.

| | One key per host (default) | One shared key |
| --- | --- | --- |
| Leaked key | opens one host | opens every host on its list |
| Rotation | one host | every host, and you must remember them all |
| Vault | more items, and each host needs one | one item |
| Reveals | one target per item | the whole list in one item |

**Order of steps.** Save the key and read it back (7.5) **before** installing it, so a key can never be on a
server and nowhere else. **Built:** make the key in locked memory, save it, read it back, write the reference into hosts.toml, and only then talk to the server about it.

**When something goes wrong**, bssh does this:

| What happens | In the vault | In hosts.toml |
| --- | --- | --- |
| The vault does not take the key, or cannot be reached | Nothing. bssh asks again where to keep it, and the server has heard nothing | As before |
| Something else comes back than what was saved | It is taken out again, or bssh names the place where it still is | As before |
| The server refuses the key, or the login with it fails, and the key is certainly not on the server | It is taken out again (Vaultwarden: to the trash) | As before, also the reference to an older key |
| The connection ends, and nobody knows whether the server has the key | It stays, and bssh says so | The new reference stays |
| At a later login the vault is not there, refuses the login, or the key is gone | | bssh says so in one sentence and goes on with the other keys and the password |

### 10.4 Installing the public key

**Branch 1, bssh server:** send the native `KeyRegister` message (auth.md A6) over the authenticated
connection. No shell probe, no file editing; the server writes the line, tagged `bssh-new:` until the key is
first used. Rollback uses `KeyRemove`. If the server refuses registration, show its reason and stay on
password. On Windows, reply `SHARED_FILE` means the key file belongs to all administrators: ask before resending.
Then continue at 10.5.

**Branch 2, any other SSH-2 server:** only the public key is sent, on standard input. First comes a harmless question, `uname -s`. If the last line of the answer
is the name of a POSIX system, the script below runs. If not, bssh tries the PowerShell one, which does nothing where there is no PowerShell. If neither
answers, **do not guess**: print the line for the key file and a command.

Every answer of a script begins with a random word that bssh made up, so what the user's start files print is not mistaken for one.

**POSIX.** Modeled on [ssh-copy-id](https://github.com/openssh/openssh-portable/blob/master/contrib/ssh-copy-id). The command is `exec sh`, and the script comes on
its standard input, so neither csh or fish nor their quoting matter. All of it is one function that the last line calls: if the connection breaks
in the middle of the script, nothing runs.

- `umask 077`; create `~/.ssh` and `authorized_keys` only if missing.
- Look for the same base64 blob on any line. Present and
  unrestricted: skip. Present with options (`command=`, `from=`, `restrict`): stop and show the line, do not
  add a second one. Comments do not count.
- Back up to `authorized_keys.bssh-backup-<random>`. It is removed as soon as the check below has passed, and stays only if the file is damaged.
- If the file is non-empty and lacks a final newline, add one; then **append** one line with comment
  `bssh:<user>@<client>:<random>`. Never rewrite or rename the file, which preserves symlinks, owner, mode
  and security labels.
- Read the last line back and check the size. A full disk or quota shows up here: the file is then cut back to its old size, unless somebody else has
  written behind it.
- Run `restorecon -F` on the directory and file if the command exists (SELinux).
- Do not change permissions of existing files silently. `StrictModes` rejects a home, `.ssh` or file
  writable by others ([sshd(8)](https://man.openbsd.org/sshd.8)); for a symlinked home the resolved
  directory is what matters. If the key then does not work, name those paths and offer `chmod go-w` on exactly them.

**Windows OpenSSH** ([key management](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement),
[configuration](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)).
Run Windows PowerShell with `-NoProfile -NonInteractive -EncodedCommand` (the default shell may be `cmd`, which takes 8191 letters). It may need many seconds to
start, so each step has a minute.

- Ordinary user: `%USERPROFILE%\.ssh\authorized_keys`.
- Member of Administrators (SID `S-1-5-32-544`): the default configuration reads
  `%ProgramData%\ssh\administrators_authorized_keys` instead, unless `sshd_config` there no longer names it. **That file is shared by all administrator
  accounts**, so the key may then log in as any of them: the script says so and changes nothing, and bssh asks before it runs again. A new file gets an ACL for only
  Administrators and SYSTEM; that of an existing one stays.
- Append ASCII, without a BOM. If an existing file is UTF-16, stop and report; do not mix encodings.
- Same duplicate and final-newline rules. No backup: the file is open for this program alone while it writes, and is cut back if that fails. The key login
  test decides whether it was the right file.

**Not installable.** Network devices, appliances, restricted shells, forced commands, SFTP-only accounts:
bssh prints the line for the key file, leaves the host on password login and, once there are vaults, offers `bssh vault test-key <host>` for
after manual installation. Some systems use another file (OpenWrt root:
`/etc/dropbear/authorized_keys`, handled by ssh-copy-id); v1 reports rather than special-cases.

### 10.5 Verify, then change the host entry

1. Open a **new** connection, behind the same jump hosts. No multiplexing, no resume of the old session, no other key, no password or
   `keyboard-interactive` method.
2. Offer only the new key, in the bytes that came back from the vault. The host key must be the same.
3. Require full authentication success. The user's session then goes on over this connection, so no command is needed.
4. `auth = "key"` and `credential` in hosts.toml were written before the installation, so that a crash between the two leaves no key that nobody finds. If the key does not work they go back to what they were.

The password connection stays open until step 3 passes.

| Failure | Likely cause | Result |
| --- | --- | --- |
| Public key rejected | `PubkeyAuthentication no`, other `AuthorizedKeysFile` or `AuthorizedKeysCommand`, permissions, algorithm not allowed, `Match` rule | Host stays on password |
| Partial success (password still required) | `AuthenticationMethods publickey,password` or MFA | Host stays on password; explain |
| Vault read fails | vault locked or unreachable | Host stays on password |

**bssh servers and password policy.** Under the server's `until-key` policy, the first successful key login
ends password login for the account (auth.md A2, A6.4). The question that offers the key says this, so its yes is the consent; the
new key must already be saved and read back before the test.

**Rollback, bssh server.** Send `KeyRemove` on the password connection. The server removes the line only while it
is still tagged `bssh-new:`. If that connection is gone, the line stays as a working key and the password
stays open until the key is first used: say so.

**Rollback, other servers.** On failure, take the line just added away again, without a question: only if it is still the last line of the file, by cutting the
file there, so nothing else moves. Otherwise it stays, and bssh says so. A new key is deleted only if it is certain that no server has
it. If the connection drops mid-way, the next run finds the key already present and continues.

### 10.6 After the switch

Ask what to do with the stored password. The default depends on whether it still works:

| Server | Default | Why |
| --- | --- | --- |
| bssh with `until-key` (the server's default) | **Remove** | The password no longer opens a remote login once a key is in use. It may still be the account's password at the console or for `sudo`: say so, and let the user keep it for that. |
| bssh with `always`, and every other SSH server | **Keep** | It is still a way back in. |

After the switch on an `until-key` server, a lost key means console access or the administrator
(auth.md A2.4). Recommend registering a second key, kept in another place.

**Keep:** it stays in the vault and hosts.toml records `password_fallback`, used only when the user asks
(`bssh --password <host>`). **Remove**
deletes the password item (or just this target if the item lists several), after confirmation: Vaultwarden
`PUT /api/ciphers/<id>/delete` (moves to trash), Infisical
[`DELETE /api/v4/secrets/<NAME>`](https://infisical.com/docs/api-reference/endpoints/secrets/delete), Keeper
`delete_secret`. KeePass: the user removes it.

**Built** without the two defaults: bssh asks `Take it out of the vault? (yes/no)`, says before it whether the password still opens a login there, and Enter keeps it. It is deleted only if the
item is for this login and no other. If it stays, hosts.toml has it as `password_fallback`, and bssh asks before it sends it (10.1). `bssh --password` is not built.

**bssh never changes the server's login settings.** For other servers it shows this and
runs nothing:

```
Password login is still enabled on the server. To disable it:
  1. Keep this session open until you have tested a new one.
  2. Check that every person and tool that logs in here has a key, and that you have console access.
  3. In sshd_config (or a file in sshd_config.d read before others: the first value wins):
       PasswordAuthentication no
       KbdInteractiveAuthentication no
  4. sudo sshd -t      then reload the SSH service.
  5. From a second terminal, log in with the key.
Windows: edit %ProgramData%\ssh\sshd_config and restart the sshd service.
```

See [sshd_config(5)](https://man.openbsd.org/sshd_config.5).

### 10.7 Screens

The real screens for a new key are in cli.md sections 11 and 14, and the ones for a stored password in section 14. What follows is the design; what differs from it is said above.

**Password login**

```
$ bssh deploy@web1
Host key verified (SHA256:...).
No key for deploy@web1:22. Log in with a password? [Y/n]
deploy@web1:22 password (hidden):
Logged in.
Save this password for deploy@web1:22? [y/N]: y
Save to: [1] lab  [2] home ★  (Enter = ★):
Saving... reading back... identical.
```

Stored but not matching:

```
Saved password is for deploy@web1.example.lan:22, you are connecting to deploy@10.0.0.5:22.
It was not sent.
deploy@10.0.0.5:22 password (hidden):
Logged in. Same host key as web1.example.lan.
Also use the saved password for deploy@10.0.0.5:22? [y/N]
```

**Recommendation**

```
A key is safer than a password here.
[S]witch to a key now, [n]ot now, [d]on't ask again for this host: s
Key: [N]ew key for this host, [E]xisting key:
Save new key to: [1] lab  [2] home ★  (Enter = ★):
Create ed25519 key, save it in "home", add its public part to deploy@web1:22? [Y/n]
Saving key... reading back... identical.
Installing public key... added to ~/.ssh/authorized_keys (backup made).
Testing key login on a new connection... OK
web1 now uses the key.
Keep the stored password as a fallback? [K]eep / [r]emove:
<server settings text from 10.6>
```

**bssh server**

```
$ bssh deploy@web2
No key for deploy@web2:22. Log in with a password? [Y/n]
deploy@web2:22 password (hidden):
Logged in. This server recommends registering a key.
[S]witch to a key now, [n]ot now, [d]on't ask again for this host: s
Save the new key to: [1] lab  [2] home ★  (Enter = ★):
Saving key... reading back... identical.
After the first key login this server will stop accepting your password. Continue? [y/N]: y
Registering key with the server... done.
Testing key login on a new connection... OK
```

**Failure**

```
Testing key login on a new connection... the server refused the key.
web1 still uses your password. Nothing on this computer changed for this host.
Remove the public key that bssh just added to the server? [Y/n]
The new key is still saved in "home". Delete it? [y/N]
```

**Server that cannot be installed to**

```
This server does not offer a shell bssh can use. Add this key yourself:
ssh-ed25519 AAAA... bssh:deploy@laptop
When done, run: bssh vault test-key web1
```

---

## 11. Multi-factor authentication (client side)

Optional. The server side is in [auth.md](auth.md): policy (A7), codes and recovery (A8), the login dialog
(A9), enrolment messages (A10) and FIDO keys (A11). 11.7 maps what the client needs to those sections.

### 11.1 Where a TOTP seed can live

A TOTP seed is a shared secret; the code is
[RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) over it. **bssh computes the code itself** in every
case, from the seed it reads (`std.crypto.hmac_sha1`/`sha256`/`sha512`, base32 in `std/enc/base32.blood`),
and wipes the seed. It never asks a vault for a code.

| Vault | Field | Formats it holds | Write in v1 | What reading it exposes |
| --- | --- | --- | --- | --- |
| Vaultwarden | `login.totp` of a Login item (encrypted); SSH key items have no such field | bare base32, `otpauth://`, `steam://` ([totp.rs](https://github.com/bitwarden/sdk-internal/blob/main/crates/bitwarden-vault/src/totp.rs)) | yes | the seed, and that item's password; the API login can read the whole vault |
| Keeper | field type `oneTimeCode` ([field types](https://docs.keeper.io/en/keeperpam/secrets-manager/about/field-record-types)) | `otpauth://`; the SDK computes SHA-1/256/512 with 6 to 8 digits, no Steam ([utils.py](https://github.com/Keeper-Security/secrets-manager/blob/master/sdk/python/core/keeper_secrets_manager_core/utils.py)) | yes, needs Can Edit | the seed and every field of the record; all records shared to the application |
| Infisical | no TOTP secret type: a string secret holding the `otpauth://` URI | whatever was stored | yes | the seed, to the identity **and the server** |
| KeePass | `TimeOtp-Secret` (`-Hex`, `-Base32`, `-Base64`), `TimeOtp-Algorithm`, `-Length`, `-Period` ([KeePass](https://keepass.info/help/base/placeholders.html)); or KeePassXC `otp`, older `TOTP Seed` + `TOTP Settings` ([Totp.h](https://github.com/keepassxreboot/keepassxc/blob/develop/src/totp/Totp.h)) | plain, hex, base32, base64; `otpauth://` (KeePassXC also reads KeeOtp and Steam variants) | no (read-only) | the whole database once unlocked |

Infisical also has [TOTP dynamic secrets](https://infisical.com/docs/documentation/platform/dynamic-secrets/totp),
where the server computes the code and the seed stays there. Self-hosted dynamic secrets need a
[paid licence](https://infisical.com/docs/documentation/platform/dynamic-secrets/overview), so v1 does not
use them. Whether Keeper's vault UI shows a `oneTimeCode` field added by KSM is **unconfirmed**.

**Accepted for login:** TOTP with SHA-1, SHA-256 or SHA-512, 6 to 8 digits, period 15 to 120 s; defaults
SHA-1, 6, 30. A bare base32 string means the defaults; ignore spaces and missing padding
([key URI format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)). Steam codes
(5 letters, Steam's own alphabet) and counter-based HOTP (which needs writing a counter back) are rejected
with `UnsupportedFormat`. Show the seconds left; near the end of a period wait for the next one, and never
submit the same code twice. A wrong system clock is the usual cause of a rejected code: say so.

A saved seed is a credential like any other: it has targets (8), and in vaults it is stored as a Vaultwarden
Login item with `login.totp`, a Keeper `login` record with `oneTimeCode`, or an Infisical secret
`SSH_TOTP_<USER>_<HOST>_<PORT>_<h8>`. `bssh vault save totp` takes a URI or base32 seed from a hidden
prompt, which also covers seeds issued by other SSH servers.

### 11.2 Filling the code

hosts.toml: `totp = "<resource_id>"` and `totp_fill = "ask"` (default) or `"auto"`.

bssh offers the vault code only when **all** hold:

1. the seed item's target list and the hosts.toml entry both equal the user, host and port connected to;
2. the host key matched `known_hosts` and is one of the entry's `secret_host_keys` (10.1; if not, ask first,
   also with `totp_fill = "auto"`);
3. the first factor was already sent on this connection. After a key, the server must have accepted it.
   After a password, a bssh server asks for the code whatever the password was and never says which part was
   wrong (auth.md A9.1), so acceptance cannot be required; nor may the client claim it on screen;
4. the prompt is recognisably a one-time code: on bssh servers, `kind` 2 of `AuthPrompt` (auth.md A3.1); on
   SSH-2, exactly one `keyboard-interactive` prompt whose text matches a fixed list
   (`Verification code:` as sent by
   [pam_google_authenticator](https://github.com/google/google-authenticator-libpam), `One-time password`,
   `OTP`, `TOTP`, `Authentication code`), not asking for a new password;
5. no code was already sent on this connection.

Otherwise the user types. Typing a code from any authenticator app is **always** possible, including when
filling is on.

**What a malicious server can gain.** The prompt text is its choice, so it can make anything look like a code
request. The seed is chosen by the saved target, never by the prompt, so the most it gets is a code for
**its own** account: a code that is useless elsewhere unless the same seed was registered at another
service (never reuse seeds). It cannot obtain the seed, and a password is never sent to a code prompt or a
code to a password prompt by the vault path. The real risk is a relay: a machine that passes the host key
check (stolen host key, or trusted on first use by mistake) can forward the code to the real server within
its 30 to 90 seconds. Condition 2 and the default `ask` limit this; TOTP is not phishing-proof. FIDO
signatures are bound to the session and do not have this problem.

### 11.3 Both factors in one place

If the key or password and the TOTP seed are in the same vault, **whoever opens that vault has both
factors**: it is then close to single-factor security. The same is true of two vaults behind one main vault,
or two vaults whose logins both sit in this computer's OS keychain (anyone in your user session has both).

It still helps when only one thing leaks: a copied key file, a password reused or phished elsewhere, or a
password guessed against the server. It does not help when the vault or your session is compromised.

Recommend: seed in an authenticator app, a phone or a different vault whose login is typed each time, or use
a FIDO key instead. bssh warns when the seed and the first factor resolve to the same vault (or main vault)
and asks before saving; the user may accept.

### 11.4 Enrolment on a bssh server

The server creates the seed and recovery codes (auth.md A8.3, A10). The **first** enrolment of an account needs
a one-time **ticket** that the administrator makes on the server with `sudo bssh-server mfa ticket <user>`
(auth.md A7.3). Replacing a factor or renewing recovery codes needs a login, at most 10 minutes old, that
passed the present second factor. The client:

0. Asks for the ticket (hidden input) if the account has no second factor yet. The ticket is never saved.
1. Draws a QR code of the `otpauth://` URI on the terminal's alternate screen (Unicode half blocks, with a
   quiet zone) and prints the base32 secret below. No QR encoder was found in Blood: add
   [qrcodegen](https://github.com/nayuki/QR-Code-generator) (MIT, C) to the shim. Refuse when output is not a
   terminal. Warn that scrollback, screen sharing, terminal logging and tmux can capture it.
2. Offers to save the seed in a chosen vault (11.1), with the warning of 11.3.
3. Asks for a code, from the authenticator or computed from the saved seed (read back), and sends it.
   **Enrolment counts only when the server accepts it.** On abort the server keeps no factor, and bssh offers
   to delete the item it just saved.
4. Shows the recovery codes once and offers to save them, suggesting a **different** vault from the seed (or
   paper). They are stored as a secure note / `encryptedNotes` / secret `SSH_RECOVERY_..._<h8>`, with targets,
   and read back. They are never filled automatically.

### 11.5 FIDO security keys (sk-*)

`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`
([PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f)). The "private key"
file holds the application (`ssh:`), flags and a **key handle**; the secret stays in the device.
The bssh server verifies these keys in v1 (auth.md A11). The client uses them in v1 only through an ssh-agent.

| Route | Linux | macOS | Windows | v1 |
| --- | --- | --- | --- | --- |
| Existing key through ssh-agent | OpenSSH agent built with libfido2 | needs an OpenSSH with FIDO support (Apple's bundled one: **unconfirmed**) | OpenSSH agent sk support **unconfirmed** | **yes**: bssh only forwards the request and accepts the sk signature format |
| [libfido2](https://github.com/Yubico/libfido2) linked directly (BSD-2) | udev rule for HID access | Homebrew or bundled | uses `webauthn.dll` ([winhello.c](https://github.com/Yubico/libfido2/blob/main/src/winhello.c)) | after v1 |
| Windows WebAuthn API directly | | | [webauthn.h](https://github.com/microsoft/webauthn/blob/master/webauthn.h) | after v1 |

- **Creating a key in v1:** tell the user to run `ssh-keygen -t ed25519-sk` (or `ecdsa-sk`), then add it to
  the agent. bssh registers the public part like any key (10.4). On Windows prefer `ecdsa-sk`: Ed25519
  through the platform API is **unconfirmed**. `-O verify-required` adds a PIN. Do not use `ssh-keygen -K`
  blindly: it writes handle files to disk.
- **In a vault:** only the key handle file and public key. The handle alone cannot sign, so it is not the
  secret, but treat it as one: with the device it is the key. Infisical and Keeper hold it as text;
  whether Bitwarden clients accept an sk key in an SSH key item is **unconfirmed** (use a secure note).
- A lost or broken device cannot be copied from a vault: register a second security key or keep another
  factor.

### 11.6 Passkeys

| Where the passkey is | Who can use it, per the vendor |
| --- | --- |
| Bitwarden / Vaultwarden | browser extension, mobile and desktop apps; on Windows the desktop app can register as a system passkey provider ([help](https://bitwarden.com/help/storing-passkeys/)) |
| Keeper | browser extension, Android 14+, iOS 17+ ([guide](https://docs.keeper.io/en/user-guides/passkeys)) |
| KeePassXC | only with its browser extension ([user guide](https://keepassxc.org/docs/KeePassXC_UserGuide)) |

**No source documents using any of them from a terminal program. Treat passkeys as not supported in v1.**

- A website passkey is bound to that website's domain (rpId) and cannot be used for SSH at all.
- On Windows, an `ssh:` credential created through the system WebAuthn API might be handled by a
  third-party provider or a phone. That is **unconfirmed** and worth a later experiment.
- Bitwarden's SDK shows passkey data inside login items (`fido2_credentials`). Extracting it to sign with
  would make bssh an authenticator of its own, outside what the vendor supports: not recommended.

### 11.7 Where the server design covers this

| Client need | auth.md |
| --- | --- |
| Prompt kind, so that filling never depends on text | A3.1 (`kind`: 0 free text, 1 password, 2 one-time code, recovery code or ticket, 3 new password) |
| Enrolment: seed out, code in, recovery codes out | A8.3, A10 |
| Removing or replacing a factor after a fresh check | A10, A13 |
| Clock window (one step either way) and single use of codes | A8.2 |
| Security key signature formats and checks | A11.1, A11.2 |

The server issues SHA-1, 6 digits, 30 s. The other formats in 11.1 are for codes of other SSH servers.

### 11.8 Screens

**Enrolment**

```
$ bssh mfa setup web1
Enrolment ticket from the server's administrator (hidden):
[QR code]
Secret (if you cannot scan): JBSW Y3DP EHPK 3PXP
Save this secret in a vault too? [y/N]: y
Save to: [1] lab  [2] home  [3] work ★ (Enter = ★): 2
Note: "home" also holds the key for web1. Whoever opens it has both factors. Save anyway? [y/N]
Code from your authenticator:
Server accepted it. Two-factor login is on.

Recovery codes (shown only now, each works once):
  xxxx-xxxx-xxxx   xxxx-xxxx-xxxx   ...
Save them? Best somewhere other than the secret. [1] lab  [2] home  [3] work  [n]o:
Press Enter to clear the screen.
```

**Login with a code**

```
$ bssh web1
Key accepted. The server asks for a one-time code.
[Enter] use the code from "work" (18 s left), or type a code:
```

After a password the first line is only `The server asks for a one-time code.`, and a failure reads
`Login failed: the password or the code was not accepted.`

With `totp_fill = "auto"`: `Sending the one-time code from "work".` A prompt that is not recognised:

```
The server asks: "Enter your token" (text from the server)
Answer (hidden):
```

**Login with a security key**

```
$ bssh web1
Using security key from the agent: sk-ssh-ed25519 SHA256:...
Touch your security key.                 (or: PIN for security key (hidden):)
Logged in.
```

On failure: `No touch received.` / `The security key is not plugged in.` / `[r]etry, [o]ther method,
[C]ancel:`.

**Lost second factor**

```
$ bssh web1
The server asks for a one-time code.
Type a code, or "recovery" to use a recovery code: recovery
Recovery code (hidden):
Logged in. That code is now used up.
Set up a new authenticator now? [Y/n]
```

If there is no factor and no recovery code, bssh cannot bypass it:

```
Without your second factor or a recovery code you cannot log in to this account.
Ask the server's administrator to reset it (sudo bssh-server mfa reset <user>), or use console access.
```

---

## 12. Comparison

| Provider | v1 read route | v1 write route | Vendor supported? | User setup | Missing in Blood | Local test | Effort | Main risk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Local files | read file | none | n/a | none | bcrypt_pbkdf, CBC, CTR, ACLs | fixtures | S to M | Windows ACLs |
| Infisical | REST | REST | yes | self-hosted URL, CA, identity | keychain | Docker, mock | S to M | value trimming |
| KeePass | native parser | **none (read-only)** | spec published | path, password, entries written by hand | CBC, keychain | fixtures | M | hostile-file parsing |
| Vaultwarden | client API | client API | protocol not a contract | API key, master password | CBC, OAEP, keychain (V2: COSE, XAES) | Docker | L | V2 upgrade |
| Keeper | `bssh-ksm` (built), later native | same | SDK yes, wire format no | app, shared folder, token | ECDH/ECDSA (shim) for native | mock (built) | M to L | client identifier; not tried with the real service |
| 1Password | ssh-agent | none | yes | desktop app | Windows pipe | mock agent | S | app must run |

Where each saved field lives:

| Provider | Target stored in | Several hosts per item | Protected from the server | Delete |
| --- | --- | --- | --- | --- |
| Vaultwarden | `login.uris`; custom `bssh.target` on key items | yes | yes | to trash |
| Keeper | `host`, `login`, custom `bssh.target` | yes | yes | `delete_secret` |
| Infisical | `secretMetadata` (fallback: comment) | yes | **no** | API |
| KeePass | `URL`, `KP2A_URL*`, `UserName` | yes | local file | by the user |

Second factors:

| Provider | TOTP seed | Save seed / recovery codes | sk key handle | Passkey usable by bssh |
| --- | --- | --- | --- | --- |
| Vaultwarden | `login.totp` | yes | secure note | no |
| Keeper | `oneTimeCode` | yes | text field | no |
| Infisical | string secret (server can read) | yes | string secret | n/a |
| KeePass | `TimeOtp-*`, `otp` | no | attachment, read only | no |
| Authenticator app | yes, typed by hand | n/a | n/a | n/a |

## 13. resource_id URI scheme

```
<scheme>://<profile>/<locator>[?<selector>]
```

| Provider | Form |
| --- | --- |
| Local file | `file:///home/u/.ssh/id_ed25519`, `file:///C:/Users/u/.ssh/id_ed25519` |
| Vaultwarden | `vaultwarden://home/<item-uuid>`, `vaultwarden://home/<item-uuid>?field=<custom-name>` |
| Keeper | `ksm://work/<record-uid>`, `ksm://work/<record-uid>?field=password` |
| Infisical | `infisical://lab/<project-id>/<env>/<folder...>/<NAME>` |
| KeePass | `kdbx://personal/uuid/<32 hex>`, `kdbx://personal/path/<group>/<title>?attachment=id_ed25519` |
| 1Password | `op://<vault>/<item>/<field>` (vendor syntax, no profile) |
| SSH agent (Signer, not VaultProvider) | `agent:SHA256:<fingerprint>` |

`resource_id` says **where a secret is stored**. The `ssh://user@host:port` target (section 8) says **where
it may be used**; the two are never interchangeable. hosts.toml also accepts the literal `prompt`.
KeePass, being read-only, appears only in values the user chose or bssh read.

Rules:

- `<profile>` names a `[vault.<name>]` entry (7.1). No secrets in URIs or config, and no user-info
  component (`user:pass@`).
- Path segments are percent-encoded UTF-8; reject `.`/`..` segments, control characters and unknown
  query keys.
- `ksm://` is used because `keeper://` is Keeper's own notation with a different shape.
- Without a selector, `load_private_key` returns the natural key field and `load_secret` the natural
  secret field (password or value). A wrong item type is an error, never a guess.
- Prefer IDs over names; an ambiguous name is an error.
- A plain path without a scheme means a local file (mind Windows drive letters).

**Built:** `infisical`, `vaultwarden`, `ksm`, `kdbx` with `uuid` and files; `kdbx` with `path` is refused, since titles are not unique. In `ksm` the selector `?field=` is the label of a field, or its type if no label is the same. Without it a record may have only one field of the type `password` or `keyPair`, among
its own ones and those that somebody has added; with a key anywhere, or the type `sshKeys`, its password is a passphrase and goes to no server. `?field=password` is the usual one of the two lists. In
`kdbx` the selector is `?field=`, for a key the name of the attachment. Wherever bssh takes a key file, a `resource_id` works only from hosts.toml, not
with `-i` or `IdentityFile`: there bssh says that it uses a key in a vault only for the logins that it was saved for, and asks no vault.

## 14. VaultError

No variant carries secret bytes, response bodies or tokens. Write-related variants are listed in 7.8.

**Built** (`vault/base/error.blood`): `Why` with the variants that are needed so far, and a sentence for people beside it. Not there: `HostKeyRequired` (there is
always a host key before a login, and bssh asks, 10.1), and the errors of sections 7.8 and 11 that belong to what is not built.

An answer 401 or 403 that is not the vault's own JSON comes from something in front of it, such as a proxy with a login page. It is `Protocol`, and nobody is asked for a secret
again or told that a permission is missing. The sentence names the path that was refused, without the query, because a proxy may refuse only one of them.

| Variant | Meaning |
| --- | --- |
| `InvalidResourceId` | URI does not parse or breaks the rules above |
| `UnknownProfile` | no such profile |
| `UnsupportedProvider` | scheme not built in |
| `ConfigInvalid` | profile incomplete or inconsistent |
| `CredentialUnavailable` | no source could supply the login credential |
| `AuthenticationFailed` | server rejected the credential |
| `SecondFactorRequired` | interactive 2FA needed |
| `UnlockFailed` | wrong master password, key file or passphrase |
| `IntegrityFailed` | MAC or tag mismatch, or corrupt data after unlock |
| `AccessDenied` | authenticated, but not allowed |
| `NotFound` | item, field or file missing |
| `Ambiguous` | more than one match |
| `WrongItemType` | item is not what was asked for |
| `UnsupportedEncryption` | for example Bitwarden V2, Twofish |
| `UnsupportedFormat` | for example KDBX 3.1, unknown key format |
| `LimitExceeded` | KDF cost, size or decompression cap |
| `InsecurePermissions` | file mode or ACL check failed |
| `Tls` | certificate or handshake failure |
| `Network` | DNS, connect, reset |
| `Timeout` | |
| `RateLimited` | with optional retry delay |
| `ServerError` | unexpected status code |
| `Protocol` | response does not match the expected shape |
| `HelperFailed` | external program missing or exited non-zero |
| `Io` | other local I/O error |
| `Cancelled` | user aborted the prompt |

Target, host list and key switching errors:

| Variant | Meaning |
| --- | --- |
| `TargetMissing` | credential has no target, or a save was asked without one |
| `TargetMismatch` | stored password does not belong to this user, host and port; nothing sent |
| `HostKeyRequired` | stored password, but `known_hosts` has no key for the host |
| `HostEntryInvalid` | hosts.toml entry is inconsistent, or ssh_config uses an unsupported option |

Second factor errors (`MfaError`): `CodeRejected` (also check the clock), `CodeSeedInvalid`,
`PromptNotRecognised` (the user types), `EnrolmentFailed`, `RecoveryCodeRejected`, `SecurityKeyMissing`,
`UserPresenceTimeout`, `PinRequired`, `PinRejected`, `SecurityKeyUnsupported`. No automatic retry, and no
silent fall back to a weaker method.

These belong to the switching flow rather than the vault (`SwitchError`): `InstallUnsupported`,
`InstallFailed`, `KeyRestricted` (same key already present with options), `KeyLoginRefused`,
`MoreAuthRequired`, `RollbackFailed`, `RegistrationRefused` (bssh server). None of them changes the host entry. A password expiry request from
the server ends the attempt (protocol.md section 13).

Wrong password and tampering are often indistinguishable (same MAC failure): report `UnlockFailed` at the
first unwrap and `IntegrityFailed` afterwards. A write that times out has an unknown outcome: look the item
up before retrying, so it is not created twice.

## 15. Implementation order

The user emails Keeper about a client identifier now (2.3).

1. Traits (read, and write with targets), URI and target parser, errors, secret buffers, hidden prompts.
2. `vaults.toml` and `hosts.toml`, ssh_config reading.
3. Local key files: formats, bcrypt_pbkdf and ciphers in the shim, permission checks.
4. SSH agent client as a `Signer`.
5. Password login with a typed password (needs the SSH-2 client of protocol.md section 13).
6. Switch to a key using local files: install, verify on a new connection, rollback, server settings text.
7. Registration (`add/list/test/remove`) and the OS keychain shim. **Built**, without macOS.
8. Infisical read and write with targets, read-back, `save`, `keygen`; stored passwords; switching into a vault. **Built.**
9. KeePass KDBX 4 reader, read-only (benchmark Argon2 first). **Built.**
10. `scan` and import with the removal offer. **Built.**
11. Vaultwarden V1 read, then create and target updates; replace last. **Built:** read and create.
12. Keeper read and write: `bssh-ksm` helper, or native if an identifier has arrived. **Built:** the helper, tried only against a server of our own (2.9).
13. Main vault.
14. Vaultwarden V2 (move up if the account is upgraded sooner).

v1 is steps 1 to 13.

MFA fits in as follows, without moving the above: with step 5, typing a code or recovery code at a server
prompt; with step 4, sk keys through the agent (needs protocol.md support first); with step 8, TOTP seed
read, filling, `save totp`; after the server side of MFA is specified, enrolment with QR and recovery codes
(end of v1). libfido2, the Windows WebAuthn API and any passkey work come after v1.

Test the installer against OpenSSH on Linux with and without SELinux, on Windows Server with an ordinary and
an administrator account, and against a server without a POSIX shell. Test codes against the RFC 6238
vectors and `pam_google_authenticator`, and sk login with a hardware key on each OS.
