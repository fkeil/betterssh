# bssh authentication beyond plain keys: passwords, key registration, second factors

Status: part of [protocol.md](protocol.md). The server for Linux has A2 to A11 and A13; what is still missing is in
[server.md](server.md), section 6.
Statements marked **unconfirmed** were not checked against a source or a real system.

protocol.md §5 defines public-key login and the `Auth` frame. This file adds what a server needs when
it also accepts passwords and second factors. Notation, frame format and state names are those of
protocol.md. Sections here are numbered A1, A2, ... so that references cannot be confused.

| Section | Content |
| --- | --- |
| A1 | Terms and settings at a glance |
| A2 | Password policy (`until-key`, `always`, `never`) |
| A3 | Native messages: methods, password, prompt dialog |
| A4 | Checking a password; which process may do what |
| A5 | Online guessing |
| A6 | Registering a key over the connection |
| A7 | Second factor: policy |
| A8 | TOTP and recovery codes |
| A9 | The login dialog with a second factor, native and SSH-2 |
| A10 | Managing second factors: messages |
| A11 | FIDO security keys (`sk-*`) |
| A12 | Passkeys |
| A13 | When a second factor is asked again |
| A14 | Attack table |
| A15 | Not in v1 |

## A1. Terms and settings

- **First factor**: a public-key signature (protocol.md §5.3) or a password.
- **Second factor**: a TOTP code or a recovery code. A FIDO key used with its PIN or biometric counts
  as both factors at once (A11).
- **Helper**: the privileged process that checks credentials (A4). Every limit and every piece of
  state in this file lives there, never in the process that parses network input.
- **Account name as sent**: the user name in the client's message, whether or not such an account
  exists. Limits and dialog shape are keyed on it so that unknown names behave like known ones.

| Setting | Values (default first) | Scope |
| --- | --- | --- |
| `PasswordLogin` | `until-key`, `always`, `never` | server |
| `PasswordLoginPrivileged` | `no`, `yes` | server |
| `PasswordChange` | `yes`, `no` (may an expired password be changed during login) | server |
| `Mfa` | `off`, `available`, `required` | server, group, user (A7) |
| `MfaAfter` | `any`, `password` | server, group, user |
| `MfaSkVerified` | `yes`, `no` (does a FIDO key with user verification satisfy the second factor) | server |
| `MfaMaxAge` | `0` (off), or a duration | server |
| `MfaStore` | `/var/lib/bssh/mfa` (A8.4) | server |

All of it applies to both protocols.

## A2. Password policy

### A2.1 The three values

| `PasswordLogin` | A password is accepted for an account |
| --- | --- |
| `until-key` (default) | only while the account has no **closing key** (below) |
| `always` | always |
| `never` | never; the methods are not offered at all |

**Privileged accounts.** For accounts with uid 0, and on Windows for members of the built-in
Administrators group (SID `S-1-5-32-544`), a password is refused unless `PasswordLoginPrivileged yes`.
With `yes` they follow `PasswordLogin`. Default `no`: these are the names every attacker tries first,
and a first key for them can be installed from an ordinary account or the console. (**Unconfirmed:**
how reliably group membership is read on Windows for domain accounts and filtered tokens.)

### A2.2 Closing key

The helper reads the account's `authorized_keys` with the files and parser of a key login
(protocol.md §5.7). The permission checks are run and logged but do not change the outcome here. A line is a **closing key** when all hold:

1. it parses, the key type is one the server accepts for login, and every option is known;
2. it is not a `cert-authority` line;
3. it is **unrestricted** as defined in protocol.md §8.8.5 (no forced command, pty allowed, port
   forwarding allowed, no `permitopen`);
4. its comment does not start with `bssh-new:` (a key registered through A6 that has not yet been used
   for a login).

`from=` and `expiry-time=` are **ignored** for this test: a key that is limited to some addresses, or
has expired, still closes password login.

The evaluation has three outcomes:

| Outcome | When | Password under `until-key` |
| --- | --- | --- |
| KEYED | The file can be read and has at least one closing key, **whether or not it passes the permission checks** | closed |
| NOT_KEYED | The file does not exist; or can be read and has no closing key | open |
| UNKNOWN | The file or its directories cannot be examined: I/O error, home not mounted, timeout, more than 1 MiB or 1000 lines | closed |

It depends only on the account, never on the connection (not on the source address, not on what the
client offered). Its result is never told to the client (A3.2, A5).

### A2.3 The cases, and which way each fails

| Case | Result | Open or closed, and why |
| --- | --- | --- |
| The user declines to register a key | NOT_KEYED for as long as they decline | **Open.** `until-key` invites, it does not force. Every password login sets "key recommended" in `AuthSuccess`. An administrator who wants enforcement uses `never` (Q17 in protocol.md). |
| Only restricted lines (for example a backup key with `command=`) | NOT_KEYED | **Open.** A restricted key is a tool's credential, not the person's login. Closing here would lock a person out on the day they add a backup job. A restricted key cannot register keys either (A6). |
| Only unparsable lines, unknown options or unsupported key types | NOT_KEYED | **Open.** Such lines log nobody in. Counting them would turn a typing mistake into a lockout. Only the account or root can write the file, so a remote attacker cannot cause this. |
| Only expired keys | KEYED | **Closed.** Expiry is how someone ended access on purpose. The passing of time must never widen access. |
| Only keys with `from=` that does not match the current address | KEYED | **Closed.** Otherwise limiting a key to the office would open password guessing to the rest of the world. |
| A registered key not yet proven (`bssh-new:`) | NOT_KEYED | **Open**, so that a registration that did not work cannot lock the user out (A6.4). |
| The last closing key is removed | NOT_KEYED | **Open again.** Removing a line is a deliberate act of the account or root. It is also the way back in after a lost key (below). |
| The file fails the permission checks (writable by others, wrong owner) and has a closing key | KEYED | **Closed, and the key logs nobody in either: the account is locked out remotely** until the permissions are repaired from the console or by an administrator. Chosen on purpose: one accidental `chmod g+w` on a home directory must not reopen password login to the internet for an account that had moved to keys. The server logs the path and the repair at every attempt. Whoever can write the file could also remove the key and so reopen the password; that needs local write access. |
| The same, without a closing key | NOT_KEYED | **Open**, as for any file without one. |
| The file cannot be read for a system reason | UNKNOWN | **Closed.** An outage (a network home directory that is down) must not turn a server that uses keys into a password server. It ends by itself when the outage ends. |
| The account is privileged and `PasswordLoginPrivileged no` | | **Closed**, whatever the file says. |

### A2.4 Getting back in after losing the key

With `until-key`, a user whose only key is lost cannot log in remotely with the password. That is the
point of the policy: a remote "I lost my key" path would simply be password login. The ways back:

1. **A second key.** The client SHOULD suggest registering two (for example one in a vault and one on
   a hardware token).
2. **A session that still runs.** A resume needs no key (protocol.md §8). From that shell the user
   removes the lost key's line. If no other closing key remains, password login is open again.
3. **The console or an administrator** removes the lost key's line. That has to happen anyway: a lost
   key must be taken out of `authorized_keys`. Removing it is what reopens the password.

Nothing reopens by itself.

## A3. Native messages for methods, passwords and prompts

All are `Auth` frames (PacketType `0x02`, protocol.md §5.1), encrypted under the application keys, sent
only after the client verified the server (protocol.md §4.6).

| Type | Name | Sender |
| --- | --- | --- |
| `0x05` | AuthMethods | client |
| `0x06` | AuthMethodsReply | server |
| `0x07` | AuthPassword | client |
| `0x08` | AuthPrompt | server |
| `0x09` | AuthAnswer | client |

### A3.1 Layouts

**AuthMethods**: empty. At most once per connection. Not an attempt.

**AuthMethodsReply**: `methods u8`, as in `AuthFailure` (bit 0 public key, bit 1 password).

**AuthPassword**: the plaintext is **exactly 640 bytes**.

| Field | Type | Notes |
| --- | --- | --- |
| msg | u8 | `0x07` |
| user | opaque8 | 1 to 64 bytes |
| password | opaque16 | 0 to 512 bytes. An empty one is a wrong password: it is checked against nothing, counts as an attempt and is answered as in A5.3. |
| padding | rest | Zero bytes up to 640 |

**AuthPrompt**

| Field | Type | Notes |
| --- | --- | --- |
| msg | u8 | `0x08` |
| text | opaque16 | Information for the user, up to 1024 bytes, may be empty |
| n | u8 | 0 to 4 prompts. With 0 the message only informs; the client answers it all the same, with `n` = 0. Every prompt has an answer, so the server always knows which of the client's early frames (A3.4) came before the prompt and which after. |
| per prompt: kind | u8 | 0: free text from the system. 1: the account password. 2: one-time code (TOTP code, recovery code or enrolment ticket, A8). 3: new password. |
| per prompt: echo | u8 | 0: hide the input. 1: show it. |
| per prompt: label | opaque8 | Text shown before the input |

**AuthAnswer**: the plaintext is **exactly 2112 bytes**.

| Field | Type | Notes |
| --- | --- | --- |
| msg | u8 | `0x09` |
| n | u8 | Must equal `n` of the prompt |
| answers | n × opaque16 | Each 0 to 512 bytes |
| padding | rest | Zero bytes up to 2112 |

A message of either fixed type with another length is a protocol error (protocol.md §11.1). The type
is inside the encrypted payload, so the receiver finds this after the tag verified; what hides the
length is that the client always sends exactly these sizes. So the clear length header shows *that* a password or an answer is sent, never how long it is.
The user name's length is hidden with it.

The client MUST remove control characters from `text` and `label` before display and mark them as
coming from the server. It answers `kind` 1 from a stored password and `kind` 2 from a vault's code
generator only under the rules of `docs/vaults.md`; `kind` 0 and 3 always go to the person.

### A3.2 Which methods are announced

`methods` in `AuthMethodsReply` and in every `AuthFailure` is computed from the server settings only:
public key always, password unless `PasswordLogin never`. It is the same for every user name, existing
or not, keyed or not, privileged or not. An attempt that the policy forbids for that account is
answered exactly like a wrong password (A5.3).

A client without any key sends `AuthMethods` first, so that it prompts the person only when a
password can work at all.

### A3.3 Binding to the connection, and its limit

A password frame is protected by this connection's AEAD keys. Those come from the key exchange that the
host key signed, and the client sends nothing before it has verified that signature and the host key
(protocol.md §4.6, §4.9). So:

- a network attacker cannot read, replay or redirect the frame: its keys exist on this connection only;
- the password reaches exactly the party that holds the host key the client accepted.

That party **learns the password**. A signature is useless elsewhere; a password is not. No binding can
change this while the server must check the password against the system's database (a PAKE would need
its own verifier store and would not work with PAM or Windows logon). Hence the client rules in
protocol.md §13 and the push towards a key.

### A3.4 Flow, attempts, pipelining

- `AuthPassword` counts as an attempt: at most 3 per connection, within the 6 of protocol.md §5.2.
- The answer to `AuthPassword` is `AuthSuccess`, `AuthFailure` or `AuthPrompt`. After `AuthPrompt`
  the only valid client message is `AuthAnswer` (state S4D, protocol.md §12.1).
- At most 8 `AuthPrompt` rounds per attempt, those without questions included. The server refuses the attempt
  instead of sending a ninth; for the client a ninth is a PROTOCOL_ERROR.
- Pipelining is as for keys (protocol.md §5.2): the client MAY send Data or Session frames behind
  `AuthPassword`; they take effect only if the very next Auth message from the server is
  `AuthSuccess`. After `AuthFailure` or `AuthPrompt` the client treats them as never sent.
- The password and all answers are wiped on both sides when the attempt ends.

## A4. Checking a password; which process may do what

### A4.1 Processes

| Process | Privileges | Does | Never does |
| --- | --- | --- | --- |
| Listener | root / LocalSystem, tiny | Accepts sockets, applies connection limits, starts a net process per connection | Parses protocol bytes |
| **Net process** (one per connection, until login; for a resume until `ClientFinished`) | Unprivileged dedicated account, no file system access, sandboxed where the platform allows | All parsing of network input, handshake, AEAD | Reads host keys, `authorized_keys`, password or second-factor data; decides a login; holds `resume_psk` or a `Finished` key of a resume (protocol.md §8.2) |
| **Signer** | Owns the host private keys | For each connection first a `session_id` that it computes itself, native (protocol.md §4.7) or SSH-2, over inputs that hold its own random part (below). After that, for new keys of an SSH-2 connection, an exchange hash of exactly 32, 48 or 64 bytes that does not begin with `"SSHSIG"` (a 64-byte `sshsig` input exists, protocol.md §4.8). | Signs 40 bytes that somebody gives it, any other length, or a hash before the `session_id`. Anything else. |
| **Helper** | root / LocalSystem | Password check, account check, reading `authorized_keys` (as the account's uid), all counters and delays of A5 | Parses network frames. It accepts only fixed-layout requests: from the net process over a local channel. From a process that connects to the attach socket it reads nothing (protocol.md §8.8.8). |
| Login process (one per login), and a process for each change of a second factor | root / LocalSystem | PAM; the code of the second factor, its store and its counters (A8) | Holds a seed longer than it takes to check a code |
| Reserve process (one) | Unprivileged, sandboxed | Reads one `ClientHello` from each connection in the resume reserve and asks the helper about its binder (protocol.md §11.3) | Anything else; holds no secret |
| Session process | The logged-in account | Channels, ptys, forwards (after login). Holds the session's `resume_psk`; for a resume it checks the binder, runs the key schedule and verifies `ClientFinished` (protocol.md §8.2). Decides about key registration and checks the proof (A6). | Touches helper state |
| Key file process (one per change) | The account | Adds, removes or marks a line in the account's key file (A6.4) | Talks to a client |

Consequences:

- A bug in parsing network input gives an attacker an unprivileged, sandboxed process. From there the
  only questions it can ask are "is this signature good for this account" and "is this password good
  for this account", and the helper applies the limits of A5 to those questions as to anyone.
- The net process does see the password it relays (it holds the connection keys). It wipes it after
  handing it on. This cannot be avoided without ending encryption in the helper.
- The signer tells the helper, over a channel between these two, which connection it signed for and the
  `session_id` that it computed there. It does so before it answers the net process, and the helper reads
  that channel before it hears any net process, so an honest net process never meets a helper that does not
  know yet. The helper takes a login request with a signature only if the signed bytes begin with that
  `session_id` (as an SSH string), and otherwise ends the connection. So a signature that the user made for
  another connection or another server is worth nothing to one who has taken over a net process.
- The seeds (A8.4) are read only by short processes that are root: the login process, the checker before it becomes the
  account, and one for each change (A10). The helper, which lives as long as the server and hears from everybody, never sees
  one, except that of an app that is being set up, for at most 10 minutes.
- **The login process has the last word on the second factor.** It works out by itself, from the settings, the account's groups,
  the store and the kind of the first factor, whether one is needed, whatever the helper has asked for before. So there is one
  place that decides, for both protocols and every first factor, and a process that dies lets nobody in.

**The `session_id` comes from the signer.** If the net process handed over a finished hash, one that an attacker
has taken over could name an old `session_id`, or that of a server of the attacker's own where the user has just
logged in, and use the signature the user made there. (The monitor of OpenSSH 10.2 has this limit. Its answer is
`publickey-hostbound`, which only newer clients use.) So the hash of the first exchange is made like this:

- *Random part.* With each new connection the signer draws 32 bytes and sends them to the net process at once, so
  nobody waits for them. The native engine puts them into `ServerHello.random`; the SSH-2 engine puts the first 16
  into the cookie of its first KEXINIT. The engines draw later cookies, and the random of a resume, which nobody
  signs, needs none from here either.
- *Inputs.* For the first exchange the net process sends the inputs instead of the hash. Native: the banner and the
  frames of `ClientHello` and `ServerHello`. SSH-2: which hash, `V_C`, `V_S`, `I_C`, `I_S`, both shares and the
  shared secret `K`.
- *What the signer checks.* It parses as little as makes the hash unambiguous. Native: each frame is exactly as
  long as its header says, `ServerHello` has its type, and the random part stands at its fixed place. SSH-2: `I_S`
  begins with the KEXINIT number and the cookie; the signer writes the length in front of every field itself.
  Native also: the `ServerHello` is one of a full handshake (no `resume_index`), and names one of the three
  algorithms of protocol.md §4.8, of the kind of the key the signer signs with.
- *Its own host key.* The signer puts in the key it signs with (the `HostKey` frame, or `K_S`), and never takes
  one from the net process. Without this the random part would not help: the attacker's own server could pass it on
  to the user's client. For the same reason the frame lengths matter: otherwise a foreign key that ends with the bytes
  of our `HostKey` frame would fit the same hash.
- *Once.* Only this first hash is reported to the helper, before the signature goes out. The random part is wiped
  then. A plain hash is signed only after it, and never reported, so no login can rest on one. A native connection
  has no second signature.
- *The shared secret.* For native nothing secret leaves the net process, because `session_id` covers only what both
  sides sent. SSH-2 hashes `K` last, so whoever computes the hash has to see it. The signer then knows, for a
  moment, what the keys of an SSH-2 connection come from. It wipes the message and its copy as soon as the hash is
  made; the net process and the engine wipe theirs once the signature is there. Later exchanges
  send only the hash. **What this costs:** somebody who takes over the signer could
  so far pose as the server, and can now also read SSH-2 connections that begin while it lasts.
- *Cost per connection.* 32 random bytes, one short message, and a message of 2 to 5 KB (at most 74 KB before the
  signer stops reading: two KEXINITs of 35000 bytes) instead of 32 bytes, with one SHA-2 over it. That is little next
  to the signature. No round trip is added.

*Considered and dropped:* a table in the signer of everything it has signed, which would refuse an old `session_id`
of this server, but not one of another server, and would be empty after a restart; the key exchange itself in the
signer, which would add much more code beside the host keys. **What remains:** a net process in wrong hands can
have a signature made for a hash of its choice after the first one, and can so help somebody else pose as this
server while that connection lasts. The same holds for OpenSSH. It cannot be helped while the net process does the
key exchange: also with the inputs it could act for a client that talks to somebody else. A user who logs in
through such a process has logged in through a server that was taken over.

### A4.2 Linux and macOS: PAM

The helper runs one PAM transaction per attempt with service name `bssh`:

1. `pam_authenticate`. PAM's conversation is carried to the client as `AuthPrompt` / `AuthAnswer`
   rounds. The password from `AuthPassword` answers the first hidden prompt. Further prompts (a code
   from a PAM module, extra questions) become prompts of `kind` 0.
2. `pam_acct_mgmt`: locked, expired, not allowed at this time, and so on. **Also run for key logins**
   and for resume re-checks (protocol.md §5.7, §8.3).
3. If it reports that the password must be changed and `PasswordChange yes`: `pam_chauthtok`, with its
   prompts as `kind` 3. If the change fails or `PasswordChange no`: `AuthFailure` with reason 2 or 3.
4. On success `pam_setcred`, and `pam_open_session` when the session process starts.

**Order when the dialog has a code (A9).** The helper calls nothing in PAM before the answer to the
code prompt has arrived. Then: step 1; the code, only if the password was right (A8.2); and **only
when both passed**, steps 2 to 4. So an expired password is never changed, and reasons 2 and 3 are
never sent, on the password alone. Prompts a PAM module adds inside step 1 come after the code answer.

PAM text messages (information and errors) go into `text` of the next `AuthPrompt`.

**Unconfirmed, to test per platform (protocol.md Q20):** that a shipped `/etc/pam.d/bssh` which
includes the system's `sshd` or common stack behaves like `sshd` on the main Linux distributions, and
the equivalent on macOS (OpenPAM with `pam_opendirectory`).

### A4.3 Windows

The helper runs as LocalSystem and calls the Windows logon API with the user name, optional domain and
password, obtaining a token for the session process. Account state (disabled, locked, expired, logon
hours) comes back as distinct errors and is treated like the PAM account phase.

**Unconfirmed:** the exact call and logon type (`LogonUserExExW` or `LsaLogonUser`; network-cleartext
or interactive), and how a token is obtained for a **key** login without a password (S4U logon, as
Win32-OpenSSH does). A password that must be changed cannot be changed through bssh on Windows in v1:
`AuthFailure` reason 2. Where the dialog has a code, an "expired" result of the logon call is held back until
the code passed, as in A4.2; with a wrong code the answer is reason 0.

### A4.4 What is not supported in v1

See A15.

## A5. Online guessing

A password method that faces the internet will be attacked continuously. These rules are enforced by
the helper, for both protocols together.

### A5.1 Limits

| Limit | Default | Notes |
| --- | --- | --- |
| Password attempts per connection | 3 | Then `Close(AUTH_LIMIT)` |
| Failed password attempts per source (/32, IPv6 /64) | 10 in 10 minutes | Then every password attempt from that source is refused unchecked for 10 minutes, doubling up to 24 h. Key login from that source keeps working. |
| Password checks per account name as sent | Bucket of 5, one more every 30 s | When empty: refused unchecked with reason "try later". |
| The same, for a **known source** of that account | Own bucket, same size and rate (5, one more every 30 s), so a known source never gets less than an unknown one and differs only in not sharing the general bucket | A known source is a /32 or /64 from which this account logged in successfully within 30 days; at most 8 per account. |
| Password checks running at once, whole server | 8 | More: "try later". A check is a deliberately slow hash. |
| Minimum time before any failure answer | 2 s after the request, plus 0 to 0.5 s random | Success is answered at once. |

The per-name counters are a fixed-size table indexed by a keyed hash of the name as sent, so unknown
names cost no memory and are limited like real ones. Two names may share a slot; the effect is only a
shared limit.

### A5.2 No remote lockout

Nothing here locks an account. An attacker who floods one account name empties the general bucket,
which slows **new** sources to one try per 30 s. The owner at a known source has a separate bucket and
is not affected; at a new place the owner may have to wait up to 30 s and is told "try later".
Residual leak: someone who shares an address with the owner and drains the general bucket from
elsewhere can see that the account was used from that address. A key
login is never limited by password failures.

Two things outside bssh can still lock accounts: a PAM module such as `pam_faillock`, and a Windows
domain lockout policy. Both count the checks bssh passes on. The bucket bounds how fast that goes, it
does not stop it. Administrators should know this before enabling password login on a domain.

### A5.3 One answer for every kind of "no"

The following are all answered with `AuthFailure` reason 0 (SSH-2: plain failure), after the same
minimum time, with the same `methods`:

- wrong password;
- unknown account;
- account that may not use a password: KEYED or UNKNOWN under `until-key`, privileged, locked;
- empty password. It is not given to PAM or Windows, where an account without a password would accept it.
  It is a valid message, not a protocol error: the connection stays;
- a second factor that was wrong or missing, when the first factor was a password (A9).

For unknown accounts and accounts that may not use a password the helper does **not** run the system's
password check with that name. It would reveal nothing useful, and for a real account it would feed
lockout counters (A5.2) through a door that is supposed to be closed. It only waits.

**Residual leak:** if the system's check takes longer than the 2 s floor (a slow directory server), a
failure for a checkable account arrives later than for the others. The floor is configurable. OpenSSH
has the same kind of leak.

"Try later" (reason 1) depends only on the name as sent and the source, so it reveals nothing either.
The one other use of reason 1 follows a valid key signature (a locked second factor, A8.2).

### A5.4 Logging

- Never log a password, an answer to a prompt, a code, or their lengths.
- A failed attempt is logged with time, source address, method and reason. The **user name is logged
  only if it is an existing account**. Otherwise the entry says "unknown user": people type passwords
  into the user field.
- Unknown names are not written to system login records (`btmp`, the Windows security log's account
  field) for the same reason.
- A successful password login is logged with a note that a password was used. `failed_logins` in
  `AuthSuccess` shows the user how many attempts failed since they last got in.
- Close and failure texts sent to the client never contain the name or the reason behind a refusal.

## A6. Registering a key over the connection

So that a client does not have to edit `authorized_keys` through a shell. SSH-2 clients keep the
ordinary route (`ssh-copy-id`, an editor).

### A6.1 Messages

`Session` frames (PacketType `0x08`, protocol.md §8.8.1), allowed in states SELECT and OPEN.

**KeyRegister** (type `0x08`, client)

| Field | Type | Notes |
| --- | --- | --- |
| flags | u8 | Bit 0: accept a key file that is shared by several accounts (Windows administrators, A6.3). Other bits zero. |
| sig_alg | opaque8 | As in `AuthRequest` |
| pubkey | opaque16 | SSH wire format. Types of protocol.md §5.6. |
| comment | opaque8 | 0 to 64 bytes from `A-Z a-z 0-9 @ . _ + : -` |
| signature | opaque16 | Proof of possession, below |

**KeyRegisterReply** (type `0x09`, server): `status u8`, `text opaque8`.

| Status | Meaning | File changed? |
| --- | --- | --- |
| 0 ADDED | Line appended with the `bssh-new:` tag | yes |
| 1 ALREADY | The same key is already there on an unrestricted line that lets it in from here | no |
| 2 RESTRICTED_EXISTS | The same key is there on any other line: with options that restrict it, for another address, expired, or one that the server does not understand. No second line is added. | no |
| 3 NOT_ALLOWED | This connection may not register keys (A6.2), or has done so four times, or the server has no key files (`AuthorizedKeysFile none`) | no |
| 4 UNSAFE_PATH | The permission checks of protocol.md §5.7 fail, or a part of the path below the home directory is a link. `text` is the path up to and including the part that is wrong. The server does not change permissions. | no |
| 5 WRITE_FAILED | Disk full, read-only, quota, somebody else keeps the file locked, or a login would not find the key there. `text` is the path, or a reason, or empty. | no (verified by reading back). Not certain if `text` is empty or no path: then the process that writes has died or took too long. |
| 6 SHARED_FILE | The key file is shared with other accounts; resend with flag bit 0 after asking the user | no |
| 7 BAD_PROOF | Signature wrong, `sig_alg` does not fit the key, or a security key that nobody touched | no |
| 8 UNSUPPORTED | Key type or size not accepted, or no key at all | no |
| 9 NEED_FRESH | The account has a second factor and this connection did not just pass it (A13) | no |

**KeyRemove** (type `0x0A`, client): `pubkey opaque16`. Removes a line only if it holds exactly this key
**and** still carries the `bssh-new:` tag. For rolling back a registration that could not be proven.
**KeyRemoveReply** (type `0x0B`): `status u8` (0 removed, 1 no such pending line, 3 not allowed,
5 write failed), `text opaque8`.

At most 4 of these requests per connection; the next ones get NOT_ALLOWED. After an attach (protocol.md
§8.8.4) the count starts again. One request at a time: until the reply is there the client sends no
KeyRegister, KeyRemove or SessionAttach, which would be a PROTOCOL_ERROR. Everything else goes on
meanwhile. The reply can take 15 s, because home directories may be on a network.

### A6.2 Who may register

The connection must have done a **full** handshake and login itself (not a resume), and that login was

- a password login, or
- a login with an **unrestricted** key (protocol.md §8.8.5).

A restricted key never may. If the login passed a second factor, or has set one up since, that must be at most 10 minutes ago
(A13); otherwise NEED_FRESH. A login that needed none is not limited: whoever has an exempt key (A7.2) has one that opens the
account alone anyway. `AuthSuccess` flag bit 1 tells the client whether it may register.

### A6.3 Proof of possession

`signature` is made with the new key over the input of protocol.md §5.3 with two changes: the method
string is `"publickey"` and the last field (server host key) is absent.

Written out, with `string` as in SSH (length in 4 bytes, then the bytes):

```
string  session_id                 40 bytes, of this connection (protocol.md §4.7)
byte    50
string  user name                  as in the login on this connection
string  "ssh-connection"
string  "publickey"
byte    1
string  sig_alg
string  pubkey
```

- It contains this connection's 40-byte `session_id`, so it proves possession **now, to this server,
  on this connection**. It is useless on any other connection and in SSH-2.
- It differs from a login signature (method `publickey-hostbound-v00@openssh.com`), so neither can
  stand in for the other.
- The algorithm name inside the signature blob must equal `sig_alg` and fit
  the key type, as for a login (protocol.md §5.3). Otherwise the request fails unchecked.
- A standard ssh-agent signs it, including for destination-constrained and FIDO keys: the agent
  accepts both method strings (checked in OpenSSH `ssh-agent.c`).

It prevents registering a key the client does not hold, which would leave a line nobody can prove and
a user who believes they have a key.

### A6.4 How the server appends, and when the password closes

The session process, which has the `session_id`, checks A6.2 and the proof. The file work is done by a
process of its own **with the account's own uid and gid**, never as root, so that links and odd
ownership inside the home directory can only affect the account itself.

1. Look for the key on any line of all key files: ALREADY or RESTRICTED_EXISTS, and nothing is created.
2. Walk to the first of the key files, below the home directory one part at a time without following a
   link, with the permission checks of protocol.md §5.7 on each part. Fail: UNSAFE_PATH.
   Create `~/.ssh` (mode 0700) and the file (0600) only if missing. Take an exclusive lock on the file,
   and make sure that the path still leads to it. Then step 1 once more.
3. If the file does not end in a newline, add one. Append the line
   `<type> <base64> bssh-new:<comment>` with a single write. Never rename a file, never put another in
   its place, never move what is there.
4. Sync. Then run the login evaluation for this key, reading the file again through its path. If it
   finds the key, that is ADDED.
5. If not: when the path leads to another file by now (an editor has renamed one into place), start
   again with step 2, three times at most. Otherwise cut the file to its old length, if nobody has
   written behind the new line, and answer WRITE_FAILED. The same after a write that did not fit.
6. On Windows, members of Administrators use `%ProgramData%\ssh\administrators_authorized_keys`, which
   is **shared by all administrator accounts**: SHARED_FILE unless flag bit 0 is set. UTF-8 without
   BOM; a UTF-16 file is reported, not converted.

`KeyRemove` takes the same lock. The line goes by cutting the file if it is the last one. Any other is
overwritten in place with a comment of the same length (`#` and blanks), because nothing behind it may
move: a program that appends without the lock would lose what it writes. First the `#` is written and
synced, then the blanks: otherwise a crash could leave the key without its tag.

**Proving the key.** The client then opens a **new** connection with a full handshake, offers only
this key and no password, and requires `AuthSuccess` (as `docs/vaults.md` §10.5). Only after that does
it rely on the key.

**When password login closes under `until-key`.** At the first successful public-key login with the
new key on a connection other than the one that registered it, the server replaces `bssh-new:` by
`bssh-key:` in place (same length, written at the line's offset under the file lock, after checking
the bytes are still the expected ones). If it does not get the lock within 3 s it goes on without:
whoever may read the file can hold its lock for ever, and must not keep passwords open with that. A login with SSH-2 counts as well. The client may see
`AuthSuccess` a moment before that is done; the login does not wait for it. From that moment the line is
a closing key (A2.2) and the password is closed. Not earlier:

| Event | Password login |
| --- | --- |
| `KeyRegister` answered ADDED | still open |
| The client's test login with the key fails for any reason | still open; the client sends `KeyRemove` |
| The registering connection drops before the test | still open; the line stays, tagged, and works as a key |
| The test login succeeds | closed from now on |
| The tag cannot be rewritten (read-only file system, a path that is unsafe by now) | still open; logged; tried again at the next login with the key |

The connection that registered the key, and its session, are not affected by the closing. But no login
with a password, this one included, can attach to another session from then on (protocol.md §8.8.4):
whoever has logged in with the password before that and waits gets no further than a new login would.

A key added by any other means (a shell, `ssh-copy-id`, the route of `docs/vaults.md` §10.4) has no tag
and closes password login as soon as the line is in the file. That is safe for the same reason: the
test "is this a closing key" is the code that decides a login, so a key that closes the password is a
key the server would accept.

**An ordinary `ssh`** cannot be asked. After a login with a password under `until-key` the server shows, in
the first shell with a terminal, that the password works only until the account has a key, and the
`ssh-copy-id` command that adds one. Such a line has no tag, so it closes the password at once, as above.
Therefore the text also says: log in once with the key in a second window before you close this one.
Commands without a terminal say nothing of it, because that would get into their output.

**Unsure:** the in-place tag (protocol.md Q18). The user can edit the tag by hand; that only affects
their own account and is equivalent to declining a key.

### A6.5 All of it from the client's side

`AuthSuccess` (protocol.md §5.1) says what the login may do:

| flags | Meaning | The client |
| --- | --- | --- |
| bit 1 not set | This login may not register keys: a restricted key, or a server without key files | Offers nothing |
| bit 1 | It may | Offers it only if the user asks for it |
| bits 1 and 2 | It may, and should: `until-key`, and the account has no key that counts | Offers it by itself, once, after the login. The user may decline every time |

Both are about **this connection**. After a resume the answer is NOT_ALLOWED, whatever the flags of the
login were; after an attach they still count.

| Step | The client sends | The server answers | Then |
| --- | --- | --- | --- |
| Register | `KeyRegister` with the new key, signed as in A6.3. In SELECT, or in OPEN at any time | ADDED | Prove it (next step). The password is still good |
| | | ALREADY | The same: prove it. It may be a line from an earlier try that nobody proved, or an old one |
| | | RESTRICTED_EXISTS | Tells the user that the key is listed with restrictions, which only they can lift in the file. Another key can be registered |
| | | NOT_ALLOWED | Says so. A new login may be allowed to |
| | | UNSAFE_PATH | Shows `text` and what is wrong: it is a link, or others may write to it. The user repairs that (`chmod go-w`) and tries again |
| | | WRITE_FAILED | Shows `text`. The password is still good. If `text` is empty or no path, it sends `KeyRemove`, to be sure |
| | | SHARED_FILE | Windows only: asks the user, then again with flag bit 0 |
| | | BAD_PROOF, UNSUPPORTED | A mistake of the client or the agent, or a key type that this server does not take. Nothing has changed |
| | | no answer, the connection is lost | Unknown. Prove the key as if ADDED had come: if the login works, it is there. The resumed connection can neither ask nor remove |
| Prove | A **new connection** with a full handshake that offers only this key, no password | `AuthSuccess` | The key works, and a moment later the password does not any more. Close this connection, or go on with it. Only now rely on the key |
| | | anything else | `KeyRemove` on the first connection. The password is still good |
| Take back | `KeyRemove` with the key, on the connection that registered it, or on any other with bit 1 | 0 | It is gone |
| | | 1 | There is no such line that is still new: it was never there, or a login has proved it meanwhile. The user can take a proven key out of the file |
| | | 3, 5 | As above. The line stays, does no harm, and the password stays good until somebody logs in with that key |

- `text` comes from the server. Before it is shown, control characters are removed.
- The comment is for the user, who will read it in the file later: `anna@laptop`, not the name of a program.
- The first session goes on in all of these cases, also when its password is closed by the new key. It can
  resume as before, as long as the password itself does not change.

## A7. Second factor: policy

Off by default.

| `Mfa` | Meaning |
| --- | --- |
| `off` (default) | No second factor is asked. Enrolment is refused. |
| `available` | A user may enrol. Once enrolled, the second factor is asked. |
| `required` | The second factor is asked. A user who is not enrolled cannot log in without an enrolment ticket (A7.3). |

Set per server, per group and per user. The most specific wins: user, then group, then server. If
several groups of a user have a setting, the strictest applies.

```
Mfa available
Mfa required group=admins group=wheel
Mfa off user=backup
MfaAfter password group=deploy
```

Each line has one value and any number of `user=` and `group=`; without any it is for everybody. If the groups of an account cannot
be found out, nobody gets in with it. The log says at the start which names do not exist, and which ones an account or a group has only besides
its own: a directory service may take several names for one account (`ANNA`, `anna@example.org`), a login is compared with the one that the system
returns, and a line with another one counts for nobody.

### A7.1 After which first factor

| `MfaAfter` | A second factor is needed after |
| --- | --- |
| `any` (default) | a password, and a key |
| `password` | a password only. Key logins need none. |

In both cases a FIDO key that proves user verification needs no further factor when
`MfaSkVerified yes` (A11.3).

Summary of "is a second factor needed for this login":

| `Mfa` for the account | Enrolled | First factor | Needed? |
| --- | --- | --- | --- |
| `off` | | any | no |
| `available` | no | any | no |
| `available` | yes | password | yes |
| `available` | yes | key | yes if `MfaAfter any` |
| `required` | yes or no | password | yes |
| `required` | yes or no | key | yes if `MfaAfter any` |
| any | | FIDO key with user verification, `MfaSkVerified yes` | no, already satisfied |

### A7.2 Automation accounts

Programs cannot type codes. They are exempted explicitly, never implicitly:

- `Mfa off` for the user or a group such as `automation`; or
- `MfaAfter password` for the server or group, with the account using a key and password login closed
  for it.

A restricted key (forced command) is **not** exempt by itself. An exemption nobody wrote down is how
second factors get bypassed.

### A7.3 First enrolment needs a ticket

A second factor proves little if whoever holds the first factor can set it up. So:

**The first second factor of an account can only be enrolled with an enrolment ticket.** A ticket is a
one-time code created by root on the server (`bssh-server mfa ticket <user>`), valid 24 hours, single
use, 16 characters from the base-32 alphabet (80 bits), stored only as a salted hash (A8.4). There is one for each account;
a new one takes the place of the old. The administrator gives it to the user by another channel.

This holds for every first factor and for `available` as well as `required`:

| Who tries to enrol | Without a ticket | With a ticket |
| --- | --- | --- |
| Password login, also a first-contact one | refused | allowed |
| Unrestricted key login | refused | allowed |
| Restricted key login | refused | refused |
| Login with a code of the app at most 10 minutes ago | allowed (replace, new recovery codes) | allowed |
| Login with a recovery code at most 10 minutes ago | allowed (the phone is lost) | allowed |
| Login with a verified FIDO key (A11.3), nothing enrolled or no code shown | refused | allowed |
| A resumed connection | refused | allowed |

Why so strict: with a first-contact password, a thief could otherwise log in, register a key of their
own (A6), log in with it and enrol their own code. Every step is legitimate for a real new user, and
nothing in a home directory can tell the two apart, because the thief has a shell there. Only
something from outside the account can: the ticket. On a personal server the owner creates it with
`sudo`. A FIDO key does not replace it: the thief can register a software key that claims to have asked for a PIN (A11.3).
Whoever has removed the second factor needs a ticket for the next one, too; to change apps, replace it instead.

**`required`, not enrolled:**

| First factor | Outcome |
| --- | --- |
| Key, a ticket waits | The server sends `AuthPrompt` (kind 2) asking for an enrolment code. Without a valid one: `AuthFailure` reason 4 "a second factor must be set up; ask the administrator for an enrolment code". Telling a key holder this reveals nothing guessable. |
| Password, no ticket | The dialog of A9 asks for a code like for everyone; the login fails with the general answer. |
| Key, no ticket waits | `AuthFailure` reason 4 at once, without a question that nobody could answer. |
| Restricted key | `AuthFailure` reason 4 at once. No prompt, no enrol-only state, and a ticket is never evaluated for it. A tool's key cannot set up, replace or remove the owner's factor. |
| Either, valid ticket given at the code prompt | `AuthSuccess` with flag bit 3 "enrol only": the connection may use only the messages of A10 until enrolment is complete, and is closed after 10 minutes otherwise. The ticket is used up when enrolment completes, not before. |

Under `required`, a login that did not pass a second factor does not exist, so a password thief can
register no key and enrol nothing.

**Unsure:** whether personal servers want a setting that lets an unrestricted key enrol without a
ticket. It is convenient and it reopens the chain above for accounts that began with a password.
Recommendation: not in v1.

## A8. TOTP and recovery codes

### A8.1 Parameters

RFC 6238 with HMAC-SHA-1, 6 digits, 30-second steps, a 160-bit seed from the system random source.
These are the values every authenticator app and vault supports; the weakness of SHA-1 as a collision
target does not matter for HMAC.

### A8.2 Checking a code

- **Tolerance:** the steps `T-1`, `T` and `T+1` are accepted (clock difference of up to about 30 s
  either way). The server's clock must be synchronised; there is no drift learning in v1. If the clock is wrong, no code is right. If it was ahead for a while and codes
  were used then, no code is good until that time has come. Recovery codes work in both cases, and the administrator can reset.
- **Single use:** the store has, per account, the highest step ever accepted, and only a strictly higher one
  is accepted. Check and update are one operation under a lock of the store, and nobody hears a yes before the new state is on
  the disk. So two connections presenting the same code at the same moment cannot both pass, nor can one after a crash or a
  restart, nor on a second server with the same store. A code seen on the wire
  or over a shoulder is therefore useless afterwards.
- **Guess limit, separate from passwords:** a code is evaluated only when the first factor was
  correct. Wrong codes are counted **per first factor**: for the account's password, and for each key
  separately (16 keys per account, further keys share one entry), so the holder of one key, above all
  a restricted one, cannot lock the factor for the owner's password or other keys. After 5 in a row
  the second factor is locked, for that first factor, for
  15 minutes, doubling up to 24 h, and reset by a success. Someone without the first factor can
  therefore never lock a second factor. Someone with it gets about 5 tries at a 3-in-a-million chance
  per lock period, and each lock is logged.
- Recovery codes and enrolment tickets at the code prompt fall under the same counter. What is sent with the messages of A10 does
  not, because a mistyped first code of a new app must not lock the owner out: there the limits are 5 seeds per login and 5 wrong
  first codes per seed.
- **Only the code prompt of a login takes a code.** `MfaEnrolStart` takes the ticket and nothing else: whatever is in its field is
  compared with the ticket alone, never with a code of the app or a recovery code, and every other text gets the same answer
  (status 2 of A10), also when there is no ticket. Otherwise a login that has shown no second factor could try codes there, where
  nothing is used up or counted. Wrong tickets are not counted: nobody guesses 80 bits, and a count would only be a way to lock the
  owner out. The first code of a new app is compared with the new seed alone, which its sender knows.
- A wrong code is on the disk before the answer goes out. An empty answer counts for nothing.
- **While the second factor is locked,** the dialog looks exactly as it does otherwise: the code
  prompt is shown, and every code counts as wrong. After a **password** the answer is `AuthFailure`
  reason 0 after the usual delay, as for a wrong password. It is never reason 1 ("try later"): the
  lock is only looked at after a correct password, so "try later" would confirm the password to
  someone who is guessing. After a **key** the answer is reason 1, which tells the key's holder
  nothing new (A9.1). The owner of a password account learns of the lock from the administrator or
  the log, not from the login.

### A8.3 Enrolment with proof

1. The client asks to enrol (A10), with a ticket or a fresh second factor (A7.3).
2. A process of root creates a seed, and the helper keeps it **pending** in memory for at most 10 minutes. It sends the
   seed to the client over the encrypted connection, with a label and issuer for the
   `otpauth://totp/` form that apps and vaults import.
3. The client stores the seed (app or vault) and sends a current code.
4. Only if the code is valid does a process of root write the seed to the store, make it active, use up the
   ticket and return the recovery codes. A pending seed that is never confirmed is wiped and changes
   nothing: a mistyped setup cannot lock anyone out.

### A8.4 Storage

| Item | Where | Form |
| --- | --- | --- |
| Seed, last accepted step, failure counter | `/var/lib/bssh/mfa/<uid>`, owner root, mode 0600. Windows: `%ProgramData%\bssh\mfa\<SID>`, access for SYSTEM only. | Seed in clear (the server must compute with it) |
| Recovery codes | same file | Salted SHA-256 of each code |
| Enrolment ticket | same file | Salted SHA-256, when it was made, expiry time |

The file is text, one item per line, with a last line that says it is whole. It is replaced as a whole (new file, `fsync`, rename),
under a lock on the directory. The directory belongs to root and nobody else may read it (0700). `MfaStore` can name another one. Every directory
above it must belong to root and be writable for nobody else, as for `authorized_keys`, or somebody could put another store in its place. One with the
sticky bit, as `/tmp`, will do, because there everybody can only move what is their own.

**If the store cannot be used, everybody is refused who may need a second factor** (every account for which `Mfa` is not `off`): the
directory is missing, a link, somebody else's or open to others, or a directory above it is; the file is damaged, or the disk is full, so that a used code could not be
written down. The server never creates the directory itself: if it did, a disk that is not mounted would look like a server on
which nobody has enrolled. `bssh-server mfa` says how to make it (`install -d -m 700 /var/lib/bssh/mfa`), and the server says so in the log at its start.
Root at the console always gets out of this: with `mfa reset`, which also takes a damaged file, or with `Mfa off user=NAME`.

Only processes of root read these (A4.1). The account itself cannot: a program running as the user, or someone who
stole a shell, does not get the seed. (This is the difference to PAM modules that keep the seed in the
home directory.) A backup of the server that includes this directory contains the seeds.

### A8.5 Recovery codes

Ten codes, each 12 characters from the base-32 alphabet (60 bits), shown once at enrolment. Each works
once in place of a TOTP code and is deleted on use. A login with a recovery code may replace the
second factor (A7.3). New codes can be generated with a fresh second factor; that invalidates the old
ones.

### A8.6 Reset

Root on the server, with or without a running server, and with `-f FILE` before `mfa` for other settings:

| Command | Does |
| --- | --- |
| `bssh-server mfa status [USER]` | Whether `Mfa` applies, whether one is set up, how many recovery codes are left, whether a ticket waits or a first factor is locked. Without a name: every account in the store. |
| `bssh-server mfa ticket USER` | Shows a new ticket (A7.3), which takes the place of an old one. |
| `bssh-server mfa unlock USER` | Forgets the wrong codes (A8.2). |
| `bssh-server mfa reset USER` | Deletes the account's second-factor state, a ticket too. Under `required` the user then needs a new ticket. |

There is no remote reset.

## A9. The login dialog with a second factor

### A9.1 Principle: when the result may reveal the first factor

| First factor | May the server say "first factor accepted, now the code"? | Why |
| --- | --- | --- |
| Key | **Yes.** | A signature cannot be guessed. Saying it was valid tells the holder of the key nothing new and anyone else nothing at all. |
| Password | **No.** | It would let an attacker confirm guessed passwords without having the second factor. A confirmed password is valuable by itself: people reuse them, and it reduces the account to one six-digit code. |

So after a password the server asks for the code **whatever the password was**, and gives one answer
at the end.

Whether a code prompt appears is decided from the **account name as sent** alone (the `Mfa` and
`MfaAfter` settings that apply to that name, whether it is enrolled, and under `available` whether a
ticket is pending; unknown names get the server default). It never depends on the password. What remains visible: that a name is in a group with a
second factor, or has enrolled. Where every account has the same setting, nothing is visible. If the store or the groups of an account cannot be
read, its dialog is that of an unknown name: the login fails in any case (A8.4), and a prompt would only tell that the account exists.

A code is evaluated only if the password was right (A8.2). If the password was wrong the answer is the
general failure after the general delay, and no second-factor state was touched.

### A9.2 Native

Key first:

```
AuthRequest (signed)           -->
                               <-- AuthPrompt { kind 2 "Verification code" }
AuthAnswer { code }            -->
                               <-- AuthSuccess | AuthFailure
```

Password first, for a name whose dialog has a code:

```
AuthPassword                   -->
                               <-- AuthPrompt { kind 2 "Verification code" }     (always)
AuthAnswer { code }            -->
                               <-- AuthSuccess | AuthFailure (reason 0, after the delay)
```

The code prompt accepts a TOTP code, a recovery code or an enrolment ticket; they differ in length.
After a **restricted** key (protocol.md §8.8.5) it accepts no ticket (A10).

After a password the code prompt is sent **before the password is checked**, at the next multiple of 15 ms after a look at
the settings and the store, so its timing says hardly anything about the name.
Under `available` with nothing enrolled there is no code prompt, also if a ticket waits: a native client says so itself after the
login (`MfaEnrolStart`). Prompts from the system (a forced password change) and the reasons 2 and 3 come
only after password **and** code passed (A4.2). A correct but expired password with a wrong code gets
reason 0 and changes nothing.

Both dialogs count as one attempt. A key attempt whose code was wrong still counts against A8.2.

### A9.3 SSH-2, with an ordinary OpenSSH client

| First factor | What the server does | Standard |
| --- | --- | --- |
| `publickey` succeeds, second factor needed | `SSH_MSG_USERAUTH_FAILURE` with `partial success = true` and the method list `keyboard-interactive`. Then one `keyboard-interactive` round asking for the code. | RFC 4252 §5.1, RFC 4256 |
| `publickey` succeeds, code wrong | `SSH_MSG_USERAUTH_FAILURE` without partial success, method list `keyboard-interactive`. The client may begin that dialog again on this connection; the key still counts. | RFC 4252 §5.1 |
| Password, name whose dialog has a code | Only through `keyboard-interactive`: first round "Password:", second round "Verification code:", then the verdict. Nothing is checked before the second answer arrived, and a password change is offered only after both passed (A4.2). No partial success is ever signalled for a password. | RFC 4256 |
| `password` method, name whose dialog has a code | Always fails like a wrong password. | |
| Password, no code in the dialog | `password` or `keyboard-interactive`, one round. | |

OpenSSH tries `keyboard-interactive` before `password` by default, so users see no difference
(**unconfirmed** for other clients; one that only knows `password` cannot log in to an account with a
second factor).

Enrolment for SSH-2 users under `required`: the code prompt accepts the ticket; the server then (after a forced change of the
password) shows the seed as an `otpauth://` line, asks for a first code, up to five times
and, if it is right, shows the recovery codes, waits for Enter and completes the login. The user has 10 minutes for this,
instead of what is left of the login time. All these texts stand **in the prompt itself**, not in the `instruction`
of RFC 4256: the `ssh` of Ubuntu 26.04 (10.2p1) shows an `instruction` only with `-v`. `sshd` does the same with the texts of PAM. There is **no local
command** for second-factor changes in v1 (an earlier draft named `bssh-mfa`): the local endpoint
takes no such changes (protocol.md §8.8.8). An SSH-2-only user changes or enrols through the
administrator: `mfa reset` and a new ticket. Under `available` a pending ticket puts the code prompt
into the account's dialog of `keyboard-interactive`, and after an unrestricted key, until it is used or expires, so the enrolment above works there too; an
empty answer logs in without enrolling. The method `password` goes on without a question, as long as nothing is enrolled.

## A10. Managing second factors: messages

`Session` frames (PacketType `0x08`), allowed in SELECT, OPEN and the "enrol only" state.

| Type | Name | Sender | Body |
| --- | --- | --- | --- |
| `0x0C` | MfaStatus | client | empty |
| `0x0D` | MfaStatusReply | server | `policy u8` (0 off, 1 available, 2 required, 3 cannot be said now, as status 5; the other fields are 0 then), `enrolled u8` (bit 0: TOTP), `recovery_left u8`, `fresh u8` (1: this connection has shown a code at most 10 minutes ago) |
| `0x0E` | MfaEnrolStart | client | `ticket opaque8` (empty when the connection is fresh) |
| `0x0F` | MfaEnrolChallenge | server | `status u8`, `seed 20 bytes`, `digits u8` (6), `period u8` (30), `label opaque8`, `issuer opaque8` |
| `0x10` | MfaEnrolConfirm | client | `code opaque8` |
| `0x11` | MfaCodes | server | `status u8`, `n u8`, n × `code opaque8` (the recovery codes; n is 0 unless status is 0) |
| `0x12` | MfaRemove | client | empty |
| `0x13` | MfaReply | server | `status u8` (0 also if there was none) |
| `0x14` | MfaNewRecovery | client | empty; answered with `MfaCodes` |

Status: 0 done, 1 a fresh second factor is needed, 2 ticket wrong or expired, 3 code wrong, 4 not
allowed by policy, 5 try later.

Rules:

- **Who may.** Everything here except `MfaStatus` needs a connection whose full login was a password
  or an **unrestricted** key (protocol.md §8.8.5), as for key registration (A6.2). A restricted key
  gets status 4; its tickets and codes in these messages are neither evaluated nor counted.
- `MfaEnrolStart` without a valid ticket needs a fresh second factor (A13) and then **replaces** the
  current seed when confirmed.
- **Ticket.** After a ticket given at login (enrol-only state) `MfaEnrolStart` carries an empty ticket. Nothing is reserved: the
  ticket is good for several logins at a time, and is used up in the same operation that activates the first seed. Whoever comes later gets status 2 at
  `MfaEnrolConfirm`. If the connection ends first, the ticket is still valid until it expires. (A reservation would have to
  survive a crash of the helper, and a client that keeps its connection open could hold it.)
- `MfaRemove` and `MfaNewRecovery` need a fresh second factor. `MfaRemove` is refused with status 4
  under `required`.
- At most 5 `MfaEnrolStart` per login (then status 5), 5 wrong codes per seed (then the seed is gone, status 2) and 50 of these messages
  altogether (then status 5, and policy 3 for `MfaStatus`). They do not count against A8.2. What a login has used up goes with it: a resume does
  not begin again, and a session that a login attaches to has the numbers of that login from then on.
- One at a time: until the reply is there the client sends no other message of this table and no `SessionAttach`, which would
  be a PROTOCOL_ERROR. Everything else goes on. The reply can take 10 s; a first `CH_OPEN` waits for it.
- A resume in between: the reply is lost, and the pending seed with it. `MfaStatus` says whether the last change was made.
- The seed and the recovery codes cross the connection once, encrypted. The client shows them or
  hands them to a vault and wipes them.

### A10.1 All of it from the client's side

At the login (`AuthPrompt` of kind 2 is always about the second factor):

| The server sends | It means | The client |
| --- | --- | --- |
| `AuthPrompt` kind 2, empty `text` | A code is needed: of the app, or a recovery code | From the vault or the person. At most 512 bytes; blanks, `-` and small letters do not matter |
| `AuthPrompt` kind 2, with a `text` | The account needs a second factor and has none: a ticket is asked for | Shows `text`, asks the person |
| `AuthSuccess`, flag bit 3 not set | Logged in | As before |
| `AuthSuccess`, flag bit 3 set | That was the ticket: this login can only set up a second factor, within 10 minutes | `MfaEnrolStart` with an empty ticket, below. After `MfaCodes` status 0 the connection is an ordinary login: `CH_OPEN` or `SessionAttach` |
| `AuthFailure` reason 0 after a key and a code | The code was wrong, or used before. After an empty answer, too | Another `AuthRequest` with the same key; wait for the next code of the app, at most 30 s |
| `AuthFailure` reason 1 after a key | Too many wrong codes with this key: 15 minutes, then longer. No further tries now | Says so. Another key may work, and `mfa unlock` on the server |
| `AuthFailure` reason 4 | A second factor must be set up, and no ticket waits, or the key is restricted, or the ticket was wrong | "Ask the administrator for an enrolment code: `bssh-server mfa ticket USER`" |
| `AuthFailure` reason 0 after a password | Password or code wrong, or the code locked. Nobody says which | Asks for both again |
| `AuthFailure` reason 2 or 3 | Both were right, but the password has expired | As without a second factor |

Afterwards, in SELECT, OPEN or enrol only:

| Step | The client sends | The server answers | Then |
| --- | --- | --- | --- |
| Look | `MfaStatus` | `MfaStatusReply` | Policy 0: offer nothing. Policy 3: say that it is not known now, and to try later on another connection. Not enrolled: a ticket is needed. Enrolled and `fresh` 0: changes need a new login with a code first |
| Begin | `MfaEnrolStart` with the ticket, or empty if the login showed one or is fresh | 0, seed, label, issuer | Stores the seed (vault or `otpauth://totp/ISSUER:LABEL?secret=...&issuer=ISSUER`), computes or asks for a code |
| | | 1 | Enrolled, no ticket, and this connection has shown no code lately. Log in again: the server asks for a code then. If it does not ask, because this first factor needs none (`MfaAfter password`, a FIDO key with a PIN), log in with a password, or ask for a ticket |
| | | 2 | No ticket, a wrong one, one that has expired or that somebody has used |
| | | 4 | `Mfa off`, or a restricted key |
| | | 5 | The store cannot be used, or the fifth seed of this login is used up. Another connection, later |
| Confirm | `MfaEnrolConfirm` with a code of the new app | 0, ten codes | It is set up, and the old one is gone. Shows the recovery codes or stores them, then wipes them |
| | | 3 | Wrong. Nothing has changed; ask again, five times at most. If it stays wrong, a clock is |
| | | 2 | Nothing is pending any more (10 minutes, five wrong codes), or somebody else has used the ticket. Begin again |
| | | 5, or no answer | **Unknown.** `MfaStatus` on this or a new connection. If it is set up, the seed is good and the recovery codes are lost: `MfaNewRecovery` |
| New recovery codes | `MfaNewRecovery` | 0, ten codes | The old ones are worth nothing now |
| | | 1 | Not fresh, or nothing is set up |
| Remove | `MfaRemove` | 0 | None is set up any more. The next one needs a ticket |
| | | 1, 4, 5 | Not fresh; required or `Mfa off`; the store cannot be used |

- Registering a key (A6) after a login with a second factor works for 10 minutes; then `KeyRegisterReply` 9, and a new login helps. The same after
  an attach: what counts is the login that attached. `KeyRemove` is not limited, because it only takes back what nobody has used.
- A resume never asks for a code, and ends `fresh`. If the server declines it because of `MfaMaxAge`, the client sees
  what it sees when a session is gone, logs in with a code, finds the session in the list and attaches to it. That also happens to a login
  that has shown no code because the account had no second factor then.
- `SessionAttachFail` 1 also comes if the waiting login has shown no code and one is needed by now, or if it is older than `MfaMaxAge`. A new login helps.

## A11. FIDO security keys

`sk-*` keys move into v1 on the **server** side, because verifying them needs only primitives bssh
already has. (This changes Q6 of protocol.md.)

### A11.1 Formats

From OpenSSH `PROTOCOL.u2f` (read for this document).

| | `sk-ssh-ed25519@openssh.com` | `sk-ecdsa-sha2-nistp256@openssh.com` |
| --- | --- | --- |
| Public key blob | `sshstring` type, `sshstring` public key (32 bytes), `sshstring` application | `sshstring` type, `sshstring` curve (`nistp256`), `sshstring` point Q, `sshstring` application |
| Signature blob | `sshstring` type, `sshstring` signature (64 bytes), `u8` flags, `u32` counter | `sshstring` type, `sshstring` { `mpint` r, `mpint` s }, `u8` flags, `u32` counter |

What the authenticator signed, and what the server rebuilds:

```
SHA-256(application) || flags || u32(counter) || SHA-256(message)
```

where `message` is the signature input of protocol.md §5.3 (or A6.3 for a registration). Ed25519
verifies over these 69 bytes; ECDSA P-256 verifies over their SHA-256.

### A11.2 Checks

| Check | Rule |
| --- | --- |
| Application | The string in the key blob MUST start with `ssh:`. Other values (web origins) make the line unusable. |
| User presence (flag bit `0x01`, a touch) | MUST be set, unless the key's line has the option `no-touch-required`. |
| User verification (flag bit `0x04`, PIN or biometric checked by the device) | MUST be set if the line has `verify-required`. Otherwise it is optional and, when set, noted for A11.3. |
| Other flag bits | Bits `0x40` and `0x80` (attested data, extensions) MUST be clear; no extension is defined for SSH. |
| Counter | The helper remembers the highest counter that each key has shown at a login, for the last 4096 keys and until it restarts. A lower or equal non-zero value is **logged as a warning**, not refused. A try that fails changes nothing, or a stranger could set it. |

Both options are added to the list honoured in protocol.md §5.7. Neither makes a key restricted in the
sense of protocol.md §8.8.5.

**What the counter is good for.** It lets a server notice a cloned authenticator: two devices with the
same key will eventually show a counter that goes backwards. It is weak evidence. Many authenticators
always report 0, some share one counter across all their keys, and two connections that sign at
nearly the same time can arrive out of order. So v1 logs and never refuses on it.

### A11.3 Does such a key satisfy the second factor?

| Signature shows | Counts as |
| --- | --- |
| Touch only | One factor (possession), like any key. A second factor is asked where the policy needs one. |
| Touch and user verification | Both factors, when `MfaSkVerified yes` (default): something the user has, unlocked by something the user knows or is, checked on the device and stated inside the signed data. No code is asked. |

The limit of this, stated plainly: the server sees a flag, **not an attestation**. SSH key formats do
not carry the proof that the key lives in real hardware. A user could register a software-made key
that sets the flag. They would weaken only their own account, but an administrator who must be able
to *prove* two factors cannot rely on it and sets `MfaSkVerified no`, which makes these keys ordinary
keys followed by a code.

### A11.4 What the client needs

| Platform | Route | State |
| --- | --- | --- |
| Any | **ssh-agent** holding the `sk-*` key. The agent talks to the device; bssh sends the same sign request as for any key (protocol.md §5.4). | **v1.** This is the only client route in v1. |
| Linux, macOS | Direct use of USB or NFC authenticators through libfido2 | Later. A second native dependency next to libcrypto. |
| Windows | The system WebAuthn API (`webauthn.dll`). Ordinary programs cannot talk to FIDO devices directly on current Windows, so this is the only route there. It also reaches Windows Hello. | Later. **Unconfirmed:** that the API signs an arbitrary caller-supplied message for application `ssh:` in the way Win32-OpenSSH relies on. |
| Any | Creating `sk-*` keys | v1: with OpenSSH's `ssh-keygen -t ed25519-sk` (add `-O verify-required` for A11.3). bssh does not create them in v1. |

What talking to the devices directly would take, once it is wanted:

- **Linux and macOS, libfido2** (with libcbor, and libudev on Linux). It would be loaded only when a key file of type `sk-*` is used and no agent has the key, so that
  bssh still starts without it. The key file holds the key handle, the application and the flags; `fido_dev_get_assert` with the SHA-256 of the message as the
  client data hash gives the signature, flags and counter for the blob of A11.1. On Linux the user needs access to `/dev/hidraw*`, which udev rules of systemd or of
  libfido2 give. The call blocks until the touch, so it needs a thread or a process of its own while the connection is kept alive. For a key with
  `verify-required`, or a device that wants it, bssh asks for the PIN, hidden, and wipes it. Several devices: ask which one has the handle, without a touch.
- **Windows, `webauthn.dll`**: `WebAuthNAuthenticatorGetAssertion` with a window handle (that of the console or of the terminal), the application as the relying party,
  and the key handle in the allow list. Windows shows its own dialog for touch and PIN. It takes the client data as a whole and hashes it, so the message of
  protocol.md §5.3 has to fit in there unchanged: the point marked as unconfirmed above. Also to be tried: Ed25519 keys, and sessions without a desktop, such as a login over
  SSH, where no dialog can appear.
- Neither changes the wire format or the server. The place in the client is `client/keyring.blood`, where an agent's key signs today.

## A12. Passkeys

A passkey is a FIDO2 credential that can be found without a key file and is usually synced by a
platform or a password manager. What a terminal program can really do with one:

| Environment | Reality |
| --- | --- |
| Hardware security key (any OS) | Works today as an `sk-*` key (A11), including "discoverable" keys that OpenSSH can load from the device. In effect this is a passkey on a token. |
| Windows Hello | Reachable through the system WebAuthn API by a desktop program, with application `ssh:`. This is the platform passkey that fits. Later than v1 on the bssh client (A11.4); through an agent as soon as the agent supports it. |
| Apple (iCloud Keychain passkeys) | The system API only releases a passkey to an app that is signed and **associated with the web domain that is the passkey's relying party**, which the domain owner must publish. A command-line tool for arbitrary servers has no such domain. **Not possible** without a bssh-owned domain and a signed app bundle, and then all servers would share that one relying party. |
| Linux | No system passkey API. Only authenticators that libfido2 reaches (USB, NFC). |
| Phone as authenticator (QR code and Bluetooth, "hybrid") | Implemented inside browsers and operating systems. No route for a terminal program (**unconfirmed** that none exists as a library). |
| Passkeys stored in a password manager | Offered to browsers and to the OS credential interfaces, not to arbitrary programs. The managers' SSH agents serve SSH keys, not passkeys. |
| `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` | A signature format for assertions that went through a browser: besides flags and counter it carries the origin, the browser's client-data JSON and extensions. A server that accepts it must parse that JSON before login, and someone must run a web page on the relying-party domain to produce it. |

**Recommendation: not in v1, and no promise for the general case.** What v1 does deliver is the same
security property by another route: a hardware key with user verification (A11.3). After v1, in this
order: direct Windows Hello and libfido2 support in the client; then, if there is demand, verifying
the `webauthn-sk-*` format together with a documented way to produce it. Synced passkeys from Apple,
Google or password managers should not be announced until one of those platforms offers them to
native programs for a relying party the program can legitimately claim.

## A13. When a second factor is asked again

| Event | Second factor? | Why |
| --- | --- | --- |
| New login | yes, by policy | |
| Attach (protocol.md §8.8) | yes | An attach is a new full login by construction. |
| Local attach with `bssh attach` (protocol.md §8.8.8) | no new code; the login it runs in must have passed it | The command acts for a login that this server authenticated. At the attach that login is checked again like any that has waited: if it has shown a second factor, it may not be older than `MfaMaxAge`; if it has shown none, none may be needed by now. Restricted logins, those that are only for enrolment, and everything that is no login to this server (another SSH server, cron, `su`) are refused. |
| Resume after a lost connection | **no**, but see `MfaMaxAge` below | It continues the same authenticated session. It needs the resume secret, which exists only in the memory of the client process that passed the second factor, is never sent, and changes on every connection (protocol.md §8.1). Whoever can steal it can already use the live session. Asking for a code on every network drop would make the main use case unusable and add nothing against that attacker. |
| Key registration, after a login that passed a second factor | a **fresh** one | "Fresh" means: this connection itself did a full login that passed a second factor (TOTP, recovery code, or a verified FIDO key), or has set one up, at most 10 minutes ago. A resumed connection is never fresh. A login that needed none (exempt, or `available` and not enrolled at that time) is not limited. |
| Replacing or removing a factor, new recovery codes | a fresh **code** | The same, but a FIDO key is not enough: whoever has such a login could have made that key in software. |
| Enrolling the first one | a ticket | A7.3 |
| An attach with a login that waits since before the account had a second factor | yes: refused, log in again | The server asks again whether the login would still be let in (protocol.md §8.8.4). |

**Maximum age.** A session that is resumed again and again never passes a second factor again. With
`MfaMaxAge` set (off by default), a session whose last full login is older loses its resume
credentials at the next resume attempt and becomes attach-only, if that login passed a second factor, or if it passed none and one would be
needed by now: the account has set one up since, or the settings have changed. The user logs in fully and attaches,
terminals survive (protocol.md §8.8.4). A login that needs none now either is not limited, however old it is. If the server cannot say whether
one is needed (A8.4), it is. Setting up an app counts like a login with it, because its code was shown just then: the time begins again. A connection
that never dropped is not interrupted. Whether
the default should be a value such as 7 days is open (protocol.md Q23).

## A14. Attack table

| Attack or event | Result |
| --- | --- |
| Online guessing against one account from many addresses | Bounded by the per-name bucket: about 2 guesses per minute in the long run, whatever the number of sources (A5.1). The owner is not locked out (A5.2). |
| Guessing across many account names (spraying) | Each source is cut off after 10 failures; unknown names are limited like real ones. A weak password on some account is still found eventually: that is what `until-key`, `never` and a second factor are for. |
| Probing which accounts exist, have a key, or are privileged | One method list, one failure answer, one delay (A3.2, A5.3). Residual timing leak with slow password back ends. A code prompt reveals that a name has a second-factor setting (A9.1). |
| Locking a user out by failing on purpose | Not possible through bssh's own limits. Possible through PAM or domain lockout policies outside bssh (A5.2). |
| Reading the password length from the wire | Fixed-size frames natively; padding to a multiple of 64 bytes over SSH-2 by the bssh client, as OpenSSH does (protocol.md §13). Other SSH-2 clients do as they do. |
| Server impersonation on first contact | A user who accepts an unverified host key gives the password to whoever answered (A3.3). Stored passwords are only sent to a host key already known (`docs/vaults.md` §10.1). |
| Compromised or malicious server | Learns every password typed into it. Keys and FIDO keys do not have this problem. |
| Compromised net process (parsing bug before login) | Unprivileged and sandboxed. It can relay guesses to the helper, under the same limits. It sees the passwords of its own connection only. It cannot read seeds, host keys or `authorized_keys`. |
| Stolen password, account without a key, `until-key` | Full access to the account, including registering a key (A6) and attaching to its sessions. This is what a password-only account is. It ends when the owner has a key, or with `Mfa required`. |
| Stolen password, then enrolling the thief's own second factor | Refused without an enrolment ticket (A7.3). |
| Stolen password, account with a second factor | The code prompt cannot be passed; the password is not even confirmed (A9.1). |
| Stolen password and a code seen once | The code's time step is used up (A8.2). |
| Guessing codes | Only with the right first factor; 5 tries per lock period (A8.2). |
| Burning someone's second factor by sending wrong codes | Needs the first factor. Without it no counter moves. |
| Stolen key, `MfaAfter any` | Asked for a code. `MfaAfter password` deliberately exempts keys. |
| Registering a key one does not hold; replaying a registration | Proof of possession over this connection's `session_id` (A6.3). |
| A registration that does not work locks the user out | Password stays open until a login with the new key succeeded (A6.4). |
| A restricted key registers an unrestricted key for itself | Refused (A6.2). |
| Symlink or ownership tricks in the home directory during registration | File work runs with the account's own uid (A6.4). |
| The clock of the server is wrong, or its store is damaged, missing or full | Codes are refused (A8.2, A8.4). Recovery codes survive a wrong clock; root at the console resets. |
| A login process, the helper or the process that changes the store is killed at any moment | Nobody gets in by that. What was used is on the disk before anybody hears a yes. |
| Theft of the server's second-factor directory or a backup of it | Seeds are in clear: all TOTP factors of that server must be re-enrolled. Recovery codes and tickets are hashed. Passwords are not stored by bssh at all. |
| Software key that claims user verification | Passes as two factors under `MfaSkVerified yes`; no attestation (A11.3). |
| Cloned FIDO authenticator | May show as a counter going backwards: logged, not refused (A11.2). |
| Password typed into the user-name field | Not logged (A5.4). |
| Many slow password checks to exhaust the CPU | At most 8 at once (A5.1). |
| Holding unauthenticated connections open for the 120 s login time | Per-source and total connection limits (protocol.md §11.3). The longer deadline does make this cheaper for an attacker than the 30 s of a key-only server. |

## A15. Not in v1

- PAM modules that need more than text prompts (fingerprint readers, graphical dialogs), more than 4
  prompts per round, 8 rounds, or answers over 512 bytes.
- Changing an expired password on Windows; `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ`.
- Kerberos/GSSAPI, host-based authentication, smart-card logon, certificates.
- A second factor other than TOTP and recovery codes after a password (for example "password plus a
  touch-only FIDO key"). The FIDO route in v1 is the key as first factor (A11).
- Creating `sk-*` keys and talking to authenticators directly from the bssh client (A11.4).
- Passkeys in the general sense (A12).
- Remote reset of a second factor; self-service enrolment without a ticket; a local command for
  second-factor changes (`bssh-mfa`).
- Sealing TOTP seeds with a TPM or similar.
