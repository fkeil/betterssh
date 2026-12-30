# bssh protocol, version 1 (draft)

Status: design draft for review. Nothing here is implemented yet. Statements marked **unconfirmed**
were not checked against a source or a real implementation.

Passwords, key registration, second factors and FIDO keys are specified in [auth.md](auth.md), whose
sections are numbered A1 to A15. It is part of this specification.

Key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

A bssh server listens on one TCP port and speaks two protocols on it:

- **SSH-2**, so that OpenSSH and other standard clients work and bssh can replace `sshd`.
- **bssh native**, a smaller protocol with a 1-round-trip handshake and session resume.

The bssh client speaks both, so it also connects to ordinary SSH servers.

Design in one paragraph: the native handshake is the TLS 1.3 pattern (SIGMA-I): ephemeral key
exchange, server signature over the transcript with its SSH host key, `Finished` MACs, HKDF key
schedule. Resume is the TLS 1.3 `psk_dhe_ke` pattern with a ratcheting secret. User authentication is
an SSH-format public-key signature that a standard ssh-agent can produce. A server may also accept
the account's password, by default only until the account has a key, and lets the user register a key
over the connection, and may ask for a second factor (auth.md). Above that sits one
reliable, exactly-once stream of channel messages that survives reconnects. A client process that
lost or never had the session's state (a restarted client, another device) can list the account's
sessions and attach to one after a normal login; no secret is stored for this (§8.8).

Why not Noise: Noise patterns authenticate with static Diffie-Hellman keys. `known_hosts` and
`authorized_keys` hold signature keys (Ed25519, ECDSA, RSA), and ssh-agents sign but do not do DH.
Using Noise would need a second key type for every host and user. The TLS 1.3 pattern uses
signatures directly and is equally well analysed.

### 1.1 Round trips

Counted after the TCP handshake. "RT" is one round trip.

| Case | Client may send auth and data after | First shell output after |
| --- | --- | --- |
| Native, host known to speak native | 1 RT | 2 RT |
| Native, first contact (client reads the banner first) | 2 RT | 3 RT |
| Native resume | 1 RT | 2 RT |
| Native attach to a session whose handle the client knows (§8.8) | 1 RT | 2 RT (one more if it lists first) |
| SSH-2 (for comparison, OpenSSH to OpenSSH) | about 4 RT | about 6 RT (**unconfirmed**, depends on pipelining) |

### 1.2 Notation

- All integers are big-endian. `u8`, `u16`, `u32`, `u64`.
- `opaque8` is a `u8` length followed by that many bytes. `opaque16` uses a `u16` length.
- `sshstring` is a `u32` length followed by bytes (RFC 4251 §5). It appears only inside SSH-format
  blobs (keys, signatures, the user-auth signature input).
- `||` is concatenation. `0^32` is 32 zero bytes.
- Text fields are UTF-8 without a terminating NUL.

## 2. Threat model

### 2.1 Attacker

The attacker controls the network: can read, drop, delay, reorder, inject and modify any byte, open
any number of connections, and replay old traffic. The attacker may also:

- run a malicious server that a user connects to, or a malicious client;
- hold valid credentials for a different account on the same server;
- guess passwords online, from many addresses at once and with lists of leaked passwords, against
  every account name it can think of (auth.md §A5);
- steal a host key or user key **after** a session ended (forward secrecy must hold).

### 2.2 Goals

| Goal | Mechanism |
| --- | --- |
| Server identity | Host key signature over the transcript, checked against `known_hosts` |
| Confidentiality and integrity of everything after the hello messages | AEAD on every frame, header as associated data |
| Forward secrecy | Ephemeral key exchange on every connection, including resume |
| No protocol or version downgrade | Banner and all negotiation fields are in the signed transcript (§3.3) |
| User signature cannot be relayed | Signature covers a session id that fixes both ephemeral keys and the host key (§5.3) |
| Resume without the user's private key | Resume secret derived from the key schedule, ratcheted on each use (§8) |
| Exactly-once delivery across reconnects | Sequence numbers and acks inside the encrypted stream (§7.2) |
| Attach from a new client process without any stored secret | Fresh full handshake and user authentication, then a grant check (§8.8) |
| A restricted key never reaches a session of a less restricted key | Sessions keep the grant they were created with; attach rule of §8.8.5 |
| A dead link is noticed in seconds, not tens of seconds | Probes and a racing resume (§7.3, §7.4) |
| Picking a session up from a plain SSH login gives no more than a wire attach by that login would | `bssh attach` binds to the login it runs in, checked by the helper from kernel data (§8.8.8) |
| Bounded server cost before authentication | Fixed buffers, deadlines, connection limits (§11) |
| Password guessing is slow, and cannot lock the real user out | Limits per connection, source and account name, fixed delay (auth.md §A5) |
| The server does not reveal which accounts exist, which have a key, or which may use a password | One method list for everyone, one failure answer, a time floor (auth.md §A2, auth.md §A3, auth.md §A5) |
| A password's length is not visible on the wire | Fixed-size password frames (auth.md §A3) |
| The process that parses network input cannot check passwords or read keys by itself | Separate privileged helper (auth.md §A4) |
| A second factor, where the server asks for one, cannot be set up or bypassed by someone who holds only the first | Enrolment ticket, one answer after a password, single-use codes (auth.md §A7 to §A9) |

### 2.3 Not protected

- **Frame lengths and timing.** The native header is in clear, so an observer sees the exact length of
  each frame (for example single keystrokes). SSH with `chacha20-poly1305@openssh.com` hides lengths;
  bssh native v1 does not. See open question Q2.
- **Denial of service by an on-path attacker.** Anyone who can drop packets can stop a connection. The
  design only ensures this never ends the session: the client can resume.
- **A compromised endpoint.** An attacker who reads client memory gets the live keys and the resume
  secret. An attacker with root on the server gets everything.
- **The server's host key is visible to anyone who connects**, as in SSH.
- **A password is given to the server.** Unlike a signature it is a reusable secret. A server the user
  accepted on first use without checking the fingerprint, or a compromised server, learns the password
  and can use it wherever else it is valid. No protocol can prevent this while the server has to check
  the password against the system's own database. This is the main reason to move to a key.
- **Weak passwords.** The limits of auth.md §A5 slow guessing down; they do not make a guessable password
  safe. An internet-facing server with `PasswordLogin always` is as strong as its weakest password.
- **That a password login takes place**, and how many prompt rounds it has, is visible from frame sizes
  and timing. The password's length is not.
- **Harvest-now-decrypt-later** is only covered when the hybrid post-quantum group is negotiated (§4.3).
  Authentication is not post-quantum.

## 3. One port, two protocols

### 3.1 The server always sends its SSH banner first

Immediately after `accept`, before reading anything, the server sends one line:

```
SSH-2.0-bssh_<software version> native=1\r\n
```

This is a valid SSH identification string (RFC 4253 §4.2: `SSH-protoversion-softwareversion SP
comments CR LF`, at most 255 bytes including CR LF). `native=1` in the comments field is the list of
native protocol versions the server speaks, comma-separated (`native=1,2` later). A server with the
native protocol disabled omits the token. The server sends no other lines before it.

Consequences:

- SSH clients that wait for the server's banner before sending their own are served with no timer and
  no guessing. This is the reason for sending first.
- A native client reads and keeps this line (it enters the transcript, §4.4). It costs about 30 bytes.
- The server needs no detection timeout other than the general pre-auth deadline.

### 3.2 Detection by the client's first byte

The server then reads the first byte from the client.

| First byte | Meaning | Action |
| --- | --- | --- |
| `0x53` (`S`) | SSH-2 client | Read up to the first LF (at most 255 bytes in total). The line MUST start with `SSH-2.0-`. Hand over to the SSH-2 engine (§13). |
| `0x01` | Native client (PacketType Handshake) | Read the remaining 5 header bytes and validate as in §4.1. The payload MUST start with `0x01 "BSSH"`. |
| anything else | Not for us (TLS, HTTP, scanners) | Close the socket without sending anything more. |

No bytes are read beyond what the rule needs, and nothing is allocated. If the first byte does not
arrive within 10 s the server closes the connection.

RFC 4253 lets only the server send extra lines before its identification string, so a compliant SSH
client's first byte is always `S`.

### 3.3 How the client chooses, and why it cannot be downgraded

| Client setting | Behaviour |
| --- | --- |
| `auto` (default), host cached as native | Send `ClientHello` immediately, then read the banner. If the banner has no usable `native=` token, close and reconnect with SSH-2. |
| `auto`, host not cached | Read the banner first. Token present: native. Absent: SSH-2. Cache the result. |
| `native` | Native only. No token: fail. |
| `ssh2` | SSH-2 only. |

The cache of native-capable hosts is a speed hint only and is kept outside `known_hosts`. It is not a
security mechanism.

Downgrade protection does not depend on the cache:

- **Native to SSH-2.** An attacker removes `native=1` from the banner so the client picks SSH-2. In
  SSH-2 the server's identification string `V_S` is part of the exchange hash that the host key signs
  (RFC 4253 §8). The server hashes the banner it really sent, the client hashes the stripped one, the
  signature check fails. The attacker would need the host key.
- **SSH-2 to native.** An attacker adds the token in front of an ordinary SSH server. That server
  rejects the native hello. Result: connection failure only.
- **Native version.** The client's version list and the server's choice are in the native transcript,
  as is the banner. The server picks the highest common version.
- **Algorithms.** All offers and choices are in the transcript, which the host key signs and both
  `Finished` MACs cover.

When the client deliberately uses SSH-2 against a native-capable server, that is the user's choice,
not a downgrade.

## 4. Native transport

### 4.1 Frame format

Every native message is one frame:

| Offset | Size | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 | PacketType | See table below |
| 1 | 1 | Flags | See table below |
| 2 | 4 | PayloadLength | Bytes after the header, including the 16-byte AEAD tag when encrypted |
| 6 | PayloadLength | Payload | |

| PacketType | Name | Encrypted | Counted in the reliable stream |
| --- | --- | --- | --- |
| `0x01` | Handshake | `ClientHello`, `ServerHello`: no. All others: yes | no |
| `0x02` | Auth | yes | no |
| `0x03` | Data | yes | yes |
| `0x04` | KeepAlive | yes | no |
| `0x05` | Close | yes, except before keys exist | no |
| `0x06` | Ack (added) | yes | no |
| `0x07` | Rekey (added) | yes | no |
| `0x08` | Session (added, §8.8) | yes | no |

| Flag bit | Name | Meaning |
| --- | --- | --- |
| `0x01` | ENC | Payload is AEAD-protected. **Descriptive, never controlling**: the receiver knows from its state whether a frame must be encrypted. A frame whose ENC bit differs from the expected value is a fatal error. ENC is 0 only on `ClientHello`, `ServerHello` and a `Close` sent before handshake keys exist. |
| `0x02` | COMP | Reserved for compression. MUST be 0 in v1 (Q1). |
| `0x04` | REPLAY | This Data frame is a retransmission after a resume. The receiver uses it for one thing: a frame it already has is dropped if REPLAY is set and is an error if not (§7.2). |
| `0x08` | ACKREQ | The receiver MUST answer this Data frame with an Ack at once. Used as a liveness probe (§7.3) and when the sender's replay buffer is nearly full. |
| `0xF0` | | Reserved. MUST be 0. Non-zero is a fatal error. |

The header is authenticated: for encrypted frames it is the AEAD associated data, for the two clear
hello frames it is hashed into the transcript.

**Receiver procedure**, in this order, for every frame:

1. Read exactly 6 bytes.
2. Check PacketType is known and allowed in the current state (§12).
3. Check Flags: reserved bits zero, COMP zero, ENC as expected.
4. Check PayloadLength against the limit for this type and state (§11.1). For encrypted frames it MUST
   be at least 16.
5. Only then read the payload into a contiguous region of the preallocated receive buffer.
6. Decrypt and verify in place. If the tag is wrong, overwrite the region with zeros and fail.
7. Only after the tag verified may any payload byte be parsed or acted on.

Step 7 matters with OpenSSL: streaming AEAD decryption returns plaintext before the tag is checked.

A wrong tag ends the **connection**, not the session. The client resumes. This way injected bytes on
the TCP stream cannot kill a shell.

### 4.2 Cipher suites and AEAD use

| Id | AEAD | Hash | Requirement |
| --- | --- | --- | --- |
| `0x0001` | ChaCha20-Poly1305 (RFC 8439) | SHA-256 | MUST |
| `0x0002` | AES-256-GCM | SHA-256 | SHOULD |

Per direction and per traffic secret there is a 32-byte `key`, a 12-byte `iv` and a 64-bit frame
counter that starts at 0 and increases by 1 for each frame sent under that key.

```
nonce      = iv XOR (0x00000000 || u64(counter))
aad        = the 6 header bytes as sent
ciphertext = AEAD-Seal(key, nonce, aad, plaintext)     # plaintext || 16-byte tag
```

The nonce is never transmitted. The counter is per connection and per key, and has nothing to do with
the reliable-stream sequence number of §7.2. A counter MUST NOT reach 2^48; rekey limits (§10) keep it
far below.

### 4.3 Key exchange groups

| Id | Group | Client share | Server share | Shared secret | Requirement |
| --- | --- | --- | --- | --- | --- |
| `0x001D` | X25519 (RFC 7748) | 32-byte public key | 32-byte public key | 32-byte X25519 output | MUST |
| `0x11EC` | X25519MLKEM768 | ML-KEM-768 encapsulation key (1184) `||` X25519 public key (32) | ML-KEM-768 ciphertext (1088) `||` X25519 public key (32) | ML-KEM secret (32) `||` X25519 output (32) | SHOULD when libcrypto is OpenSSL 3.5 or newer |

The ids and the hybrid layout follow the TLS registrations (`draft-ietf-tls-ecdhe-mlkem`), so no new
construction is defined here. An all-zero X25519 output MUST be rejected (RFC 7748 §6.1). The ML-KEM
encapsulation key MUST pass the FIPS 203 input check.

The client sends one share per group it offers (one or two) in `ClientHello`. The server picks the
hybrid group if both sides support it, otherwise X25519. There is no retry round.

### 4.4 Transcript

Both sides keep one running SHA-256 over:

```
"bssh-v1 transcript" || 0x00
|| u8(len(banner)) || banner            # the server's SSH line of §3.1, including CR LF
|| M1 || M2 || ...                      # each Handshake frame in order
```

where each `M` is the 6-byte header as transmitted followed by the **plaintext** payload (without the
AEAD tag, although PayloadLength in the header counts it).

Named points:

| Name | Covers the transcript through |
| --- | --- |
| `TH1` | `ServerHello` |
| `TH_hk` | `HostKey` (full handshake only) |
| `TH2` | `ServerFinished` |
| `TH3` | `ClientFinished` |

### 4.5 Key schedule

`HKDF-Extract` and `HKDF-Expand` are RFC 5869 with SHA-256. The label function is the one of RFC 8446
§7.1 with the prefix changed:

```
Label(secret, label, ctx, L) =
    HKDF-Expand(secret, u16(L) || opaque8("bssh1 " || label) || opaque8(ctx), L)
Derive(secret, label, th) = Label(secret, label, th, 32)
E = SHA-256("")                                        # hash of the empty string
```

```
psk    = resume secret of the selected identity, or 0^32 for a full handshake
early  = HKDF-Extract(salt = 0^32, ikm = psk)
binder_key = Derive(early, "binder", E)

hs     = HKDF-Extract(salt = Derive(early, "derived", E), ikm = shared secret of §4.3)
c_hs   = Derive(hs, "c hs", TH1)
s_hs   = Derive(hs, "s hs", TH1)

master = HKDF-Extract(salt = Derive(hs, "derived", E), ikm = 0^32)
c_app  = Derive(master, "c app", TH2)
s_app  = Derive(master, "s app", TH2)

resume_psk = Derive(master, "resume", TH3)
resume_id  = first 16 bytes of Derive(master, "resume id", TH3)

for any traffic secret s (c_hs, s_hs, c_app, s_app and their successors):
    key = Label(s, "key", "", 32)
    iv  = Label(s, "iv",  "", 12)
finished_key(s) = Label(s, "finished", "", 32)
next(s)         = Label(s, "upd", "", 32)              # rekey, §10
```

Each side wipes `hs`, `c_hs`, `s_hs` and the ephemeral private keys when the handshake completes, and
wipes `master` after deriving the four values above.

### 4.6 Full handshake

```
Client                                                  Server
                                             <-- banner "SSH-2.0-bssh_x native=1\r\n"
ClientHello (clear)                          -->
                                             <-- ServerHello (clear)
                                             <-- HostKey        [s_hs]
                                             <-- HostVerify     [s_hs]
                                             <-- ServerFinished [s_hs]
ClientFinished [c_hs]                        -->
AuthRequest    [c_app]                       -->        \
Data: CH_OPEN  [c_app]                       -->        /  may be sent without waiting
                                             <-- AuthSuccess    [s_app]
                                             <-- Data: CH_OPEN_OK, CH_DATA ... [s_app]
```

The banner and `ClientHello` cross on the wire. One round trip to keys, a second to shell output.

Rules:

- The server sends nothing under `s_app` before it has verified `ClientFinished`.
- The client MUST verify, in this order: the host key against `known_hosts` (§4.9), the `HostVerify`
  signature, the `ServerFinished` MAC. Only then may it send `ClientFinished` or anything else.
- MAC and signature comparisons MUST be constant-time (`CRYPTO_memcmp` in the shim).

### 4.7 Handshake messages

Every Handshake payload starts with a `u8` message type.

**ClientHello** (type `0x01`, clear)

| Field | Type | Notes |
| --- | --- | --- |
| msg | u8 | `0x01` |
| magic | 4 bytes | `"BSSH"` |
| versions | u8 n, then n × u16 | Supported versions, `0x0001` for v1 |
| random | 32 bytes | From the system CSPRNG |
| suites | u8 n, then n × u16 | In preference order |
| hostkey_algs | u8 n, then n × u8 | Host key signature algorithms the client accepts (§4.8) |
| shares | u8 n (1 or 2), then n × { group u16, key opaque16 } | |
| extensions | u16 total length, then { type u16, data opaque16 } ... | Unknown types are ignored |

Extension `0x0001` **resume**, which MUST be the last extension:

| Field | Type | Notes |
| --- | --- | --- |
| n | u8 | 1 or 2 identities |
| ids | n × 16 bytes | `resume_id` values |
| binders | n × 32 bytes | One per identity, see §8.2 |

**ServerHello** (type `0x02`, clear)

| Field | Type | Notes |
| --- | --- | --- |
| msg | u8 | `0x02` |
| version | u16 | Chosen version |
| random | 32 bytes | |
| suite | u16 | Chosen suite |
| hostkey_alg | u8 | Chosen algorithm, `0` when a resume identity was accepted |
| share | { group u16, key opaque16 } | |
| resume_index | u8 | Index of the accepted identity, `0xFF` for none |
| extensions | u16 total length, ... | Empty in v1 |

**HostKey** (type `0x03`): `blob opaque16`, the host public key in SSH wire format (RFC 4253 §6.6,
RFC 8709, RFC 5656).

**HostVerify** (type `0x04`): `signature opaque16`, an SSH signature blob (`sshstring` algorithm name,
`sshstring` signature) made with the host key over `session_id`:

```
session_id = "bssh-v1" || 0x00 || TH_hk                 # 40 bytes
```

**ServerFinished** (type `0x05`): 32 bytes, `HMAC-SHA256(finished_key(s_hs), transcript hash through the
previous message)`.

**ClientFinished** (type `0x06`): 32 bytes, `HMAC-SHA256(finished_key(c_hs), TH2)` (on resume: the
transcript hash through the client's `ResumeState`).

**ResumeState** (type `0x07`, resume only): `recv_next u64` (§8.3).

### 4.8 Host key algorithms

| Id | SSH algorithm | Requirement in native |
| --- | --- | --- |
| 1 | `ssh-ed25519` | MUST |
| 2 | `ecdsa-sha2-nistp256` | SHOULD |
| 3 | `rsa-sha2-512` (RSA key, at least 2048 bits) | MAY (Q9) |

The server uses the same host key files for SSH-2 and native.

**Why the host signs a 40-byte value.** In SSH-2 the host key signs the exchange hash `H`, which is 32,
48 or 64 bytes (20 with SHA-1, which bssh does not offer). An `sshsig` signature input starts with
`"SSHSIG"`. A 40-byte input starting with `"bssh-v1\0"` can be neither, so a native host signature
cannot be replayed into SSH-2 or the reverse, whatever the hash values are. The same 40 bytes are what
OpenSSH's agent expects for `session-bind@openssh.com` (§5.4): a host key signature over the raw
session id.

### 4.9 known_hosts

The client verifies the host key exactly as OpenSSH does, for both protocols, using the same files
(`~/.ssh/known_hosts`, system file) and format (`sshd(8)`, "SSH_KNOWN_HOSTS FILE FORMAT"):

- plain and hashed host names (`|1|salt|hash`, HMAC-SHA1), `[host]:port` for non-default ports,
  patterns and negation;
- `@revoked` lines are honoured; `@cert-authority` lines are ignored in v1 (no certificates);
- unknown host: ask the user, showing the SHA256 fingerprint (trust on first use);
- changed key: fail, no prompt to continue. A host that is recorded only with keys of **another type** also
  counts as changed;
- for a non-default port, `[host]:port` is looked up first. If nothing is recorded there, a matching key
  under the plain host name is accepted, as in OpenSSH, and a different one there means "unknown", not
  "changed". A key revoked under the plain name is refused.

When `known_hosts` already has keys for the host, the client lists only the algorithms of **those** keys
(there can be several) in `hostkey_algs`, so the server presents a key the client can verify.

## 5. User authentication

### 5.1 Messages

Auth frames (PacketType `0x02`) are sent under the application keys. Payload starts with a `u8` type.

**AuthRequest** (type `0x01`, client)

| Field | Type | Notes |
| --- | --- | --- |
| flags | u8 | Bit 0: signature present. Other bits zero. |
| user | opaque8 | Account name, 1 to 64 bytes |
| sig_alg | opaque8 | SSH signature algorithm name, for example `ssh-ed25519`, `rsa-sha2-512` |
| pubkey | opaque16 | Public key, SSH wire format |
| signature | opaque16 | SSH signature blob. Empty when bit 0 is clear (a query). |

**AuthKeyOk** (type `0x02`, server): `fingerprint 32 bytes` = SHA-256 of the queried `pubkey`. Answer
to a query: this key would be accepted for this user.

**AuthFailure** (type `0x03`, server)

| Field | Type | Notes |
| --- | --- | --- |
| attempts_left | u8 | Attempts left on this connection |
| methods | u8 | Bit 0: public key. Bit 1: password. The same value for every user name (auth.md §A3). |
| reason | u8 | 0: refused. 1: too many attempts, try later (auth.md §A5). 2: the password is right but expired and cannot be changed through this server. 3: the password change failed. 4: a second factor must be set up first (auth.md §A7.3). Reasons 2 and 3 are sent only after a correct password, reason 4 only after a valid key signature. |

**AuthSuccess** (type `0x04`, server)

| Field | Type | Notes |
| --- | --- | --- |
| max_channels | u16 | Concurrent channels allowed |
| resume_timeout | u32 | Seconds a detached session is kept. 0: resume is off. |
| replay_buffer | u32 | Server's replay buffer in bytes (informational) |
| idle_timeout | u16 | Seconds without any frame after which the server gives up the connection (§7.3). The client's idle ping interval MUST be shorter. |
| flags | u8 | Bit 0: this login used a password. Bit 1: this connection may register a key (auth.md §A6). Bit 2: the server recommends registering a key now (`until-key` and the account has none). Bit 3: enrol only, the connection may do nothing but set up a second factor (auth.md §A7.3). Other bits zero. |
| failed_logins | u16 | Failed password attempts for this account since its last successful login, capped at 65535. For the user to see. |

The messages for methods, passwords and prompts (types `0x05` to `0x09`) are in auth.md §A3. A signed
`AuthRequest` may be answered with `AuthPrompt` when a second factor follows (auth.md §A9).

`AuthSuccess` does not create a session. The connection is then authenticated and has no session yet
(state SELECT, §12): the client either opens a first channel, which creates a session, or attaches to
an existing one (§8.8).

### 5.2 Flow

- A query (no signature) lets the client find an acceptable key before it decrypts a key file or asks
  an agent or hardware token to sign. Clients with one key skip it.
- Each `AuthRequest`, with or without signature, and each `AuthPassword` counts as an attempt. Default
  limit: 6 per connection, of which at most 3 with a password. Then the server sends
  `Close(AUTH_LIMIT)`.
- The server answers an unknown user exactly like a known user with an unlisted key, and SHOULD take
  similar time (do a dummy verification).
- **Pipelining.** The client MAY send Data or Session frames right after an `AuthRequest` that carries
  a signature, without waiting for the answer. The server handles frames strictly in order. Data and
  Session frames it reaches while no login has succeeded yet are discarded without any effect
  (limit: 16 frames or 64 KiB, then `Close(PROTOCOL_ERROR)`). On `AuthFailure` or `AuthPrompt` the
  client treats all Data and Session frames sent so far as never sent and restarts `rseq` at 0. TCP
  ordering makes this unambiguous. The same holds after `AuthPassword`.

### 5.3 What is signed

The signature input has the exact layout of an SSH-2 public-key `USERAUTH_REQUEST` with the
host-bound method that OpenSSH uses (`PROTOCOL` §"publickey-hostbound-v00@openssh.com"):

| Field | Type | Value |
| --- | --- | --- |
| session id | sshstring | `session_id`, the 40 bytes of §4.7 |
| message number | u8 | `50` |
| user | sshstring | As in `AuthRequest` |
| service | sshstring | `"ssh-connection"` |
| method | sshstring | `"publickey-hostbound-v00@openssh.com"` |
| has signature | u8 | `1` |
| algorithm | sshstring | `sig_alg` |
| public key | sshstring | `pubkey` |
| server host key | sshstring | The `HostKey` blob of this handshake |

The server rebuilds this input from its own `session_id` and host key and the `AuthRequest` fields,
and verifies the signature with the standard SSH rules for the algorithm.

**Binding.** `session_id` is a hash over both random values, both ephemeral key shares, the banner,
all negotiated parameters and the host key. A signature made for one connection is therefore useless
on any other connection and on any other server. A malicious server that relays the client's
authentication to a real server has a different host key and different ephemeral keys, so a different
`session_id`.

**Separation from SSH-2 userauth.** The layout is deliberately the same as SSH-2, so the only
difference is the session id. A native verifier requires a 40-byte id beginning `"bssh-v1\0"`. An
SSH-2 verifier uses its own exchange hash of 32, 48 or 64 bytes. The lengths never match, so a native
signature cannot be accepted by an SSH-2 server and an SSH-2 signature cannot be accepted by a native
server, independent of any hash property. Implementations MUST check the length and prefix on the
native side, and MUST NOT use a 40-byte session id on the SSH-2 side.

### 5.4 Signing with an agent (the private key never enters bssh)

The client signs through a `Signer`, which is either a key held in memory or an ssh-agent connection
(`draft-ietf-sshm-ssh-agent`: `SSH_AGENTC_SIGN_REQUEST` with the public key blob, the input of §5.3 and
flags `2` for `rsa-sha2-256` or `4` for `rsa-sha2-512`). The agent returns a normal SSH signature blob,
which goes into `AuthRequest` unchanged.

This is why §5.3 looks like SSH-2. Checked in OpenSSH `ssh-agent.c` (current master):

| Agent situation | What the agent requires of the data | Native input passes? |
| --- | --- | --- |
| Ordinary key | Nothing. Any data is signed. | yes |
| Key added with a destination constraint (`ssh-add -h`) | Must parse as a userauth request: message 50, service exactly `ssh-connection`, method `publickey` or `publickey-hostbound-v00@openssh.com`, signature flag 1, key equal to the signing key, no trailing bytes. The session id must equal the one last bound on this agent connection with `session-bind@openssh.com`, and the embedded host key must equal the bound one. | yes, after the bind below |
| FIDO key (`sk-*`) whose application is not `ssh:` | Must parse as a userauth request or an `SSHSIG` request | yes |
| Key added with confirmation (`ssh-add -c`) | Prompt. For constrained keys the prompt names the user. | yes |

Before signing, the client SHOULD send `session-bind@openssh.com` to the agent with: the host key blob,
`session_id`, the `HostVerify` signature, and `is_forwarding = false`. The agent verifies that the host
key signed exactly those session id bytes, which is what `HostVerify` is (§4.8), and accepts ids up to
128 bytes. Agents that do not know the extension answer failure, which the client ignores.

**The trade-off.** A custom, clearly labelled signature input (as in TLS 1.3: a context string in
front) would be cleaner, but OpenSSH's agent refuses it for destination-constrained and web-origin
FIDO keys, and other agents may refuse or show a wrong prompt. With the SSH-shaped input:

- every standard agent can sign, and agent prompts read "SSH authentication", which is true for the
  user;
- the service and method strings cannot say "bssh", because the agent insists on the SSH values;
- so domain separation rests on one thing only: the 40-byte prefixed session id. This is a structural
  check, not a cryptographic assumption, but it is a single check and both verifiers must make it.

**Unconfirmed:** how 1Password, Bitwarden and Keeper agents treat a userauth request whose session id
is 40 bytes instead of 32 or 64. They parse sign requests to build their approval prompt. KeePassXC
loads keys into the system agent, so OpenSSH's behaviour applies. This must be tested before the
format is frozen (Q8).

### 5.5 Keys held in memory

When the `Signer` is a local key, the private key is loaded, used for the one signature and wiped
(`OPENSSL_cleanse`) before `AuthRequest` is sent. Nothing later in the protocol needs it. If a resume
is declined (§8.4) the key has to be loaded again, which may mean a passphrase prompt.

### 5.6 User key algorithms

| Algorithm | Requirement |
| --- | --- |
| `ssh-ed25519` | MUST |
| `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521` | SHOULD |
| `rsa-sha2-256`, `rsa-sha2-512` with RSA keys of at least 2048 bits | SHOULD |
| `ssh-rsa` (SHA-1 signature), `ssh-dss` | MUST NOT |
| `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com` (FIDO keys) | Server MUST verify them (auth.md §A11). The client uses them through an agent only (auth.md §A11.4). |
| Certificates, `webauthn-sk-*`, ML-DSA | Not in v1 (Q6, auth.md §A12) |

### 5.7 authorized_keys

The server reads the same file as OpenSSH (`~/.ssh/authorized_keys`, format in `sshd(8)`) for both
protocols.

- Match by comparing the public key blob byte for byte. The first usable line that lets the key in counts: a
  line refused by `from=` or `expiry-time=` does not end the search.
- `expiry-time=` without a trailing `Z` is in the server's local time zone, as in OpenSSH.
- Options honoured: `command=`, `from=`, `restrict`, `no-pty`, `pty`, `no-port-forwarding`,
  `port-forwarding`, `permitopen=`, `environment=` (only if the server allows it), `expiry-time=`,
  and for FIDO keys `no-touch-required` and `verify-required` (auth.md §A11.2).
- Options accepted with no effect, because the feature does not exist: `no-agent-forwarding`,
  `no-X11-forwarding`, `no-user-rc`, `agent-forwarding`, `X11-forwarding`, `user-rc`.
- **Any other option makes that line unusable** (fail closed). A line that restricts a key must never
  be read as unrestricted. This differs from OpenSSH for `permitlisten=` and `tunnel=`, which it accepts:
  such a key works in sshd and not here. The server logs the line and the option.
- `cert-authority` lines are skipped.
- File checks as OpenSSH `StrictModes`: the file and its parent directories are owned by the user or
  root and not writable by group or others. On Windows: an ACL check with the same intent, and the
  administrators file `%ProgramData%\ssh\administrators_authorized_keys` as in Win32-OpenSSH
  (**unconfirmed** detail, to be matched against Win32-OpenSSH).
- At most 1 MiB and 1000 lines are read per attempt.
- A comment that starts with `bssh-new:` marks a key registered through auth.md §A6 that has not yet been
  used for a login. Such a key logs in like any other. The tag only matters for the password policy
  (auth.md §A2).
- After a successful signature check the account itself is checked as for a password login (PAM account
  phase, Windows account state, auth.md §A4): a locked or expired account cannot log in with a key either.

### 5.8 Passwords, key registration, second factors, FIDO keys

Specified in [auth.md](auth.md):

| Topic | Where |
| --- | --- |
| When a server accepts a password (`until-key`, `always`, `never`) | auth.md §A2 |
| Native messages `AuthMethods`, `AuthPassword`, `AuthPrompt`, `AuthAnswer` | auth.md §A3 |
| Password checking (PAM, Windows) and process separation | auth.md §A4 |
| Limits against online guessing | auth.md §A5 |
| `KeyRegister`: adding a key with proof of possession | auth.md §A6 |
| Second factor: policy, TOTP, dialog, management messages | auth.md §A7 to §A10 |
| FIDO security keys, passkeys | auth.md §A11, §A12 |
| When a second factor is asked again | auth.md §A13 |
| Attack table for all of the above | auth.md §A14 |

## 6. Channels

### 6.1 Data frame

After decryption a Data frame (PacketType `0x03`) is:

| Field | Type | Notes |
| --- | --- | --- |
| rseq | u64 | Reliable-stream sequence number (§7.2) |
| msg | u8 | Channel message type |
| channel | u32 | Channel id |
| body | rest | Depends on `msg` |

Fixed overhead per frame: 6 header + 13 + 16 tag = 35 bytes.

Only the client opens channels in v1 (there is no remote forwarding, agent forwarding or X11). The
client picks the id. Ids start at 1, increase, and are never reused within a session. Both sides use
the same id.

### 6.2 Channel messages

| msg | Name | Sender | Body |
| --- | --- | --- | --- |
| `0x01` | CH_OPEN | client | See §6.3 |
| `0x02` | CH_OPEN_OK | server | `window u32` |
| `0x03` | CH_OPEN_FAIL | server | `reason u16`, `text opaque8` |
| `0x04` | CH_DATA | both | `stream u8` (0: stdin/stdout or the TCP stream, 1: stderr), then the data bytes (1 to 32768) |
| `0x05` | CH_WINDOW | both | `add u32` |
| `0x06` | CH_EOF | both | empty. No more CH_DATA from this side. |
| `0x07` | CH_CLOSE | both | empty |
| `0x08` | CH_RESIZE | client | `cols u16`, `rows u16`, `xpixel u16`, `ypixel u16` |
| `0x09` | CH_SIGNAL | client | `name opaque8` |
| `0x0A` | CH_EXIT | server | `kind u8` (0: exited, 1: killed by signal), `status u32`, `signal opaque8`, `core u8`, `text opaque8` |
| `0x0B` | CH_GAP | server | `lost u64`: bytes of output that were dropped here (§8.6) |

`CH_OPEN_FAIL` reasons (as RFC 4254 §5.1): 1 prohibited, 2 connect failed, 3 unknown kind, 4 resource
shortage.

A message for an unknown or closed channel id is a protocol error, except that CH_DATA, CH_WINDOW and
CH_EOF for a channel on which the receiver has already sent CH_CLOSE are ignored.

### 6.3 CH_OPEN

One message carries everything that SSH spreads over `channel open`, `pty-req`, `env` and
`shell`/`exec`/`subsystem`.

| Field | Type | Notes |
| --- | --- | --- |
| kind | u8 | 1: session, 2: direct TCP |
| window | u32 | Bytes the client will accept from the server |

Kind 1, session:

| Field | Type | Notes |
| --- | --- | --- |
| mode | u8 | 1: login shell, 2: command, 3: subsystem |
| command | opaque16 | Command line (mode 2) or subsystem name (mode 3, `sftp`). Empty for mode 1. |
| pty | u8 | 0 or 1 |
| term | opaque8 | `TERM`, empty without pty |
| cols, rows, xpixel, ypixel | 4 × u16 | Zero without pty |
| modes | opaque16 | Terminal modes in the encoding of RFC 4254 §8. Ignored on Windows. |
| env | u8 n, then n × { name opaque8, value opaque16 } | Server applies only names it allows (like `AcceptEnv`) |

Kind 2, direct TCP (local port forwarding):

| Field | Type | Notes |
| --- | --- | --- |
| host | opaque8 | Target host name or address |
| port | u16 | Target port |
| origin_host | opaque8 | Address of the program that connected to the client's listener |
| origin_port | u16 | |

The server checks `permitopen=`, `no-port-forwarding`, `no-pty` and a forced `command=` before
acting. With a forced command, the requested command is exported as `SSH_ORIGINAL_COMMAND`.

### 6.4 Flow control

Per channel and per direction, a credit window in bytes, as in SSH:

- The initial window is the `window` field of CH_OPEN (server to client) and CH_OPEN_OK (client to
  server). Default 1 MiB.
- Each CH_DATA uses up its data length. Sending more than the window is a protocol error.
- The receiver sends CH_WINDOW when it has handed data on and at least half of the initial window was
  used.
- A window MUST NOT exceed 2^32 - 1 after an add. Overflow is a protocol error.
- Only CH_DATA is subject to the window.

Windows are part of the reliable stream state, so they stay consistent across a resume.

Flow control is what stops one stalled channel (a paused `less`, a slow forward) from blocking the
others on the single TCP connection.

### 6.5 Closing, exit status, signals, resize

- Process ends: the server sends remaining CH_DATA, then CH_EXIT, CH_EOF, CH_CLOSE in that order.
- Each side sends CH_CLOSE exactly once per channel. The channel is gone when both have sent it.
- CH_EOF from the client closes the process's stdin (or shuts down the write side of a forwarded TCP
  connection).
- CH_RESIZE applies to a pty channel: `TIOCSWINSZ` on Unix, `ResizePseudoConsole` on Windows.
- CH_SIGNAL names are those of RFC 4254 §6.9 without the `SIG` prefix (`INT`, `TERM`, `HUP`, `KILL`,
  `QUIT`, `USR1`, ...). On Windows: `INT` sends `CTRL_C_EVENT`, `TERM`, `KILL` and `HUP` terminate the
  process tree, others are ignored.
- CH_EXIT `status` is the exit code (`WEXITSTATUS`, or `GetExitCodeProcess` on Windows).
- A session does **not** end when its last channel closes while a client is attached (a client that
  only forwards ports has no channel between two connections). The client ends the session with
  `Close(NORMAL)`. A detached session with no channel left ends at once.

### 6.6 SFTP and scp

SFTP is the subsystem `sftp`, protocol version 3 (`draft-ietf-secsh-filexfer-02`), the version
OpenSSH speaks. `bssh scp` uses SFTP, as OpenSSH's `scp` does by default since 9.0. For old `scp`
clients on the SSH-2 side the server MAY also provide the legacy `scp -t`/`-f` command.

## 7. Reliable stream, acks, keepalive

### 7.1 Session and connection

A **session** is the server-side state that outlives a TCP connection: the user, the grant it was
created with (§8.8.5), the channels with their processes, windows and history rings (§8.6), both
replay buffers' bookkeeping, and the current resume credentials. A **connection** is one TCP
connection with its own keys. A session's stream is carried by at most one connection at a time; a
second one may be in its resume handshake meanwhile (§7.4). A session is created by the first Data
frame on an authenticated connection that has none (§8.8.1).

### 7.2 Sequence numbers and acks

- Each side numbers the Data frames it sends: `rseq` starts at 0 when the session is created and
  increases by 1 per Data frame, across connections. Only Data frames are numbered.
- The receiver keeps `recv_next`, the `rseq` it expects. A Data frame with a higher `rseq` is a
  protocol error. One with a lower `rseq` is a duplicate: it is dropped without effect if it carries
  REPLAY (this happens after a racing resume, §7.4) and is a protocol error otherwise. Within one
  connection the number is redundant over TCP. It is carried as a consistency check, for duplicate
  detection after a resume, and for the later UDP transport.
- The sender keeps every Data frame (as plaintext) in its replay buffer until it is acknowledged.
- **Ack** frame (PacketType `0x06`): `recv_next u64`. It acknowledges all Data frames with
  `rseq < recv_next`. The value MUST NOT decrease and MUST NOT exceed what was sent.
- Acknowledged means: accepted into the receiver's session state. From then on the receiver is
  responsible for it, also across a connection loss.
- The receiver sends an Ack **at once** when a Data frame with ACKREQ arrived. Otherwise it sends one
  when 64 KiB or 32 Data frames were received since the last Ack, or 500 ms after the oldest
  unacknowledged frame. No liveness timer depends on the delayed 500 ms Ack (§7.3).
- When its replay buffer is full the sender stops sending Data frames and stops reading from channel
  sources (pty, pipes, sockets) until an Ack frees space.

| Replay buffer | Default | Range |
| --- | --- | --- |
| Server to client, per session | 4 MiB | 256 KiB to 64 MiB |
| Client to server | 1 MiB | 256 KiB to 64 MiB |

### 7.3 KeepAlive, probes and timers

KeepAlive frame (PacketType `0x04`):

| Field | Type | Notes |
| --- | --- | --- |
| kind | u8 | 0: ping, 1: pong |
| token | u64 | Chosen by the pinger, echoed in the pong |
| recv_next | u64 | Same meaning as in Ack |

A ping MUST be answered with a pong before any other new frame.

A **probe** is a frame the peer must answer at once: a KeepAlive ping (answered by the pong with the
same token) or a Data frame with ACKREQ (answered by an Ack that covers it). A side has at most one
probe outstanding, except that ACKREQ may also be set because the replay buffer is nearly full.

**Round-trip time.** Every answered probe gives one sample (send time to answer time). `SRTT` and
`RTTVAR` are kept as in RFC 6298 §2, and `RTO = SRTT + 4 × RTTVAR`, limited to 100 ms .. 5 s (the
1-second minimum of RFC 6298 is not applied; this value never causes a retransmission). The first
sample is the time from `ClientHello` to `ServerHello` on the client and from `ServerFinished` to
`ClientFinished` on the server. Delayed Acks are never used as samples.

**Client**

| Event | Action |
| --- | --- |
| It sends a Data frame and has no probe outstanding | Set ACKREQ on that frame. |
| No frame received for `idle_ping` (default 15 s, allowed 5 s to 60 s, always below the server's `idle_timeout`) | Send a ping. |
| The OS reports a network change or wake from sleep, or a timer fired more than 5 s late | Send a ping at once (§7.4). |
| A probe is outstanding and **no frame at all** was received for `T_race = max(F, 3 × RTO)` since it was sent. `F` starts at 1.5 s. | Start a racing resume (§7.4). |
| No frame received for 45 s | Drop the connection and reconnect. |
| Connection failed or dropped | Resume with backoff 0.5 s, doubling to 30 s, ±25 % jitter (§8). |

**Server**

| Event | Action |
| --- | --- |
| It sends a Data frame, has no probe outstanding, and its last probe is at least 2 s old | Set ACKREQ on that frame. |
| No frame received for 70 s | Send a ping. |
| A probe is outstanding and no frame at all was received for `max(8 s, 4 × RTO)` since it was sent | Connection is dead: `Close(KEEPALIVE_TIMEOUT)`, detach the session. |
| No frame received for `idle_timeout` (default 90 s) | Same. |

Why these rules:

- **A frozen shell is noticed in about 1.5 s plus one round trip**, not 45 s: the first keystroke on a
  dead link is itself the probe.
- **The 500 ms Ack delay never matters**, because a probe is answered at once. A lone keystroke without
  echo (a password prompt) still gets its Ack within one round trip.
- **A slow link is not a dead link.** The timers ask for *any* frame, not for the answer to the probe.
  While a bulk transfer flows, the receiver sends an Ack every 64 KiB or 500 ms, so frames keep
  arriving even if the probe itself waits behind megabytes in a send buffer. Only real silence starts
  a race or a detach.
- **Idle costs little.** With nothing to send there are no ACKREQ probes. The only traffic is the
  client's idle ping: one small frame each way per `idle_ping`. The server pings only if the client
  failed to. A client on battery MAY raise `idle_ping` to 60 s; the price is slower detection of a
  dead link while nothing is typed, and NAT bindings shorter than that would break (the client then
  resumes).
- **The server detaches early** (8 s instead of 90 s) when it has output and hears nothing, so a pty
  program is not left blocked on a dead TCP connection for long (§8.6). A wrong guess costs the client
  one resume.

Each side runs its timers locally; apart from `idle_timeout` nothing is negotiated. KeepAlive is used
only after authentication. Before that, the deadlines of §11.2 apply. `TCP_NODELAY` is set on all
native connections.

### 7.4 Racing resume

Because a verified resume replaces the old connection safely (§8.3), the client does not have to wait
until the old connection is certainly dead. When the `T_race` rule of §7.3 fires:

1. The old connection stays open and in use. The client opens a new TCP connection and starts a
   resume handshake (§8.2) on it. At most one such connection exists at a time.
2. **Old connection alive after all.** If any frame verifies on the old connection before the client
   has sent `ClientFinished` on the new one, the client closes the new connection without sending
   `ClientFinished`. The server has changed nothing at that point (§8.3). The session stays on the
   old connection.
3. **Switch.** Otherwise, when the server's flight has arrived and verified, the client stops reading
   and writing the old connection and closes it, **then** writes `ResumeState` with its now final
   `recv_next`, and `ClientFinished`. From here the new connection carries the session, even if the
   old one would have recovered a moment later.
4. If the new connection cannot be set up, the client retries with the reconnect backoff of §7.3. The
   old connection stays until its 45 s limit.

**Against flapping.** After every race, whatever its outcome, `F` doubles (1.5 s, 3 s, ... up to
30 s). It halves again after each 60 s without a race. A link that is merely slow raises `RTO`
through its samples, and a link that stalls again and again makes the client ever more patient. A
race costs one TCP handshake and about 0.6 KiB (X25519) or 3 KiB (hybrid group) of handshake data.

**Network change and wake from sleep.** The client sends a ping at once and uses `F = 0.5 s` for this
one probe. If the local address of the old connection no longer exists on any interface, the
connection cannot recover: the client drops it and resumes immediately, without a probe. After a long
sleep the session may have expired; the resume is then declined (§8.4).

**Nothing is lost or duplicated**, including when the old connection comes back during the race:

| Situation | Why it is safe |
| --- | --- |
| The server keeps receiving Data on the old connection after it wrote its `ResumeState` | Its `recv_next` there is too low. The client retransmits from the higher of that value and the last Ack it got. Frames the server already has arrive again with REPLAY and are dropped by `rseq` (§7.2). |
| The client received frames on the old connection during the handshake | It closes the old connection before it writes `ResumeState` (step 3), so its `recv_next` is exact and the server retransmits exactly the rest. |
| Frames the client wrote to the old connection that the server never read | They are unacknowledged, so they are still in the client's replay buffer and are sent again on the new connection. |
| Frames the server wrote to the old connection that the client never read | Same, from the server's replay buffer. |
| The client aborts in step 2 | No `ClientFinished` was sent, so neither side changed credentials or stream state. |
| The client's `ClientFinished` is lost with the new connection | Covered by the two identities of §8.5. |

**The server does nothing special.** It handles the new connection as any resume, keeps serving the old
one until `ClientFinished` verifies, then supersedes it. Limits: 2 resume handshakes in progress per
session (§8.3), and the general pre-auth limits (§11.3), which the client's own connection counts
against.

**Unsure:** the constants (1.5 s floor, factor 3, 8 s on the server) are reasoned, not measured. They
should be tuned on real mobile links before they are frozen.

## 8. Resume, detach and attach

### 8.1 Credentials

After every completed handshake both sides compute, from that connection's key schedule (§4.5):

- `resume_id`, 16 bytes: a public name for the session, sent in clear in the next `ClientHello`;
- `resume_psk`, 32 bytes: the secret. It is **never transmitted**.

Both change with every connection. The client keeps them only in memory (locked and wiped at session
end), never on disk. The server stores them with the session. An explicit detach wipes them on both
sides (§8.8.2); an attach replaces them by those of the attaching connection (§8.8.4).

The client holds at most two pairs: the newest, and the one before it until the newest is confirmed.
§8.5 explains why two are needed and when the older one is dropped.

### 8.2 Resume handshake

```
Client                                                  Server
                                             <-- banner
ClientHello + resume{ids, binders} (clear)   -->
                                             <-- ServerHello (resume_index = i) (clear)
                                             <-- ResumeState{recv_next} [s_hs]
                                             <-- ServerFinished         [s_hs]
ResumeState{recv_next} [c_hs]                -->
ClientFinished         [c_hs]                -->
retransmitted and new Data [c_app]           -->
                                             <-- retransmitted and new Data [s_app]
```

- A fresh key exchange is always done. `psk` enters the key schedule as in §4.5, so the keys depend
  on both the old session and new ephemeral keys (forward secrecy holds).
- No host key signature and no user signature are needed. The server is authenticated by
  `ServerFinished`, the client by `ClientFinished`: both need `resume_psk`.
- **Binder** for identity `k`:

  ```
  binder_k = HMAC-SHA256(binder_key_k,
                 SHA-256("bssh-v1 binder" || 0x00 || header || payload up to the end of the last id))
  ```

  with `binder_key_k` from `psk = resume_psk_k` (§4.5), and `header` the `ClientHello` frame header as
  sent (its PayloadLength includes the binders). The server checks the binder before any public-key
  operation. A resume attempt with a wrong binder costs the server one hash and one HMAC.
- The server takes the first identity that it knows and whose binder verifies.

### 8.3 After the handshake

1. Each side reads the peer's `recv_next` from `ResumeState`. If it is lower than the highest
   acknowledgement already received from the peer, it is only stale (the old connection was still
   delivering when the peer wrote it, §7.4) and the higher acknowledgement is used instead. The
   resulting value MUST NOT exceed the own next `rseq` and MUST NOT be below the oldest frame still in
   the own replay buffer. Otherwise the session cannot continue: `Close(RESUME_STATE_LOST)` and the
   session ends.
2. Frames below that value are dropped from the replay buffer (it is an ack).
3. All remaining frames are sent again, in order, with their original `rseq` and the REPLAY flag,
   encrypted under the new keys. Then normal operation continues.
4. The server does this only after it verified `ClientFinished`. Until then the previous connection,
   if still open, stays the session's connection and is served normally. At that moment the server:
   - stops reading the previous connection, discards what it has not yet read from it, and closes it
     with `Close(SUPERSEDED)`;
   - replaces the stored resume credentials by the new pair;
   - re-checks authorisation. Always: the account still exists and passes the account check of auth.md §A4
     (not locked, not expired). If the last full authentication for this session (login or attach)
     used a **key**: that key is still in `authorized_keys` and not expired, and `from=` matches the
     new source address. If it used a **password**: the password has not been changed since (the
     helper compares a digest of the account's password record, or its last-change time, taken at
     login; where the system gives neither, this part is skipped), the server's `PasswordLogin` is not
     `never`, and the account is not barred by `PasswordLoginPrivileged`. That the account has since
     got a key does **not** end a password session: the key was most likely registered from it. If a
     check fails, `Close(ACCESS_REVOKED)` and the session ends. No second factor is asked at a resume
     (auth.md §A13).

`MfaMaxAge` (auth.md §A13) is checked earlier, when the `ClientHello` arrives: if it is set and the
session's last full login is older, the server does not accept the resume identity and declines as in
§8.4, wipes the session's resume credentials and keeps the session reachable by attach.

A session accepts at most 2 resume handshakes in progress at once. A further one is refused with
`Close(BUSY)`, never with a decline, because a decline tells the client its session is gone.

Channels, windows and processes are untouched by a resume.

### 8.4 Resume declined

If the server knows none of the identities (expired, server restarted) or no binder verifies, it sets
`resume_index = 0xFF` and continues with a **full handshake** on the same connection: `HostKey`,
`HostVerify`, `ServerFinished`. The client then knows, authenticated by the host key, that the session
is gone. It tells the user, and may log in again on this connection (a full login: key or agent,
or password, and the second factor if one is set) and start a new shell. The session may in fact still exist, attached elsewhere or
explicitly detached (§8.8). The client MAY then show the session list, but MUST NOT attach to anything
without the user asking for it.

A decline is never an unauthenticated message, so an attacker cannot talk a client out of its session.
A wrong binder for a known identity changes nothing in the session.

### 8.5 Why two identities

The server replaces its credentials when it receives `ClientFinished`. The client computes the new
pair when it sends `ClientFinished`, but cannot know whether that frame arrived if the connection
breaks right then. So after a broken resume the client offers both the new and the previous pair. The
server knows exactly one of them. The client drops the previous pair as soon as a frame under `s_app`
of the newer connection verified, because the server sends those only after `ClientFinished`.

### 8.6 Detached sessions: limits, expiry, history, overflow

| Limit | Default |
| --- | --- |
| Time a session may stay detached (`resume_timeout`), after a lost connection or an explicit detach | 24 h (0 disables resume and detach; maximum 7 d) (Q13) |
| Detached sessions per user | 8 |
| Detached sessions in total | 256 |
| History ring per pty channel | 256 KiB (0 to 4 MiB; 0 disables it) |
| pty channels per session | 8 |

On expiry, or when a limit forces out the oldest detached session, the server ends the session: `HUP`
to the processes, ptys closed, forwarded connections closed, buffers and credentials wiped.

**History ring.** Every pty channel has a fixed buffer, allocated when the channel opens, that always
holds the newest output bytes of that channel, attached or not, together with a count of all bytes
ever produced. It has two uses: output that did not fit into the replay buffer while detached (below),
and showing recent output after an attach (§8.8.6). It is wiped when the channel closes.

While detached the processes keep running. Their output goes into the replay buffer until it is full.
Then:

| Channel | Behaviour when the replay buffer is full while detached |
| --- | --- |
| pty session (default) | The server keeps reading the pty so the program never blocks. The output is recorded only in the history ring, and the server counts these `skipped` bytes. |
| pty session with `ResumeOverflow block` | The server stops reading. The program blocks on write until the client is back. Nothing is lost. |
| session without pty, sftp, direct TCP | The server stops reading (backpressure). Dropping bytes would corrupt the stream. |

After a resume the server first retransmits the replay buffer. Then, for each pty channel with
`skipped > 0`, it sends `CH_GAP{lost}` with `lost = max(0, skipped - ring size)` if that is not zero,
followed by the newest `min(skipped, ring size)` bytes from the ring as ordinary new CH_DATA. The
reliable stream itself never has holes; the gap is in what the server chose to put into it.

A gap can cut an escape sequence. After a CH_GAP the client SHOULD reset its terminal parser state,
and the server SHOULD make the foreground program redraw (signal `WINCH`).

While a connection is attached but silent, the server cannot write and a pty program may block until
the server declares the connection dead (8 s with output pending, §7.3).

The client side is simpler: when its replay buffer is full it stops accepting input.

### 8.7 Attacks on resume

| Attack | Result |
| --- | --- |
| Observer reads `resume_id` from a `ClientHello` | It is a name, not a secret. It changes on every connection, so resumes of one session cannot be linked by a passive observer. |
| Attacker replays an old `ClientHello` with a valid binder | The server answers with a new ephemeral key. The attacker lacks the client's ephemeral private key and `resume_psk`, cannot produce `ClientFinished`, and the server changes nothing before that. |
| Attacker replays frames from an older connection | Other keys: the tag fails. Within a connection the nonce counter makes every frame position unique. |
| Attacker steals `resume_psk` from client memory and resumes first | The attacker takes over the session. The real client's next resume is declined (authenticated), so the user sees that the session is gone. This equals a full client compromise, which is outside the threat model (§2.3). |
| Attacker steals an **old** `resume_psk` | Useless: the server kept only the pair of the latest connection. |
| Attacker steals the host key later | Cannot decrypt recorded sessions (ephemeral keys), cannot resume (needs `resume_psk`). |
| Attacker forges FIN, RST or garbage | Connection ends, session stays, client resumes. |
| Attacker floods resume attempts with random ids | Each falls through to a full handshake and is limited like any other pre-auth connection (§11). |
| Key removed from `authorized_keys` while a session is detached | Caught by the re-check in §8.3. A **connected** session is not cut off by this, as in OpenSSH. |

### 8.8 Explicit detach, and attach from a new client process

Resume needs the secret that lives in one client process. A client that was restarted, or runs on
another device, has none. It gets to a running session by logging in normally and then **attaching**.
Nothing is stored on the client for this: the resume secret is never persisted. The price is that an
attach needs a full login again (key or agent, or password, and the second factor if one is set).

#### 8.8.1 Session handle and Session frames

- A session is created by the first Data frame (which MUST be a CH_OPEN with `rseq` 0) on an
  authenticated connection that has no session. The server then sends `SessionOpened` before any
  answer to that frame.
- Each session has a `handle`: 16 random bytes chosen by the server, fixed for the session's life. It
  is a **name, not a credential**. Knowing it gives no access.
- SSH-2 logins are not sessions in this sense and cannot be listed or attached. An SSH-2 client has
  no wire message to list or attach either; its route to a session is the command `bssh attach`, run
  in its shell on the server (§8.8.8).

Session frames (PacketType `0x08`) are encrypted and not part of the reliable stream. The payload
starts with a `u8` type.

| Type | Name | Sender | Allowed in state | Body |
| --- | --- | --- | --- | --- |
| `0x01` | SessionList | client | SELECT, OPEN | empty |
| `0x02` | SessionListReply | server | | `n u8` (at most 32), then n entries |
| `0x03` | SessionAttach | client | SELECT only | see below |
| `0x04` | SessionAttachOk | server | | see below |
| `0x05` | SessionAttachFail | server | | `reason u8`: 1 NOT_FOUND, 2 IN_USE, 3 LIMIT; local attach only (§8.8.8): 4 LOCAL_NOT_ALLOWED, 5 LOOP |
| `0x06` | SessionDetach | client | OPEN | empty |
| `0x07` | SessionOpened | server | | `handle 16 bytes` |
| `0x08` | KeyRegister | client | SELECT, OPEN | auth.md §A6 |
| `0x09` | KeyRegisterReply | server | | auth.md §A6 |
| `0x0A` | KeyRemove | client | SELECT, OPEN | auth.md §A6 |
| `0x0B` | KeyRemoveReply | server | | auth.md §A6 |
| `0x0C` to `0x14` | Second-factor management (`MfaStatus`, `MfaEnrolStart`, ...) | both | SELECT, OPEN, enrol only | auth.md §A10 |

SessionListReply entry (30 bytes):

| Field | Type | Notes |
| --- | --- | --- |
| handle | 16 bytes | |
| state | u8 | 0: detached, 1: attached, 2: attached to this connection |
| age | u32 | Seconds since the session was created |
| detached | u32 | Seconds since it was detached, 0 if attached |
| ptys | u8 | Number of pty channels |
| cols, rows | 2 × u16 | Size of the lowest-numbered pty channel |

SessionAttach:

| Field | Type | Notes |
| --- | --- | --- |
| handle | 16 bytes | |
| flags | u8 | Bit 0: `force`, take the session even if a client is attached. Other bits zero. |
| window | u32 | Bytes the client will accept per channel (as in CH_OPEN) |
| cols, rows, xpixel, ypixel | 4 × u16 | Size of the new terminal, applied to every pty channel |

SessionAttachOk:

| Field | Type | Notes |
| --- | --- | --- |
| next_channel | u32 | Lowest channel id the client may use for new channels |
| n | u8 | Number of pty channels, 1 to 8 |
| per channel: channel | u32 | Channel id |
| per channel: window | u32 | Bytes the server will accept from the client on this channel |
| per channel: term | opaque8 | `TERM` the channel was opened with |
| per channel: history | u32 | Number of history bytes the server is about to send on this channel |

#### 8.8.2 Explicit detach

The client sends `SessionDetach` after its last Data frame and wipes its resume credentials. The
server, having handled all earlier frames:

1. closes every channel that is not a pty session, as if the client had sent CH_CLOSE (§8.8.4 explains
   why);
2. wipes the session's resume credentials, so the session can from now on only be reached by attach;
3. if at least one pty channel remains: marks the session detached, starts the expiry timer (§8.6)
   and answers `Close(DETACHED)`; otherwise ends the session and answers `Close(NORMAL)`.

The client SHOULD warn the user before step 1 destroys running transfers or forwards. If the
connection breaks before the answer arrives, the session is either detached or will be once the
server notices the dead connection; in both cases it can be attached later.

This is distinct from `Close(NORMAL)`, which ends the session and its processes.

#### 8.8.3 Listing

`SessionList` returns the sessions of the authenticated account that this login is allowed to attach
(§8.8.5) and that have at least one pty channel. At most 32, newest first. Rate limit: one request per
second per connection.

What a list reveals, and to whom:

| Revealed | Not revealed |
| --- | --- |
| How many sessions the account has, their age, whether a client is attached, how long they have been detached, number and size of terminals, the handle | Commands, titles, working directories, output, source addresses, which key created or last attached a session |

The reader is someone who just authenticated as that account with a login that may attach these
sessions, so the list tells them nothing they could not get by attaching. Source addresses are left
out on purpose although they would help a user spot a foreign login: they would also tell a thief
where the owner works from.

#### 8.8.4 Attach

Preconditions: the connection did a **full** handshake and user authentication, by key or by password,
including the second factor where the policy asks for one (never a resume), and has no session
(state SELECT). A connection in the enrol-only state cannot attach. `SessionAttach` in any other state is a protocol error. The client MAY
pipeline it directly after `AuthRequest`.

The server answers `SessionAttachFail` and stays in SELECT when:

- the handle is unknown, the session has no pty channel, or the grant rule of §8.8.5 forbids it:
  NOT_FOUND for all three, so the answer is no oracle;
- a client is attached and `force` is not set: IN_USE;
- more than one forced attach per second on this session: LIMIT.

Otherwise it does all of the following as one step:

1. **Previous client.** A connection that carries the session gets `Close(TAKEN_OVER)` and is dropped.
   Resume handshakes in progress for the session are dropped.
2. **Credentials.** The session's resume credentials become those of the attaching connection (§4.5).
   The old ones are wiped, so the previous client process can never resume this session. The
   credential of this authentication (the key, or the fact that it was a password login) becomes the
   session's for later re-checks (§8.3).
3. **Reliable stream.** It starts again: both `rseq` counters are 0, both replay buffers are emptied.
   The new process has no receive state, so nothing of the old stream can continue. Input the previous
   client had sent but the server had not yet received is gone for good and is **never** delivered
   later. Input the server already handled stays handled.
4. **Non-pty channels.** Every channel that is not a pty session (commands without pty, sftp, direct
   TCP) is closed as if the client had sent CH_CLOSE: stdin closed and `HUP` to the process, the TCP
   connection closed. Their byte streams had a consumer in the old process (a file being written, a
   local socket) that the new process cannot take over, and replaying part of a stream to nobody
   would corrupt it.
5. **pty channels** stay, with their processes untouched. Both windows are reset: server to client to
   `window` of the request, client to server to the value in the reply. The terminal size is set to
   the request's.
6. It sends `SessionAttachOk`, then on each pty channel the history as described in §8.8.6, then
   live output. All of this is ordinary Data from `rseq` 0 and obeys the windows.

The client continues with new channel ids from `next_channel`.

#### 8.8.5 Who may attach

At creation a session records its **grant**: the restrictions of the `authorized_keys` line that
authenticated the creating connection (forced command, pty allowed or not, port forwarding allowed or
not, the `permitopen` list), the public key blob, and `grant_hash`, the SHA-256 of that line's options
field exactly as written.

A key is **unrestricted** when its line has no forced command, allows a pty, allows port forwarding
and has no `permitopen` list. `from=` and `expiry-time=` do not make a key restricted: they decide
whether the key can authenticate at all, from this address and at this time, and that was just
checked. `environment=` does not either.

A **password login** has no `authorized_keys` line. Its grant is: no forced command, pty and port
forwarding allowed (within the server's own settings), no key blob, and a fixed `grant_hash` that no
line can produce. It counts as **unrestricted**: whoever has the account's password can run anything
as the account anyway. Under `until-key` a password login is only possible while the account has no
closing key (auth.md §A2), so it cannot reach sessions of an account that has moved to keys. Under `always`
it can; see §8.9.

A connection may attach to (and list) a session only if it authenticated as the **same account** and

- it logged in with an unrestricted key or with a password, **or**
- its key is the key that created the session, byte for byte, and the options field of its line still
  hashes to the session's `grant_hash`.

| Rule | Reason |
| --- | --- |
| **The grant of a session never changes.** Every CH_OPEN in the session is checked against the session's grant, whichever key is attached. | A session made by a forced-command key stays a forced-command session, also when an unrestricted key attaches to it. Nothing widens. |
| A restricted key reaches only sessions it created itself under exactly the same options. | It can never enter a session created by a less restricted key, and editing its line (tighter or looser) cuts it off from its older sessions. Fail closed. |
| An unrestricted key reaches every session of the account. | It can already do everything as that account. |
| `from=` of the **attaching** key is checked against the attaching connection's address. `from=` of the creating key is not checked again. | A session moves between addresses by design; who may move it is decided by the key used now. |

Consequences: a key with `no-pty` can never detach or be attached (its sessions have no pty channel).
A key whose options were changed keeps its running sessions under the old grant until they end, as
existing sessions do in OpenSSH; they can still be attached by an unrestricted key or killed by the
administrator.

**Unsure (Q14):** whether "any unrestricted key of the account" is the right default, or attach should
be limited to the creating key unless the server administrator allows more. The first is what users
expect (phone and laptop have different keys), the second exposes less when one key is stolen.

#### 8.8.6 What the user sees after attaching

The new process has no scrollback and no idea of the screen. v1 does **both** cheap things and no
terminal emulation on the server:

1. **Recent output.** On each pty channel the server sends `CH_GAP{lost}` if the channel has produced
   more output than its history ring holds (`lost` = total output minus ring content), then the ring
   content as CH_DATA. `history` in `SessionAttachOk` tells the client how many bytes this is, so it
   can tell old from live output.
2. **Redraw.** After the history the server makes the foreground program repaint: the size change of
   step 5 in §8.8.4 raises `WINCH`; if the size did not change the server sends `WINCH` to the
   foreground process group itself. On Windows the pseudoconsole is resized (**unconfirmed**: whether
   ConPTY then repaints the whole screen by itself).

The client SHOULD reset its terminal (soft reset, parser state cleared) before printing history.

Limits, stated plainly:

| Case | Result |
| --- | --- |
| Shell at a prompt, line-oriented output | Good: up to 256 KiB of recent output appears as text, then the prompt. |
| Full-screen program (editor, `htop`, `less`) | History shows fragments of old screen drawing, then the program repaints on `WINCH`. A program that ignores `WINCH` stays wrong until the user forces a redraw. |
| Terminal state set before the start of the ring (alternate screen, mouse reporting, bracketed paste, scroll region, character set, colours) | Unknown to the new terminal. For example an editor's repaint lands on the normal screen instead of the alternate one and leaves its last screen behind on exit. |
| The ring starts in the middle of an escape sequence or a multi-byte character | A few garbage characters at the top. The client SHOULD skip to the first line break within the first 4 KiB. |
| `TERM` of the new terminal differs from `term` in the reply | Running programs keep using the old one. The client SHOULD warn. |
| History ring size 0 | No history, redraw only. |

An exact restore needs the server to track terminal state, as tmux and mosh do. That is a large
component and is left out of v1 (Q7).

#### 8.8.7 What the previous client does

| It receives | It does |
| --- | --- |
| `Close(TAKEN_OVER)` | Ends, telling the user the session was attached elsewhere. The session lives on. It MUST NOT reconnect, resume or attach by itself. |
| `Close(DETACHED)` (answer to its own detach) | Ends. The session lives on. |
| A declined resume (it was disconnected when the session was attached elsewhere, or explicitly detached) | Tells the user. It MAY show the session list. It MUST NOT attach by itself (§8.4). |
| `Close(SUPERSEDED)` on a connection it has itself replaced by a racing resume | Nothing, that connection is already closed on its side. |
| `Close(SUPERSEDED)` with no resume of its own in progress | Someone else resumed with this session's secret, which means the secret leaked. It warns the user and tries one resume, which will be declined. |

**An attach happens only because a user asked for it.** No close code and no failure leads a client to
attach on its own, so two clients can never take a session from each other in a loop. `SUPERSEDED`
keeps meaning "same client process, newer connection" and still leads to a reconnect; `TAKEN_OVER`
is the distinct code that ends the old client.

#### 8.8.8 Attach from a shell on the server: `bssh attach`

**Purpose.** A user logs in from a phone with any SSH app, to the bssh server's SSH-2 side, and types
`bssh attach` to pick up the session left open on their computer. Nothing changes on the wire: an
SSH-2 connection still cannot list or attach. The command talks to the server over a local socket, and
the server treats the **login the command runs in** as if it were the attaching connection of §8.8.4.

**User view**

| Command or event | Behaviour |
| --- | --- |
| `bssh sessions` | One line per session this login may attach (§8.8.3): number, short id (first 4 hex digits of the handle), `attached` or `detached 2h`, terminal size. At most 40 columns. |
| `bssh attach` | No session: says so, exit 1. One: attaches. Several: the same list, then "Number:". |
| `bssh attach <id>` | `<id>` is the list number or a prefix of the handle of at least 4 hex digits. `<id>:<n>` picks the n-th terminal of a session with several; default is the lowest channel id. |
| Session is attached elsewhere | "In use on another device. Taking over ends that client and closes its transfers and port forwards. Take over? [y/N]". `-f` skips the question. This is `force` of §8.8.4. |
| Detach | Press Enter, then `~`, then `d`. Enter `~` `?` shows help, Enter `~` `~` sends one `~`. All three keys exist on phone keyboards and an OpenSSH client in between passes `~d` through. `--escape` changes or disables the character. Closing the app or losing the connection detaches as well. |
| Window size | The phone's size is applied at attach and on every change (CH_RESIZE). The computer's size comes back when the computer attaches again (§8.8.4 step 5). |
| Screen | History and redraw as in §8.8.6. The command warns if the phone's `TERM` differs from the session's. On exit it restores and soft-resets the phone's terminal. |
| The other terminals of the session | Their output is read and dropped by the command, so their programs do not block; it stays in their history rings. |
| Exit status | 0 after a detach; the shell's own exit status if the session's last terminal ended while attached; 1 if nothing was attached; 3 if another client took the session over. |
| Phone connection drops | The command gets a hangup, the local connection closes, the session becomes detached and attach-only (below). Programs keep running; output goes to the history ring. |

**Local transport**

| | Linux, macOS | Windows |
| --- | --- | --- |
| Endpoint | Unix stream socket `/run/bssh/attach.sock` (macOS `/var/run/bssh/attach.sock`) | Named pipe `\\.\pipe\bssh-attach` |
| Owner and access | Directory root, mode 0755. Socket root, mode 0666. Access is decided per connection, not by file mode. | Created by the service; connect allowed to authenticated local users, remote pipe clients rejected |
| Listener | The **helper** (auth.md §A4.1) | same |
| Peer identity | Kernel-reported uid and pid of the process that connected: `SO_PEERCRED` (and `SO_PEERPIDFD` where it exists) on Linux, `LOCAL_PEERCRED` and the peer's audit token on macOS | The client's token (impersonation), its logon session id and its process id |

Framing is the 6-byte header of §4.1 with Flags `0x00` and no AEAD tag. This framing exists only on
this endpoint and is never accepted from a network. Messages:

| Step | Message | Notes |
| --- | --- | --- |
| 1 | `LocalHello`, **exactly 64 bytes**, the only thing the helper parses | `magic 8 bytes "BSSHLOC1"`, `op u8` (1 list, 2 attach), `flags u8` (bit 0 force), `handle 16 bytes` (zero for list, or a prefix padded with zeros), `prefix_len u8`, `channel u32` (0: lowest), `window u32`, `cols, rows, xpixel, ypixel` 4 × u16, zero padding |
| 2 | `SessionListReply`, or `SessionAttachOk` / `SessionAttachFail` | Layouts of §8.8.1. After a list or a failure the helper closes. |
| 3 | After `SessionAttachOk` the helper hands the connection to the session process, which speaks: Data frames with CH_DATA, CH_WINDOW, CH_RESIZE, CH_SIGNAL, CH_GAP, CH_EXIT, CH_EOF, CH_CLOSE; `SessionDetach`; Close | `rseq` counts from 0 as a consistency check. There are no Acks, no replay buffer and no keepalive. |

Not accepted locally: CH_OPEN (a local attach cannot open channels or forwards), key registration,
second-factor management, anything of the handshake. Frame size limits are those of §11.1 minus the
tag. The helper reads the hello only after the checks 1 to 3 below passed, with a 2 s limit.

**No secret of a network session crosses this endpoint**: no keys, no resume credentials, no
passwords or codes. It carries terminal bytes, sizes and the public session list.

**Authorisation.** The same account is necessary and **not sufficient**. The helper does these
checks in this order; every one is made by the root helper from kernel data, none from anything the
peer says, and none from environment variables (any process of the account can set those).

| # | Check | What it stops |
| --- | --- | --- |
| 1 | The peer's uid is an account, its pid is visible, and the pid still names the same process after the checks (pidfd, or start time compared before and after). | Processes from other user or pid namespaces that the kernel cannot map; pid reuse. |
| 2 | The peer's executable is the installed `bssh` binary (same device and inode as the file at the installed path, looked up at every check, so that an upgrade under a running server does not break it). | **Connect-only access.** Another SSH server on the machine can forward a connection to a Unix socket for a key that may do nothing else, and that connection arrives with the account's uid. Such a peer is the SSH server's process, not `bssh`. Also processes in containers, whose files are different files. |
| 3 | The peer's controlling terminal is a pty that **this bssh server** allocated for a login L (SSH-2 or native), L is still open, and L's account is the peer's uid. Windows: the peer's logon session is the one created for L. | Everything that did not come in through bssh's own login: another SSH server, a console, cron, a service, `su` and `sudo -u` (the terminal belongs to another account's login), terminals made by a multiplexer. For these the server has no record of how the user authenticated. |
| 4 | L, treated as the attaching connection, passes the rules of §8.8.5 for the target session: unrestricted key, password, or the creating key under identical options; `AttachPolicy same-key` if set. A login whose key has `no-pty` has no terminal and fails check 3 already. | A restricted key or a forced command gaining a terminal it was not given. |
| 5 | L passed the second factor wherever the policy asks for one at a login (auth.md §A7), and L is not older than `MfaMaxAge` if that is set. No new code is asked at attach time. | Using a login that never passed the second factor. |
| 6 | L's terminal is not a terminal of the target session (reason LOOP). | Attaching a session from inside itself. |

Sessions L may not attach answer NOT_FOUND and are missing from the list, as on the wire. A failure
of checks 1 to 3 or 5 answers LOCAL_NOT_ALLOWED with a text that says which login to use.

Setting `LocalAttach`, per server:

| Value | Meaning |
| --- | --- |
| `bssh-login` (default) | Checks 1 to 6. |
| `same-user` | Check 3 and 5 are dropped and check 4 treats the peer as unrestricted: any process of the account running the `bssh` binary may attach. For machines where logins come through another SSH server. It is refused at start-up while any `Mfa` setting other than `off` exists, because it would let a login that never saw the second factor reach live terminals. |
| `off` | The endpoint is not created. |

**What is a real boundary here and what is only policy.**

| Against | Is it a boundary? |
| --- | --- |
| Another account | Yes. The kernel reports the uid. |
| A remote party that holds a restricted key (forced command, forwarding only, sftp only) and cannot run programs of its choice | Yes: checks 2, 3 and 4. This is the case that matters. |
| A login that came through another SSH server, cron or `su` | Yes for the attach itself under the default: refused. |
| A program that already runs arbitrary code as the account inside a qualifying bssh login | No. It can simply run `bssh attach`. It could equally read and type into that login's own terminal. Check 4 and 5 describe the login, not the program. |
| A program that runs arbitrary code as the account from elsewhere (cron, another SSH server) | Only partly. It is refused here, but it can usually reach the same terminals another way: tracing the session's processes where the system allows it, opening the pty device, changing shell start-up files so that the user's next login does what it wants, or adding a key to `authorized_keys`. The second factor is not a boundary against such a program either; only the seeds are (auth.md §A8.4). So this rule keeps bssh from being the easy route. It does not make the account safe from its own processes. |
| root | No. Root can read any terminal. Root is treated like any account (it reaches only root's sessions through this command); there is no "attach as another user". |

**Takeover.** As §8.8.4, steps 1 to 6, with L in place of the connection and these differences:

- Step 2: there are no new resume credentials. The old ones are wiped. The session's credential for
  re-checks (§8.3) becomes L's.
- The session is "attached locally". When the local connection ends for any reason (detach, hangup,
  Close, error) the session is **detached and attach-only**; a local client can never end a session
  except by ending its last program. If L itself ends (the SSH connection of the phone closes), the
  server closes the local connection.
- If the session's last terminal ends while attached locally, the session ends and the command exits
  with that status.
- The displaced client gets `Close(TAKEN_OVER)` with the text "attached from a shell on the server
  (SSH login, `<method>`, `<time>`)" and follows §8.8.7: it ends and does not come back by itself.
  The address L came from is written to the server log, not sent.

**Loops and nesting.** Attaching a session from one of its own terminals would feed the session's
output back into itself. Check 6 refuses the direct case. The indirect case (from inside the session
`ssh` to the same machine, then `bssh attach`) passes through a different terminal and **cannot be
detected** by the server. Two bounds: session programs get the variable `BSSH_SESSION` (the handle),
and the command refuses to attach while it is set unless `--nested` is given (a hint only: it does
not survive every hop); and such a loop holds no human, so any later attach from elsewhere, or
`bssh-server sessions kill`, ends it. A bssh client started inside a session towards another host is
ordinary nesting and needs no rule.

**Local denial of service**

| Risk | Bound |
| --- | --- |
| Many local connections | At most 4 at once per uid and 16 unverified in total; hello within 2 s; 64-byte hello. |
| A local client that does not read | Output is subject to the channel windows of §6.4, and the session process writes without blocking. If the local client accepts nothing for 8 s while output is pending, the connection is closed and the session detaches (the rule of §7.3 for a silent network client), so programs block for at most that long. |
| Repeated takeovers | The limit of §11.3 (one forced attach per second per session) and at most 6 local attaches per minute per session. Each displaced client stays away (§8.8.7), so there is no ping-pong. |
| A local client flooding input | It is the user's own terminal input, limited by the window the server grants. |

**Audit.** The helper logs every local attach and list request: time, uid, pid, the login L (method,
key fingerprint or "password", source address, login time), session id, result and reason, and the
connection it displaced. Detach and the end of the local connection are logged too.

**Windows.** The same design is intended: named pipe, client token for the account, logon session id
in place of the controlling terminal, the client's image path in place of the inode comparison, and
the pseudoconsole resized as in §8.8.6. **Unconfirmed**, all of it: that every bssh login (password
and key) gets a logon session of its own that the helper can tell apart, that the pipe APIs give the
client's process reliably, and that remote pipe clients can be excluded completely. If a test
disproves one of these, v1 ships `bssh attach` on Linux and macOS only and `LocalAttach off` on
Windows.

**Unsure.** Check 3 refuses terminals created by a multiplexer running inside a bssh login, which
will surprise some users; the Linux audit session id would identify a login through such layers, but
it is not available everywhere (Q27). Whether peer identity on macOS is free of pid races was not
checked.

### 8.9 Attacks on detach and attach

| Attack or event | Result |
| --- | --- |
| Attacker knows or guesses a session handle | Useless. The handle is a name. Attach needs a full authentication as the account and the grant rule. |
| Attacker with a stolen **unrestricted** key of the account | Can list the sessions, take over a live terminal, read up to one history ring of recent output per terminal and type into it. Such a key could already run anything as the account, including reading the memory of its processes, so no new right is gained, but it is now one step instead of several. The owner's client is told `TAKEN_OVER`, so a takeover of an attached session is visible. A takeover of a detached session is visible only as "gone from my list or attached elsewhere". **New risk, accepted; see Q14.** |
| Attacker who guessed or stole the account's **password** | Where a password login is possible for the account (auth.md §A2) it is unrestricted, so the row above applies. With `until-key` this ends when the account gets a key; with `always` it never does. |
| Restricted key (for example a backup key with a forced command) tries to reach an administrator's shell | The list shows only sessions it created itself under the same options. Attach to anything else answers NOT_FOUND. |
| A key's options are tightened after it created a session | `grant_hash` no longer matches, so that key cannot attach. The session keeps its old grant until it ends. |
| A key is removed from `authorized_keys` | It cannot authenticate, so it cannot attach. A client still connected with it is not cut off (as in OpenSSH); its next resume is refused (§8.3). |
| Attach attempted on a resumed connection, or `SessionAttach` replayed | Protocol error: attach is only valid on a connection that did its own full login, whose signature covers this connection's `session_id` or whose password dialog ran inside this connection's keys. Frames cannot be replayed across connections (§8.7). |
| Keystrokes queued in the old client are executed later, after someone else attached | Cannot happen: the reliable stream restarts and the old client's credentials are wiped (§8.8.4). |
| The old client keeps resuming and the new one keeps attaching | Cannot loop: the old client cannot resume (credentials wiped) and MUST NOT attach by itself. |
| Attach used to grab a running file transfer or port forward | They are closed at attach, never handed over. |
| Two holders of valid keys force-attach against each other | Both are authorised. Limited to one forced attach per second per session; each one is a user action. |
| A session's processes outlive the user's wish (explicit detach forgotten) | Bounded by `resume_timeout` and the per-user limits (§8.6). |
| The history ring keeps secrets that were on screen | True, like the replay buffer. It is in server memory only, wiped when the channel closes, and can be set to 0. |
| Malicious server sends invented history | The server is trusted for terminal content anyway. |
| A key restricted to port forwarding on **another** SSH server of the machine has a connection forwarded to the local attach socket | Refused: the peer is that server's process, not the `bssh` binary, and has no bssh login terminal (§8.8.8 checks 2 and 3). |
| A forced-command or other restricted bssh login runs, or causes, `bssh attach` | Its login is restricted, so it reaches only sessions it created itself under the same options (§8.8.8 check 4). |
| A login that did not pass the second factor (another SSH server, cron, `su`) uses `bssh attach` | Refused under the default `LocalAttach bssh-login`. `same-user` cannot be combined with a second-factor policy. A program with arbitrary code as the account has other routes to the terminals; see the boundary table in §8.8.8. |
| A process forges environment variables to look like a qualifying login | Nothing in the decision reads the environment. |
| A local process in a container or another namespace connects to the socket | Its uid must map to the account, its pid must be visible, and its executable must be the host's `bssh` binary: refused. |
| `bssh attach` is run from inside the session it attaches | Direct case refused (LOOP). The indirect case cannot be detected; it harms only that session and ends with the next attach or a kill (§8.8.8). |
| A local process takes sessions over again and again, or never reads | Rate limits and the 8 s stall rule (§8.8.8). |
| Someone takes a session over from a phone and the owner does not notice | The displaced client is told `TAKEN_OVER` with the reason; a detached session shows only as attached elsewhere. Every local attach is logged with the login it came from. |
| Client crashes right after `SessionDetach` | The session is detached or becomes so; attach works either way (§8.8.2). |

## 9. Close

Close frame (PacketType `0x05`): `code u16`, `text opaque8` (for logs and the user; never parsed).

After sending Close a side sends nothing more, shuts down its write half and waits up to 5 s for the
peer's FIN. A Close received before keys exist is unauthenticated: the client treats it as a hint for
its error message only and never acts on it beyond giving up this connection.

A TCP end without a Close is a connection loss, not a session end.

| Code | Name | Sent by | Session ends? | Client afterwards |
| --- | --- | --- | --- | --- |
| `0x0000` | NORMAL (the user ended the session) | both | yes | ends |
| `0x0001` | DETACHED (answer to `SessionDetach`, §8.8.2) | server | no | ends, no reconnect |
| `0x0101` | PROTOCOL_ERROR | both | yes | ends |
| `0x0102` | BAD_MAC (tag check failed) | both | no | resumes |
| `0x0103` | UNSUPPORTED_VERSION | server | no session yet | reports |
| `0x0104` | NO_COMMON_ALGORITHM (suite, group or host key) | server | no session yet | reports |
| `0x0105` | HANDSHAKE_FAILED (signature or Finished wrong) | both | no | retries with backoff |
| `0x0106` | DEADLINE (pre-auth deadline passed, or an enrol-only connection ran out of time) | server | no session yet | retries with backoff |
| `0x0107` | BUSY (connection limits, §11.3; too many resume handshakes, §8.3) | server | no | retries with backoff |
| `0x0201` | AUTH_LIMIT (too many attempts on this connection, key or password) | server | no session yet | reports; MUST NOT retry a password automatically |
| `0x0202` | ACCESS_REVOKED | server | yes | ends |
| `0x0301` | SUPERSEDED (this session was resumed on a newer connection) | server | no | see §8.8.7 |
| `0x0302` | RESUME_STATE_LOST | both | yes | ends |
| `0x0303` | KEEPALIVE_TIMEOUT | both | no | resumes |
| `0x0304` | TAKEN_OVER (the session was attached by another client, §8.8.4) | server | no | ends, MUST NOT reconnect |
| `0x0401` | SERVER_SHUTDOWN | server | yes | ends |
| `0x0402` | ADMIN_KILL | server | yes | ends |
| `0x0501` | INTERNAL_ERROR | both | yes | ends |

Unknown codes are treated as PROTOCOL_ERROR. A protocol error after authentication can only come from
the authenticated peer (the AEAD excludes anyone else), so it is a bug or a hostile peer and ends the
session instead of looping through resumes.

## 10. Rekeying

Rekey frame (PacketType `0x07`): `request u8` (1: please rekey your direction too).

- A Rekey frame is sent under the current key. Every later frame from that sender uses
  `next(secret)` (§4.5) with a new `key` and `iv` and the counter back at 0. The old secret is wiped.
- Each direction rekeys independently. On receiving `request = 1` a side sends its own Rekey (with
  `request = 0`) before more than 16 further frames.
- A sender MUST rekey before 2^24 frames or 1 GiB under one key, and SHOULD rekey after 1 hour. The
  frame limit follows the AES-GCM bound given in RFC 8446 §5.5 and is applied to both suites for
  simplicity.
- A receiver that sees more than 2^25 frames under one key closes with PROTOCOL_ERROR.

This is the TLS 1.3 `KeyUpdate` ratchet. It gives forward secrecy for past traffic but no new
Diffie-Hellman. A fresh key exchange happens on every resume. See Q5.

## 11. Limits and pre-auth protection

### 11.1 Frame size limits

| State | Type | Maximum PayloadLength |
| --- | --- | --- |
| Before keys | Handshake (`ClientHello`, `ServerHello`), Close | 2048, 258 |
| Handshake keys | Handshake | 4096 |
| Before `AuthSuccess` | Auth, except the two below | 4096 |
| Before `AuthSuccess` | Auth: `AuthPassword` | exactly 656 (640 + tag) |
| Before `AuthSuccess` | Auth: `AuthAnswer` | exactly 2128 (2112 + tag) |
| Authenticated | Data | 32832 (32768 data + 13 + 16, rounded up) |
| Authenticated | Session | 4096 (a `KeyRegister` with a large RSA key and signature) |
| Authenticated | Auth | not allowed after success |
| Any encrypted | KeepAlive, Ack, Rekey, Close | 33, 24, 17, 274 |

A frame over its limit is a fatal error **before any payload byte is read**. PayloadLength is not
authenticated at that moment, which is fine: a forged large length is rejected by the limit, and a
forged in-range length makes the tag check fail.

The limits are constants of v1, not negotiated. Receive buffers are sized from them once, at
connection setup (pre-auth: one 4 KiB slot from a fixed pool; authenticated: a ring large enough to
hold one maximal frame contiguously). No allocation happens per frame.

### 11.2 Deadlines

| Deadline | Default |
| --- | --- |
| First byte after accept | 10 s |
| Complete `ClientHello` after first byte | 10 s |
| `ClientFinished` after accept | 20 s |
| `AuthSuccess` after accept | 120 s (a person may be typing a password or a one-time code) |
| Enrol-only connection (auth.md §A7.3) | 10 minutes |

A client that knows it will need a password or a code SHOULD ask the person before it connects, so
that the 120 s are rarely used. The longer deadline lets an attacker hold an unauthenticated slot four
times longer than before; the per-source and total limits of §11.3 are what bounds that.

### 11.3 Connection limits

| Limit | Default |
| --- | --- |
| Unauthenticated connections in total | 100, with random early drop from 10 upward (like OpenSSH `MaxStartups 10:30:100`) |
| Unauthenticated connections per source address (/32, /64 for IPv6) | 8 |
| Penalty after failed authentication or deadline, per source | Refuse new connections for a growing time (like OpenSSH `PerSourcePenalties`) |
| Authentication attempts per connection | 6, of which password attempts 3 |
| Password attempts per source, per account name, in total | See auth.md §A5 |
| Wrong one-time codes per account | See auth.md §A8.2 |
| `KeyRegister` and `KeyRemove` requests | 4 per connection |
| Channels per session | 64, of which pty channels 8 |
| Sessions per user (attached and detached) | 32 |
| Resume handshakes in progress per session | 2 |
| `SessionList` requests | 1 per second per connection |
| Forced attaches | 1 per second per session |
| Local attach (§8.8.8) | 4 connections per uid, 16 unverified in total, hello within 2 s, 6 attaches per minute per session, 8 s write stall |
| Authenticated connection without a session (state SELECT) | Subject to `idle_timeout` like any other; at most 8 per user |

When a limit refuses a connection the server sends `Close(BUSY)` in clear if it already knows the
client is native, otherwise it just closes.

### 11.4 Cost per unauthenticated connection

| Step | Server cost |
| --- | --- |
| Accept, banner | One fixed buffer slot, about 30 bytes sent |
| `ClientHello` (full) | One X25519 key generation and exchange, optionally one ML-KEM encapsulation, one host key signature |
| `ClientHello` (resume) | One hash and HMAC to check the binder, then as above without the signature |
| Each key attempt | One read of `authorized_keys`, one signature verification |
| Each password attempt | One password check (a deliberately slow hash, or a directory lookup). Bounded by auth.md §A5: at most 8 run at once. |

TCP's handshake already proves the client can receive at its address, so no cookie exchange is added.
The host key signature is the main cost, which is why Ed25519 is the required host key type and RSA
host keys are discouraged for native (Q9). The server's first flight is about the size of the `ClientHello` it answers
(both carry a key share; the server adds a host key and signature), so it is no useful amplifier.

## 12. State machines

A frame type that is not listed for a state is a fatal PROTOCOL_ERROR. Close is accepted in every
state. KeepAlive and Rekey are accepted in every state after `AuthSuccess`.

### 12.1 Server, per connection

| State | Accepts | Next |
| --- | --- | --- |
| S0 ACCEPTED | (sends banner) first byte `S` | SSH-2 engine (§13) |
| | first byte `0x01` | S1 |
| | anything else, or deadline | closed |
| S1 WAIT_HELLO | `ClientHello` valid, no usable resume identity → send `ServerHello`, `HostKey`, `HostVerify`, `ServerFinished` | S2 |
| | `ClientHello` with accepted resume identity → send `ServerHello`, `ResumeState`, `ServerFinished` | S3 |
| | accepted resume identity, but 2 resume handshakes already in progress for that session → `Close(BUSY)` | closed |
| S2 WAIT_CFIN | `ClientFinished` valid | S4 |
| S3 WAIT_RESUME | `ResumeState` then `ClientFinished`, both valid → take over the session's stream (§8.3) | S6 |
| | connection closed or deadline: nothing changes | closed |
| S4 AUTH | `AuthRequest` query → `AuthKeyOk` or `AuthFailure` | S4 |
| | `AuthRequest` signed, valid, no second factor needed → `AuthSuccess` | S5 |
| | `AuthRequest` signed, valid, second factor needed → `AuthPrompt` | S4D |
| | `AuthRequest` signed, valid, second factor required but not set up → `AuthPrompt` asking for an enrolment code; without a valid one `AuthFailure` reason 4 (auth.md §A7.3) | S4D |
| | `AuthRequest` signed, invalid → `AuthFailure`, or `Close(AUTH_LIMIT)` | S4 or closed |
| | `AuthMethods` (once) → `AuthMethodsReply` | S4 |
| | `AuthPassword`, dialog complete and accepted → `AuthSuccess` | S5 |
| | `AuthPassword`, more input needed (system prompt, or a code prompt that is sent whatever the password was) → `AuthPrompt` | S4D |
| | `AuthPassword` refused → `AuthFailure`, or `Close(AUTH_LIMIT)` | S4 or closed |
| | Data, Session → discarded (§5.2) | S4 |
| S4D DIALOG | `AuthAnswer` → `AuthSuccess` (S5, or S5E with the enrol-only flag), `AuthPrompt` or `AuthFailure` | S5, S5E, S4D or S4 |
| | Data, Session → discarded (§5.2); any other Auth message | S4D; PROTOCOL_ERROR |
| S5E ENROL_ONLY | Second-factor management messages (auth.md §A10) → reply; enrolment complete | S5E; S5 |
| | anything else except KeepAlive, Rekey, Close; or 10 minutes | PROTOCOL_ERROR; `Close(DEADLINE)` |
| S5 SELECT (authenticated, no session) | Data with `rseq` 0 carrying CH_OPEN → create session, send `SessionOpened` | S6 |
| | `SessionList` → `SessionListReply` | S5 |
| | `SessionAttach` permitted → attach (§8.8.4), `SessionAttachOk` | S6 |
| | `SessionAttach` not permitted → `SessionAttachFail` | S5 |
| | `KeyRegister`, `KeyRemove`, second-factor management → reply (auth.md §A6, §A10) | S5 |
| | any other Data, Ack, `SessionDetach` | PROTOCOL_ERROR |
| S6 OPEN | Data, Ack | S6 |
| | `SessionList` → `SessionListReply` | S6 |
| | `KeyRegister`, `KeyRemove`, second-factor management → reply (auth.md §A6, §A10) | S6 |
| | `SessionDetach` → §8.8.2, `Close(DETACHED)` or `Close(NORMAL)` | closed |
| | `SessionAttach` | PROTOCOL_ERROR |
| | connection lost, BAD_MAC, dead by §7.3 → session detached | closed |
| | session resumed on a newer connection → `Close(SUPERSEDED)` | closed |
| | session attached by another connection → `Close(TAKEN_OVER)` | closed |
| | Close with a session-ending code → session ended | closed |

### 12.2 Server, per session

| State | Event | Next |
| --- | --- | --- |
| (none) | first CH_OPEN on a connection in S5 | ATTACHED |
| ATTACHED | connection lost or declared dead | DETACHED, resumable (start expiry timer) |
| ATTACHED | resume verified on a new connection | ATTACHED (old connection gets SUPERSEDED) |
| ATTACHED | `SessionDetach`, pty channel remains | DETACHED, attach only (credentials wiped, non-pty channels closed, start expiry timer) |
| ATTACHED | forced attach from another connection | ATTACHED, stream restarted (old connection gets TAKEN_OVER) |
| DETACHED, resumable | resume verified | ATTACHED |
| DETACHED, either kind | attach | ATTACHED, stream restarted |
| ATTACHED or DETACHED | local attach permitted (§8.8.8) | ATTACHED locally, stream restarted, no resume credentials (a displaced connection gets TAKEN_OVER) |
| ATTACHED locally | local connection ends for any reason, or its login ends, and a pty channel remains | DETACHED, attach only (start expiry timer) |
| ATTACHED locally | last pty channel ends | ENDED |
| DETACHED | expiry, limit, revoked access, no channel left | ENDED |
| any | session-ending Close, `SessionDetach` with no pty channel, shutdown | ENDED |

### 12.3 Client

| State | Event | Next |
| --- | --- | --- |
| C0 CONNECTING | TCP up, mode native: send `ClientHello`, read banner | C1 |
| | TCP up, banner without `native=` or mode `ssh2` | SSH-2 engine |
| C1 WAIT_SHELLO | `ServerHello` with `resume_index = 0xFF` | C2 |
| | `ServerHello` with a resume index (only if offered) | C4 |
| C2 WAIT_HOST | `HostKey`, `HostVerify`, `ServerFinished` in this order, all valid → send `ClientFinished`. If a resume was offered, the session is lost: tell the user. | C3 |
| C3 AUTH | send `AuthRequest`; `AuthKeyOk` → send signed request; `AuthFailure` → next key or give up | C3 |
| | no key left or none configured: `AuthMethods` → `AuthMethodsReply`; if password is offered and the user agrees, send `AuthPassword` | C3 |
| | `AuthPrompt` (after a password, or after a signed request when a second factor follows) → show it, send `AuthAnswer` | C3 |
| | `AuthSuccess` with the enrol-only flag → set up the second factor (auth.md §A10), then continue | C5 |
| | `AuthSuccess` | C5 |
| C4 WAIT_RESUME | `ResumeState`, `ServerFinished` valid → (in a race: close the old connection first, §7.4) send `ResumeState`, `ClientFinished`, retransmit | C6 |
| C5 SELECT | sent CH_OPEN, `SessionOpened` received | C6 |
| | `SessionListReply` | C5 |
| | sent `SessionAttach` (only on user request), `SessionAttachOk` received | C6 |
| | `SessionAttachFail` | C5 |
| C6 OPEN | Data, Ack, `SessionListReply` | C6 |
| | stall by §7.3 → open a racing connection (C0 to C4 on it) while staying in C6 | C6 |
| | racing connection: a frame verified on the old connection before `ClientFinished` → abandon the racing connection | C6 |
| | racing connection: resume declined | ended (session lost) |
| | connection lost, BAD_MAC, 45 s silence, KEEPALIVE_TIMEOUT, SUPERSEDED without own race | C7 |
| | sent `SessionDetach`; DETACHED | ended (session lives on) |
| | TAKEN_OVER | ended (session lives on), no reconnect |
| | other session-ending Close | ended |
| C7 RECONNECT | backoff timer fires | C0 with the resume extension |
| | user gives up, or `resume_timeout` passed | ended |

In C1 to C4 any message out of order, any failed check, or an unexpected resume index is fatal for the
connection. The pipelined forms (CH_OPEN or `SessionAttach` sent right after `AuthRequest`) pass
through C3 and C5 without waiting.

### 12.4 Local attach connection (helper and session process)

| State | Accepts | Next |
| --- | --- | --- |
| L0 CONNECTED | peer checks 1 to 3 of §8.8.8 pass | L1 |
| | a check fails, or a limit is hit → `SessionAttachFail` LOCAL_NOT_ALLOWED or LIMIT | closed |
| L1 WAIT_HELLO | `LocalHello`, op list → `SessionListReply` | closed |
| | `LocalHello`, op attach, checks 4 to 6 pass → takeover, `SessionAttachOk`, connection handed to the session process | L2 |
| | `LocalHello`, op attach, refused → `SessionAttachFail` | closed |
| | anything else, wrong size, or 2 s | closed |
| L2 ATTACHED | Data with the channel messages listed in §8.8.8, `SessionDetach`, Close | L2; closed (session detached) |
| | any other frame, a frame over its limit, a wrong `rseq` | closed (session detached) |
| | write stall of 8 s, end of the login L, hangup | closed (session detached) |
| | session taken over by another client | Close(TAKEN_OVER), closed |

The command-line side mirrors this and has no further states.

## 13. SSH-2 compatibility

The SSH-2 engine implements RFC 4251 (architecture), 4252 (authentication), 4253 (transport) and 4254
(connection), as server and as client. Lists are in preference order. They were chosen against
OpenSSH's current defaults (`myproposal.h`, master).

| Area | Algorithms | Specification |
| --- | --- | --- |
| Key exchange | `mlkem768x25519-sha256` (needs OpenSSL 3.5+), `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`, `diffie-hellman-group16-sha512`, `diffie-hellman-group14-sha256` | `draft-ietf-sshm-mlkem-hybrid-kex`, RFC 8731, RFC 5656, RFC 8268; guidance RFC 9142 |
| Host key | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512`, `rsa-sha2-256` | RFC 8709, RFC 5656, RFC 8332 |
| Cipher | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr`, `aes192-ctr`, `aes128-ctr` | OpenSSH `PROTOCOL.chacha20poly1305`, OpenSSH `PROTOCOL` (AES-GCM, which differs from RFC 5647 in negotiation), RFC 4344 |
| MAC (CTR ciphers only) | `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256`, `hmac-sha2-512` | OpenSSH `PROTOCOL`, RFC 6668 |
| Compression | `none` | |
| Extensions | `ext-info-c` / `ext-info-s` with `server-sig-algs`; `kex-strict-c-v00@openssh.com` / `kex-strict-s-v00@openssh.com` | RFC 8308; `draft-miller-sshm-strict-kex` |
| User authentication | `publickey` and `publickey-hostbound-v00@openssh.com` with the algorithms of §5.6, including the two `sk-*` types; `password` and `keyboard-interactive` by policy (below); `none` only to return the method list | RFC 4252, RFC 4256, OpenSSH `PROTOCOL`, `PROTOCOL.u2f` |
| Channels | `session` with `pty-req`, `env`, `shell`, `exec`, `subsystem` (`sftp`), `window-change`, `signal`, `exit-status`, `exit-signal`; `direct-tcpip` | RFC 4254 |
| Re-key | After 1 GiB or 1 hour, and whenever the peer starts one | RFC 4253 §9, RFC 4344 §3 |

Not offered: `sntrup761x25519-sha512` (OpenSSH's second default; libcrypto has no sntrup761, and the
rule is no primitives outside libcrypto), `diffie-hellman-group-exchange-*`, any SHA-1 algorithm
(`ssh-rsa`, `hmac-sha1`, `diffie-hellman-group14-sha1`), `ssh-dss`, CBC ciphers, `zlib`, UMAC, the
ML-DSA host key types OpenSSH has started to list.

Refused **by the bssh server** with the proper failure reply: `tcpip-forward`, `x11-req`, `auth-agent-req@openssh.com`, unknown channel types and global requests. A global request
with `want reply` (for example `keepalive@openssh.com`) MUST get `SSH_MSG_REQUEST_FAILURE`, because
OpenSSH uses the reply as its liveness check.

**Password login on the SSH-2 side, server.** The bssh server offers `password` (RFC 4252 §8) and
`keyboard-interactive` (RFC 4256) under exactly the policy, checks and limits of auth.md §A2, auth.md §A4 and auth.md §A5.

- The list of methods that can continue in `SSH_MSG_USERAUTH_FAILURE` is the same for every user name:
  `publickey,password,keyboard-interactive` unless `PasswordLogin never`, then `publickey`.
- An attempt for an account that may not use a password is answered like a wrong password, after the
  same delay.
- `keyboard-interactive` carries the prompt dialog of auth.md §A4 (one-time codes, a forced password
  change). `password` handles a single password only: `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ` is never
  sent, and an expired password fails there with the text "use keyboard-interactive".
- Empty passwords are refused. At most 3 password or keyboard-interactive attempts per connection.
- A second factor works with an ordinary OpenSSH client: after `publickey`, partial success and then
  `keyboard-interactive` for the code; after a password, both in one `keyboard-interactive` dialog and
  never a partial success (auth.md §A9.3).
- There is no key registration message in SSH-2. Those clients add a key the ordinary way, by editing
  `authorized_keys` in a shell (`ssh-copy-id`). Such a line has no `bssh-new:` tag and counts at once
  (auth.md §A2).

**Password login, bssh client.** The client can log in with a password to bssh servers (native, auth.md §A3)
and to other SSH-2 servers (`password`, `keyboard-interactive`). `docs/vaults.md` §10 describes what
the user sees and when a stored password is used. Protocol rules, for both protocols:

- The client offers a password only when the user chose password login for this host, or after every
  configured key failed and the user agreed at a prompt. Never silently.
- A password is sent only after the host key was verified against `known_hosts`, or accepted by the user
  in this session. A **stored** password needs a key already in `known_hosts` (`docs/vaults.md` §10.1).
  A changed host key always stops the connection (§4.9). `none` ciphers do not exist here, so the
  password never crosses the network in clear.
- A stored password is bound to the account, host name and port it was saved for. It is never sent to
  another host, and never as an answer to a prompt other than a single hidden password prompt; anything
  else (a one-time code, several prompts, a new password) goes to the user. Prompt text comes from the
  server: show it with control characters removed and marked as coming from the server.
- No automatic retry after a rejected password, and none after `AUTH_LIMIT` or reason "try later".
- Over SSH-2 the client pads the packet that carries a password or an answer so that its length is a
  multiple of 256 bytes (RFC 4253 §6 allows up to 255 bytes of padding), because some SSH-2 ciphers
  leave the packet length visible. Natively the frames have a fixed size (auth.md §A3).
- `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ` from another server ends the attempt with an explanation in v1.
- The password is wiped after the authentication result, like a private key (§5.5).
- On a bssh server with `PasswordLogin until-key`, the password stops working for the account once a
  key login has succeeded (auth.md §A6.4). A password kept "as a fallback" is therefore no way back in
  on such a server, and the client says so when it offers to keep it. (`docs/vaults.md` §10.6 was
  written for servers that keep accepting passwords and needs this added.)
- After a successful password login the client offers to switch the host to a key. On a bssh server it
  uses `KeyRegister` (auth.md §A6); elsewhere the shell route of `docs/vaults.md` §10.4. In both cases it
  then proves the key on a new connection before it relies on it.

**Strict KEX (Terrapin, CVE-2023-48795).** As a client bssh sends `kex-strict-c-v00@openssh.com`, as a
server `kex-strict-s-v00@openssh.com`, in the first `KEXINIT` only. When both sides sent their marker:

1. During the initial key exchange, any message that is not the next expected key-exchange message
   ends the connection. That includes `SSH_MSG_IGNORE`, `SSH_MSG_DEBUG` and `SSH_MSG_UNIMPLEMENTED`,
   and the first message MUST be `SSH_MSG_KEXINIT`.
2. Packet sequence numbers are reset to zero after every `SSH_MSG_NEWKEYS`, sent and received, for the
   whole connection.
3. A packet sequence number that wraps around to zero during the initial key exchange, in either
   direction, ends the connection. OpenSSH applies this one whether or not strict KEX was negotiated,
   and so does bssh.

Source: OpenSSH master, `kex.c` (marker negotiation, "strict KEX violation" on unexpected messages
while `KEX_INITIAL` is set) and `packet.c` (sequence reset at `NEWKEYS`, "sequence number wrapped
during initial key exchange"). Rules 1 and 2 were verified against that code by the reviewer of this
document, rule 3 by both. The Internet-Draft named in OpenSSH's `PROTOCOL` §1.9
(`draft-miller-sshm-strict-kex`) was not read.

If the peer did **not** negotiate strict KEX, bssh disconnects when the negotiated cipher is
`chacha20-poly1305@openssh.com`, the mode Terrapin breaks (CBC with EtM, the other one, is not
offered). AES-GCM and AES-CTR sessions continue. See Q10.

SSH-2 sessions have no resume. Host keys, `known_hosts`, `authorized_keys` and the option handling of
§5.7 are shared with native.

Shim note: `chacha20-poly1305@openssh.com` is not the RFC 8439 AEAD. It needs raw ChaCha20 with a
64-bit counter layout and a separate Poly1305, plus a second ChaCha20 key for the length field.
libcrypto offers both pieces (`EVP_chacha20`, `EVP_MAC` "POLY1305"), as OpenSSH itself uses them.

## 14. Notes for the implementation that follow from the protocol

- **In-place decryption** needs each frame contiguous in memory. Size the receive ring so that a
  maximal frame never wraps (for example by compacting when fewer than one maximal frame fits before
  the end).
- **Retransmission** keeps plaintext Data frames in the replay ring and encrypts into the send ring,
  because a retransmitted frame gets a new nonce and new keys. Never re-send old ciphertext.
- **Secrets** (`resume_psk`, traffic secrets, ephemeral private keys, a loaded user key) live in
  locked memory and are wiped with `OPENSSL_cleanse`. `docs/vaults.md` §0.3 describes what Blood can
  and cannot guarantee here.
- **Randomness** comes from `RAND_bytes` only.
- **Send queue.** Keep the kernel send buffer small (for example `TCP_NOTSENT_LOWAT` where it exists),
  so that probes and keystrokes are not queued behind megabytes of bulk data and so that a dead
  connection is not handed much output that then has to be retransmitted.
- **History rings** are allocated when a pty channel opens, never on the output path.
- The server keeps host private keys in a separate process that only signs, and checks passwords and
  reads `authorized_keys` in another one (auth.md §A4). These are MUSTs once password login is enabled.

## 15. Fixed decisions that need care

These were given as fixed. They are safe as specified here, with these conditions:

| Decision | Risk | How this document handles it |
| --- | --- | --- |
| Flags byte carries "encryption state" | A flag that can switch encryption off is a downgrade | ENC only describes; the state machine decides; mismatch is fatal (§4.1) |
| Flags byte carries "compression" | Compression before encryption leaks content through length (CRIME-style), and decompression conflicts with fixed buffers and in-place processing | Bit reserved, MUST be 0 in v1 (Q1) |
| Flat clear header with length | Frame lengths are visible; SSH's ChaCha mode hides them | Accepted and documented (§2.3, Q2) |
| Payload decrypted in place | OpenSSL hands out plaintext before the tag is verified | Rule 7 of §4.1 |
| Resume without the private key | The resume secret is a bearer secret in client memory | Never sent, never stored, ratcheted, bound to a fresh key exchange, access re-checked (§8). Attach from a new process uses a fresh login instead (§8.8). |
| Private key wiped right after login | A declined resume needs the key again | Stated in §5.5 and §8.4; an agent avoids the prompt |
| Password login for first contact (changed decision; earlier: keys only) | Passwords are guessable, reusable and handed to the server | Default `until-key`, uniform answers, guessing limits, fixed-size frames, privileged accounts off, key registration with proof (auth.md §A2 to auth.md §A14) |
| Optional second factor (added decision) | A factor that the holder of the first one can enrol or probe adds nothing | Off by default; first enrolment needs a ticket from the administrator; no "password accepted" signal; seeds readable only by the helper (auth.md §A7 to §A13) |
| Crypto only from OpenSSL 3 libcrypto | ML-KEM needs 3.5+; sntrup761 is not available at all | Hybrid group optional; SSH-2 list without sntrup761 (§4.3, §13) |

## 16. Open questions

| # | Question | Recommendation |
| --- | --- | --- |
| Q1 | Should v1 have compression (COMP flag)? | No. Keep the bit reserved. If added later: negotiated in the hello, never before authentication, never for pty channels. |
| Q2 | Should frame lengths be hidden or padded (keystroke timing)? | Accept the leak in v1. Later: a negotiated padding rule for small pty frames, as OpenSSH 9.5 did with `ObscureKeystrokeTiming`. Encrypting the length would break the "validate length before reading" rule unless done as in `chacha20-poly1305@openssh.com`. |
| Q3 | Require the hybrid post-quantum group? | Offer it whenever libcrypto has ML-KEM, prefer it on both sides, do not require it in v1. Add a client option to require it. |
| Q4 | Default for pty output when the replay buffer overflows while detached: keep only the newest output (history ring) with a gap marker, or block the program? | Keep newest with marker (§8.6): "the shell stays alive" should mean jobs keep running. Make `block` a per-server and per-session option. Uncertain. |
| Q5 | Is the hash ratchet enough for rekeying, or is an in-band fresh key exchange needed for sessions that stay connected for weeks? | Ratchet only in v1. If wanted later, the cheapest form is to run the resume handshake over a new TCP connection on a timer. |
| Q6 | (Changed: the server verifies FIDO `sk-*` keys in v1, auth.md §A11.) Remaining: OpenSSH certificates for users and hosts, and direct FIDO device access in the client. | Certificates not in v1. Client: through an agent in v1, libfido2 and the Windows WebAuthn API after it. |
| Q7 | (Decided: attach from a new client process is in v1, by fresh login, §8.8.) Remaining: should the server track terminal state so that an attach restores the screen exactly? | Not in v1. History ring plus redraw (§8.8.6) is cheap and honest about its limits. A state tracker is the right fix later and would also improve resume after a gap. |
| Q8 | Do third-party agents (1Password, Bitwarden, Keeper) sign a userauth request with a 40-byte session id, and what do they display? | Test before freezing. If one refuses, fall back to a 32-byte id `SHA-256("bssh-v1" || 0x00 || TH_hk)`; separation from SSH-2 then rests on hash collision resistance instead of length. |
| Q9 | Allow RSA host keys in native? | Allow but warn, and require Ed25519 to exist. RSA signing is the costliest pre-auth step. |
| Q10 | SSH-2 peers without strict KEX that negotiate ChaCha20-Poly1305 (OpenSSH before 9.6 without backports)? | Refuse by default on both sides, with a server option to allow. Check how many real clients this hits. |
| Q11 | Should forwarded TCP channels, sftp and commands without a pty survive a **lost connection** (they never survive an explicit detach or an attach, §8.8)? | Yes, with backpressure like other channels, because the same client process comes back with its state; the far end's own timeouts close what cannot wait. Revisit if it surprises users. |
| Q12 | Support for a proxy in front (PROXY protocol, source address for `from=` and limits)? | Not in v1. |
| Q13 | Should an explicitly detached session live longer than one that lost its connection (tmux keeps sessions until reboot)? | Same `resume_timeout` for both in v1, default 24 h, server-configurable up to 7 d. Revisit with the client UI ("detached 2 h ago"). |
| Q14 | Who may attach by default: any unrestricted key of the account, or only the key that created the session? | Any unrestricted key (§8.8.5), with a server option `AttachPolicy same-key`. A stolen key then also yields live terminals, which is why this is listed. |
| Q15 | Are the liveness constants right (1.5 s race floor, 3 × RTO, 8 s server detach, 15 s idle ping)? | Measure on real mobile and satellite links before freezing; they are local timers, so changing them later breaks nothing. |
| Q16 | Should the session list show the last source address or a client-chosen label? | No address in v1 (§8.8.3). A label set by the creating client would help the UI and reveals little; add it if the client design wants it. |
| Q17 | Should `until-key` put a time limit on an account that never registers a key (for example password login closes 30 days after the first password login)? | Not in v1: it needs per-account state and can lock out rarely used accounts. Administrators who want enforcement use `never` and hand out keys. |
| Q18 | Is the `bssh-new:` comment tag the right way to hold "registered but not yet proven" (it edits one word of `authorized_keys` in place at first key login)? | Yes for v1: it needs no server database and survives restarts. The alternative, server-side state, is cleaner but adds a store that must be kept in step with a file users also edit by hand. Review this. |
| Q19 | Should a password login be allowed to attach to sessions (§8.8.5), in particular under `PasswordLogin always`? | Yes under `until-key`. Under `always`, recommend `AttachPolicy same-key` (Q14), which then also keeps password logins to sessions created by password logins. |
| Q20 | Which PAM service name, and does a shipped `bssh` PAM file that includes the system's `sshd` stack work on the main distributions and on macOS? Which Windows logon call and logon type? | **Unconfirmed**, needs a test on each platform before the helper is written. |
| Q21 | Should the server tell a user with a correct password that the account has a key and passwords are closed? | No. It would confirm the password to a guesser. The client explains the possibility after any password failure on a bssh server. |
| Q22 | Should an unrestricted key be allowed to enrol a first second factor without an administrator's ticket (auth.md §A7.3)? | No in v1. It is convenient on a personal server, but an account that began with a password can then be taken through the chain password, own key, own code. |
| Q23 | Should `MfaMaxAge` have a default, so that a session kept alive by resumes must pass the second factor again after some days (auth.md §A13)? | Off in v1; suggest 7 days in the documentation for servers with `Mfa required`. |
| Q24 | Is a FIDO key's user-verification flag, without attestation, enough to count as two factors (auth.md §A11.3)? | Yes by default, with `MfaSkVerified no` for administrators who must be able to prove it. |
| Q25 | Passkeys: is anything beyond hardware keys and (later) Windows Hello realistic for a terminal program (auth.md §A12)? | Not today. Do not announce synced passkeys. Re-check when a platform offers them to native programs. |
| Q26 | A code prompt shows that an account name has a second-factor setting (auth.md §A9.1). Hide it by asking every name? | Only where `Mfa` is set server-wide; per-user settings accept the small leak. Asking everyone would make users without a second factor type something meaningless. |
| Q27 | Local attach identifies the login by the controlling terminal (§8.8.8 check 3). Should it use a login identity that survives terminal multiplexers (the Linux audit session id), and what is the equivalent on macOS? | Controlling terminal in v1: it works on every Unix. Test the audit session id as an addition on Linux. |
| Q28 | Should a key whose line is `command="bssh attach"` be allowed to attach sessions of other keys? The owner wrote that line on purpose, for a phone key that can do nothing else. | Not in v1: it would be the first exception to "a restricted key never reaches a session of a less restricted key". If wanted, make it an explicit option name, not an inference from the command string. |
| Q29 | Should a local attach be able to **share** a session with the client already attached (both see and type, as in tmux) instead of taking it over? | Not in v1. It needs two receivers with different window sizes and a rule for who may type. Takeover reuses §8.8.4 unchanged. |
| Q30 | Does `bssh attach` work on Windows as designed (logon session per login, pipe client identity)? | **Unconfirmed.** Ship it on Linux and macOS first if the tests are not clean. |
