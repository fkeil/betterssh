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
| Bytes written into the TCP stream by an outsider never end a session | Every check before and at the tag ends only the connection (§4.1) |
| A user with a session can come back during a connection flood | Reserved room for resumes with a valid binder (§11.3) |
| Bounded server cost before authentication | Fixed buffers, deadlines, connection limits (§11) |
| Password guessing is slow, and cannot lock the real user out | Limits per connection, source and account name, fixed delay (auth.md §A5) |
| The server does not reveal which accounts exist, which have a key, or which may use a password | One method list for everyone, one failure answer, a time floor (auth.md §A2, auth.md §A3, auth.md §A5) |
| A password's length is not visible on the wire | Fixed-size password frames (auth.md §A3) |
| The process that parses network input cannot check passwords or read keys by itself | Separate privileged helper (auth.md §A4) |
| A second factor, where the server asks for one, cannot be set up or bypassed by someone who holds only the first | Enrolment ticket, one answer after a password, single-use codes (auth.md §A7 to §A9) |

### 2.3 Not protected

- **Frame lengths and timing.** The native header is in clear, so an observer sees the exact length of
  each frame (for example single keystrokes). SSH with `chacha20-poly1305@openssh.com` hides lengths;
  bssh native v1 does not. See open question Q2. If the user switches compression on, lengths say a little more: §6.6 has what.
- **Denial of service by an on-path attacker.** Anyone who can drop packets can stop a connection. The
  design only ensures this never ends the session: the client can resume.
- **A compromised endpoint.** An attacker who reads client memory gets the live keys and the resume
  secret. An attacker with root on the server gets everything.
- **A compromised net process can weaken the group of a resume.** It reads the `ClientHello` and tells
  the session process which suite and group to use (§8.2). If the client offered both groups it can say
  X25519, and a recording of that connection is then not protected against a later quantum computer by a
  fresh hybrid exchange. `resume_psk` still enters the keys, so this helps only against a session of
  which no earlier handshake was hybrid. It can do the same, and more, in a full handshake, whose secrets
  it holds. Accepted for v1.
- **The server's host key is visible to anyone who connects**, as in SSH.
- **A password is given to the server.** Unlike a signature it is a reusable secret. A server the user
  accepted on first use without checking the fingerprint, or a compromised server, learns the password
  and can use it wherever else it is valid. No protocol can prevent this while the server has to check
  the password against the system's own database. This is the main reason to move to a key.
- **The person's display, from programs with trusted X11** (`-Y`, §6.8). They read every window and every key and can type
  into other windows. Whoever has root on that server, or the person's account there, can do that with their connection. `-X` lets the X server
  at the client keep them apart, as far as its SECURITY extension does.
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
| `auto` (default), host cached as native | Send `ClientHello` immediately, then read the banner. If the banner has no usable `native=` token, close and connect again, this time reading the banner first (next row). |
| `auto`, host not cached | Read the banner first. Token present: native. Absent: SSH-2 **on this connection**. |
| `native` | Native only. No token: fail. |
| `ssh2` | SSH-2 only. |

The cache of native-capable hosts is a speed hint only and is kept outside `known_hosts`. It is not a
security mechanism. An entry is written only after a native handshake **verified** (host key,
`HostVerify`, `ServerFinished`), never from a banner alone. It is removed only after an SSH-2 key
exchange with that host verified.

**No fallback after a native failure.** In `auto` the client chooses SSH-2 for one reason only: the
banner it read has no usable `native=` token. Once a banner with the token was seen in this run, any
failure of the native connection (a failed check, a Close, a timeout, a closed socket) ends the
attempt with an error. The client MUST NOT try SSH-2 by itself afterwards; the user can ask for
`ssh2`. Otherwise an attacker who breaks native handshakes could steer every client to the protocol
the attacker prefers.

**The banner is `V_S`, and every connection is judged by its own.** RFC 4253 §4.2 lets a server send
other lines before its identification string. The client reads such lines (at most 32 lines and 4096
bytes, each at most 255 bytes; more is a failure) up to the first line that starts with `SSH-`. The
token is looked for in **that line only**: the same bytes the SSH-2 engine hashes as `V_S` and the
native transcript takes as the banner. bssh servers send no lines before it.

In `auto` the SSH-2 engine **refuses a `V_S` with a usable `native=` token** and ends the attempt.
So `auto` speaks SSH-2 only on a connection whose own signed `V_S` has no token, and a decision taken
on one connection is never carried to the next. Mode `ssh2`, chosen by the user, is not affected.

Downgrade protection does not depend on the cache:

- **Native to SSH-2.** An attacker removes `native=1` from the banner so the client picks SSH-2. In
  SSH-2 the server's identification string `V_S` is part of the exchange hash that the host key signs
  (RFC 4253 §8). The server hashes the banner it really sent, the client hashes the stripped one, the
  signature check fails. The attacker would need the host key. Stripping the token on one connection
  and passing the next one untouched, or hiding the token behind an extra first line, fails on the
  rule above: the untouched `V_S` has the token, and the client will not speak SSH-2 under it.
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
| `0x01` | ENC | Payload is AEAD-protected. **Descriptive, never controlling**: the receiver knows from its state whether a frame must be encrypted. A frame whose ENC bit differs from the expected value is a header failure (below). ENC is 0 only on `ClientHello`, `ServerHello` and a `Close` sent before handshake keys exist. |
| `0x02` | COMP | The data of this CH_DATA are packed (§6.6). Only from the server, only on Data frames after `AuthSuccess`, and only if the hello messages of the login or attach that this connection carries on agreed on it (§4.7). |
| `0x04` | REPLAY | This Data frame is a retransmission after a resume. The receiver uses it for one thing: a frame it already has is dropped if REPLAY is set and is an error if not (§7.2). |
| `0x08` | ACKREQ | The receiver MUST answer this Data frame with an Ack at once. Used as a liveness probe (§7.3) and when the sender's replay buffer is nearly full. |
| `0xF0` | | Reserved. MUST be 0. Non-zero is a header failure (below). |

The header is authenticated: for encrypted frames it is the AEAD associated data, for the two clear
hello frames it is hashed into the transcript.

**Receiver procedure**, in this order, for every frame:

1. Read exactly 6 bytes.
2. Check PacketType is known and has a row in §11.1 for the connection's current phase.
3. Check Flags: reserved bits zero, ENC as expected, REPLAY and ACKREQ only on Data frames, COMP only on Data
   frames that the client receives after `AuthSuccess`.
4. Check PayloadLength against the limit for this type and state (§11.1). For encrypted frames it MUST
   be at least 16.
5. Only then read the payload into a contiguous region of the preallocated receive buffer.
6. Decrypt and verify in place. If the tag is wrong, overwrite the region with zeros and fail.
7. Only after the tag verified may any payload byte be parsed or acted on.

Step 7 matters with OpenSSL: streaming AEAD decryption returns plaintext before the tag is checked.

**Header failure.** Until the tag verified, nothing in a frame is authenticated, the header included:
anyone who can write into the TCP stream can produce any type, flags or length. So on a connection
that has keys, a failure of **any** of the steps 1 to 6 is one event with one outcome, whichever step
failed:

| Failed check | Outcome |
| --- | --- |
| PacketType unknown, or without a row in §11.1 for this phase | header failure |
| A reserved flag set, COMP where it cannot be, ENC not as expected | header failure |
| PayloadLength over the limit, or below 16 | header failure |
| The stream ends inside a frame | header failure |
| Wrong tag | header failure |

On a header failure the receiver stops reading, sends `Close(BAD_MAC)` where §9 allows a Close, and
closes the **connection**. The **session is kept** and the client resumes. Injected bytes can
therefore not kill a shell, whatever they look like. The Close does not say which check failed.

`PROTOCOL_ERROR`, which ends the session, is raised only for a frame **whose tag verified** (step 7
and later: a message the exact state of §12 does not allow, a malformed body, a wrong `rseq`, a window
overrun), or learned from a verified Close.

On the two clear frames (`ClientHello`, `ServerHello`) a failed check ends that connection attempt. No
session is involved yet.

A peer whose own bug produces bad headers must not reconnect in a tight loop: the reconnect backoff of
§7.3 goes back to its start only after a connection has carried the session for 10 s, and a person who
types shortens it to no less than 2 s.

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
| identities | n × { id 16 bytes, attempt u32 } | `resume_id` and its attempt counter (§8.1) |
| binders | n × 32 bytes | One per identity, see §8.2 |

Extension `0x0002` **pack**: the ways of packing output that the client can undo (§6.6), one byte each. `1`: the one of the appendix, the
only one so far. A client sends it only if its user asked for compression, on every connection, also before the extension of a resume. A server
that packs answers with the same extension and the one byte that it chose. Without the answer nothing is packed; that is what an older server
and one with `Compression no` do. When it accepts a resume it never answers: what the login or the attach agreed on goes on (§6.6). An answer
that was not asked for, that comes with an accepted resume, or that chooses something else, ends the connection attempt. Both hello
messages are in the transcript, so nobody on the way can add the offer or take it away without the handshake failing. That a client asks for
compression can be seen on the wire.

Extension `0x0003` **x11**: one byte, `1`: this side knows the messages of §6.8. Every client that knows them sends it, whether its user wants X11 or
not, so what an observer learns is the version of the client and no wish. A server that knows them answers with the same extension and the same byte, also
if `X11Forwarding` is `no`: the answer says that a question may be asked, not what comes back. When it accepts a resume it never answers, as
above. An answer that was not asked for, that comes with an accepted resume, or that is something else, ends the connection attempt. If a server answers
several extensions, they stand in the order of their numbers, each once.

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
| extensions | u16 total length, ... | Only answers to what the client offered |

**HostKey** (type `0x03`): `blob opaque16`, the host public key in SSH wire format (RFC 4253 §6.6,
RFC 8709, RFC 5656).

**HostVerify** (type `0x04`): `signature opaque16`, an SSH signature blob (`sshstring` algorithm name,
`sshstring` signature) made with the host key over `session_id`:

```
session_id = "bssh-v1" || 0x00 || TH_hk                 # 40 bytes
```

The algorithm name inside the signature blob MUST be the SSH name of the `hostkey_alg` chosen in
`ServerHello` (§4.8), and the key in `HostKey` MUST be of the type that algorithm needs (an RSA key
for `rsa-sha2-512`). Otherwise the handshake fails and no signature check is run.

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
cannot be replayed into SSH-2 or the reverse, whatever the hash values are. The SSH-2 side needs one
more rule: an `sshsig` input with a 4-byte namespace and SHA-256 is exactly 64 bytes (`file` is the
default namespace of `ssh-keygen -Y sign`), the size of a SHA-512 exchange hash. The signer therefore
refuses any input that begins with `"SSHSIG"` (auth.md §A4.1). The same 40 bytes are what
OpenSSH's agent expects for `session-bind@openssh.com` (§5.4): a host key signature over the raw
session id.

### 4.9 known_hosts

The client verifies the host key exactly as OpenSSH does, for both protocols, using the same files
(`~/.ssh/known_hosts`, system file) and format (`sshd(8)`, "SSH_KNOWN_HOSTS FILE FORMAT"):

- plain and hashed host names (`|1|salt|hash`, HMAC-SHA1), `[host]:port` for non-default ports,
  patterns and negation;
- `@revoked` lines are honoured; `@cert-authority` lines cannot be checked in v1 (no certificates) and
  are handled as described below;
- unknown host: ask the user, showing the SHA256 fingerprint (trust on first use), on a closed
  connection (below);
- changed key: fail, no prompt to continue. A host that is recorded only with keys of **another type** also
  counts as changed;
- for a non-default port, `[host]:port` is looked up first. If nothing is recorded there, a matching key
  under the plain host name is accepted, as in OpenSSH, and a different one there means "unknown", not
  "changed". A key revoked under the plain name is refused.

When `known_hosts` already has keys for the host, the client lists only the algorithms of **those** keys
(there can be several) in `hostkey_algs`, so the server presents a key the client can verify.

**Asking about an unknown host.** The client does not hold a connection open while a person decides:
the server allows 20 s until `ClientFinished` (§11.2), and reading a fingerprint takes longer.

1. The client verifies `HostVerify` and `ServerFinished`, so the key it will show is one the peer
   really holds. It sends nothing, closes the connection, and asks.
2. On yes it connects again, lists only that key's algorithm in `hostkey_algs`, and requires the
   **same key, byte for byte**. Another key on the second connection is a changed key: fail.
3. The key is written to `known_hosts` only after the second handshake verified.

With SSH-2 the client does the same: it closes after the key exchange verified and connects again.
The answer holds for this run of the client only until step 3 has written it.

**Hosts under a certificate authority.** If a `@cert-authority` line matches the host and no plain key
line does, the user's own file says that this host is normally vouched for by an authority, and v1
cannot check that. The client still asks, and the question says so: "This host is normally confirmed
by a certificate authority, which this version cannot check. The key below is unverified." Such a key
is **never accepted without a person's answer**: `StrictHostKeyChecking no`, `off` and `accept-new`
and `BatchMode` fail the connection here instead of accepting. A key the person accepted is written
as a plain line.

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
| reason | u8 | 0: refused. 1: too many attempts, try later (auth.md §A5). 2: the password is right but expired and cannot be changed through this server. 3: the password change failed. 4: a second factor must be set up first (auth.md §A7.3). Reasons 2 and 3 are sent only after a correct password and, where the dialog has a code, a correct code (auth.md §A4.2). Reason 4 only after a valid key signature. |

**AuthSuccess** (type `0x04`, server)

| Field | Type | Notes |
| --- | --- | --- |
| max_channels | u16 | Concurrent channels allowed |
| resume_timeout | u32 | Seconds a detached session is kept. 0: resume is off. MUST NOT be more than 604800 (7 days, §8.6): for a client that is a malformed message (PROTOCOL_ERROR). |
| replay_buffer | u32 | Server's replay buffer in bytes (informational) |
| idle_timeout | u16 | Seconds without any frame after which the server gives up the connection (§7.3). MUST NOT be 0: a server does not send it, and for a client it is a malformed message (PROTOCOL_ERROR). |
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
  (limit: 16 frames or 64 KiB of payload, then `Close(PROTOCOL_ERROR)`; the client counts whole frames). On `AuthFailure` or `AuthPrompt` the
  client treats all Data and Session frames sent so far as never sent and restarts `rseq` at 0. TCP
  ordering makes this unambiguous. The same holds after `AuthPassword`. A frame the client sends before
  `AuthSuccess` arrived has a PayloadLength of at most 4096 (§11.1); a larger CH_OPEN waits.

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

The algorithm name inside the signature blob MUST equal `sig_alg` byte for byte, and `sig_alg` MUST be
an algorithm of §5.6 that fits the type of `pubkey` (for an RSA key `rsa-sha2-256` or `rsa-sha2-512`,
never `ssh-rsa`). A mismatch is a failed attempt and no signature check is run. The same holds for
`KeyRegister` (auth.md §A6.3).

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
  `port-forwarding`, `no-X11-forwarding`, `X11-forwarding`, `permitopen=`, `environment=` (only if the server allows it), `expiry-time=`,
  and for FIDO keys `no-touch-required` and `verify-required` (auth.md §A11.2).
- Options accepted with no effect, because the feature does not exist: `no-agent-forwarding`,
  `no-user-rc`, `agent-forwarding`, `user-rc`.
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

The client opens channels, with one exception: X11 connections, which the server opens and only for a client that asked for
them in this session (§6.8). There is no remote forwarding and no agent forwarding.

Whoever opens a channel picks its id. Ids increase and are never reused within a session. Both sides use the same id. The
highest bit says who opened it: the client's ids go from 1 to `0x7FFFFFFE`, so that there is always a `next_channel` (§8.8.4) above
them, the server's from `0x80000001` to `0xFFFFFFFE`. A CH_OPEN with another id is a protocol error.

### 6.2 Channel messages

| msg | Name | Sender | Body |
| --- | --- | --- | --- |
| `0x01` | CH_OPEN | client; server for X11 (§6.8) | See §6.3 |
| `0x02` | CH_OPEN_OK | the side that did not open the channel | `window u32` |
| `0x03` | CH_OPEN_FAIL | the side that did not open the channel | `reason u16`, `text opaque8` |
| `0x04` | CH_DATA | both | `stream u8` (0: stdin/stdout or the TCP stream, 1: stderr), then the data bytes (1 to 32768) |
| `0x05` | CH_WINDOW | both | `add u32` |
| `0x06` | CH_EOF | both | empty. No more CH_DATA from this side. |
| `0x07` | CH_CLOSE | both | empty |
| `0x08` | CH_RESIZE | client | `cols u16`, `rows u16`, `xpixel u16`, `ypixel u16` |
| `0x09` | CH_SIGNAL | client | `name opaque8` |
| `0x0A` | CH_EXIT | server | `kind u8` (0: exited, 1: killed by signal), `status u32`, `signal opaque8`, `core u8`, `text opaque8` |
| `0x0B` | CH_GAP | server | `lost u64`: bytes of output that were dropped here (§8.6) |
| `0x0C` | CH_X11 | server | `status u8`: the answer to a wish for X11 (§6.8) |

`CH_OPEN_FAIL` reasons (as RFC 4254 §5.1): 1 prohibited, 2 connect failed, 3 unknown kind, 4 resource
shortage.

What a message for a channel means depends on the channel's state at the receiver:

| State at the receiver | Message | Result |
| --- | --- | --- |
| Unknown id: never opened, refused with CH_OPEN_FAIL, or closed by both sides | any | protocol error |
| The receiver has sent CH_CLOSE and waits for the peer's | CH_CLOSE | the channel is gone |
| | **anything else, of any type** | ignored without any effect: it crossed the CH_CLOSE on the wire |
| Open | as specified in this section | |

Three rules keep this free of races:

- After sending CH_CLOSE a side sends **nothing more** for that channel.
- The client sends **nothing** for a channel between its CH_OPEN and the server's CH_OPEN_OK, not
  even CH_CLOSE. It has no window before that (§6.4), and after a CH_OPEN_FAIL the id is unknown to
  the server, so a message sent early would be a protocol error and end the session. A client that
  no longer wants the channel waits for the answer and closes it then. The same holds for the server and an X11 channel.
- The receiver answers every CH_OPEN with exactly one CH_OPEN_OK or CH_OPEN_FAIL. The answers may come in
  another order than the requests, because the id says which one is meant: a forwarded connection to a
  host that does not answer may take minutes, and must not keep a new terminal waiting.

The server's own messages are covered by the same table: a CH_GAP, CH_EXIT or history data that
reaches a client which already sent CH_CLOSE is ignored.

### 6.3 CH_OPEN

One message carries everything that SSH spreads over `channel open`, `pty-req`, `env` and
`shell`/`exec`/`subsystem`.

| Field | Type | Notes |
| --- | --- | --- |
| kind | u8 | 1: session, 2: direct TCP, 3: X11, from the server only (§6.8) |
| window | u32 | Bytes that the sender of this message will accept |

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
| x11 | the rest, or nothing | A wish for X11 (§6.8). Only if the server answered extension `x11` (§4.7) at the login or attach: an older one takes it for a protocol error. |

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
- Each side sends CH_CLOSE exactly once per channel. The channel is gone when both have sent it. One
  exception: after an attach the server sends it again to the new client (§8.8.4 step 6).
- A pty channel whose process ended while no client was there to answer the CH_CLOSE stays in the
  session, with its history ring and exit status, until a client answers or the session ends.
- CH_EOF from the client closes the process's stdin (or shuts down the write side of a forwarded TCP
  connection).
- CH_RESIZE applies to a pty channel: `TIOCSWINSZ` on Unix, `ResizePseudoConsole` on Windows.
- CH_SIGNAL names are those of RFC 4254 §6.9 without the `SIG` prefix (`INT`, `TERM`, `HUP`, `KILL`,
  `QUIT`, `USR1`, ...). On Windows: `INT` sends `CTRL_C_EVENT`, `TERM`, `KILL` and `HUP` terminate the
  process tree, others are ignored.
- CH_EXIT `status` is the exit code (`WEXITSTATUS`, or `GetExitCodeProcess` on Windows).
- A session does **not** end when its last channel closes while a client is attached (a client that
  only forwards ports has no channel between two connections). The client ends the session with
  `Close(NORMAL)`. A detached session with no channel left ends at once (a channel is left until
  both sides have sent CH_CLOSE).

### 6.6 Packed output

**Off unless the user asks for it.** The server can compress what programs write, terminals and commands, on the way to the client. The length
of compressed data says something about the data, and lengths are what an observer sees (§2.3). So this is a trade: less traffic for a little more
that somebody on the line can learn. Somebody has to want that, and for most connections there is nothing to gain: a network that is not slow
and not paid by volume. `bssh -C`, `Compression yes` in ssh_config or a line in `hosts.toml` switch it on (cli.md 3.1), and `Compression no` in the
server's settings forbids it for everybody.

What is **never** packed: anything before the login is through, anything from the client (what is typed), sftp and other subsystems, forwarded
connections, X11 connections (§6.8), and everything on a local attach (§8.8.8).

**The danger.** Usual compression replaces what it has seen before by a short reference. Somebody who sees the lengths **and** can get text of
their own onto the same screen as a secret (a line in a log, a message in a chat, the name of a file) can then guess: text that repeats a part of the
secret makes the output shorter. One character after the other, this finds the whole secret, as CRIME and BREACH did in TLS and "Crossing the Streams"
(arXiv 2609.07709, 2026) did in SSH, between the channels of one connection. OpenSSH 10.6 therefore makes no such references any more
(CVE-2026-106582); its notes say that compression is less effective now and recommend that applications compress by themselves. The notes of 10.7
announce that support for it will be removed step by step, beginning with the server's default. Two usual remedies do
not help: a history that begins anew with each piece, because the secret and the guess are in the same picture, and lengths that go
up in steps, because the attacker can add noise to find where a step ends. `bench/guess.py` does the attack. Size is of the pictures that it draws,
found is how many characters of a secret it gets right one by one; by chance it is 3 %:

| | Size | Found, rest of the screen quiet | Found, clock and table moving |
| --- | --- | --- | --- |
| Not compressed | 100 % | 3 % | 3 % |
| Deflate, one history for the stream | 14 % | 68 % | 96 % |
| Deflate, each piece alone | 31 % | 71 % | 88 % |
| Deflate without references, only short codes for frequent letters (`ssh -C` since OpenSSH 10.6) | 56 % | 3 % | 3 % |
| One history, lengths in steps of 64 | 16 % | 52 % | 73 % |
| Each piece alone, steps of 64 | 33 % | 32 % | 47 % |
| The format below, but with references to text too | 19 % | 36 % | 60 % |
| **The format below** | 54 % | 3 % | 3 % |

The line about `ssh -C` has a weakness of its own that this attack does not ask for: its codes are made from the letters of each piece, so the length says something about
which letters are there. The tables of the format below never change.

**What bssh does instead.** The packing knows terminals. It makes references only to what is **no text**: control characters, whole escape sequences, runs
of two and more blanks, and the characters for lines and boxes (U+2500 to U+25BF). An escape sequence counts only if it is one that programs send to
terminals, stands whole in the piece and has at most 48 bytes, and a reference covers all of it or nothing: otherwise text behind an ESC that somebody else wrote
would be compared character by character. What stands in a window title or in another string for the terminal (OSC, DCS) is text. The appendix has the
exact rule. Every byte of text is written by itself, with a number of bits that a
fixed table gives it, and all of `a-z0-9` have the same number, as have all of `A-Z`. So the length does not depend on whether a text on the
screen is the same as another. The price is that text itself gets only a little more than a quarter smaller. With recordings of real programs in a terminal of 120x40,
in percent of the bytes that they wrote:

| | `htop` | `top` | `less` | `nano` | shell | `ls -lR` | long text | `git log --stat` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Deflate, one history of 32 KiB | 18 | 6 | 35 | 27 | 40 | 14 | 35 | 24 |
| Deflate, each piece alone | 35 | 21 | 54 | 39 | 54 | 18 | 39 | 39 |
| Deflate without references, as `ssh -C` now | 62 | 49 | 65 | 67 | 73 | 61 | 61 | 63 |
| **bssh** | 50 | 35 | 72 | 54 | 70 | 70 | 72 | 66 |

**What an observer can learn more than without it**, if it is on:

- That the user asked for it, and which frames are packed. Both are in clear.
- About the text of a piece, one number: the sum of the lengths that the table gives to its bytes. For a password, a hash or a token of small letters
  and digits, that is only its length, which could be seen before. With capitals or signs it says about how many of them there are, and inside one piece not
  which and not where: for a random base64 token of 40 characters about 3.7 bits.
- **Where long output is cut.** Without a terminal, and mostly on one too, long output is cut every 32768 bytes. A cut through a token gives a sum for each of its
  two sides. Who can see the same token again and again and decides how much is written in front of it can move the cut through it, and learns
  a sum for each place. All of them together are the length of every single character: for that base64 token 39 bits of its 240. The characters
  themselves are still not found, only their kinds, and small letters and digits still say nothing.
- **How long a field is that is filled up with blanks.** A table with columns of a fixed width hides how long a name or a token in it is, since each row has the same
  number of bytes. Compressed, the blanks cost almost nothing, and the row's length follows the content: a row of 93 bytes became 47 to 58 for
  contents of 6 to 24 characters.
- **A short number directly behind somebody else's raw `ESC [`.** If a letter follows it (any byte from `0x40` to `0x7E`), the three together are an escape
  sequence like any other, and one can see whether the same one was there before: the whole number with its letter, not one digit after the other. The
  same goes for a single `7`, `8`, `=`, `>`, `M` or `\` directly behind a raw `ESC`. Besides, digits behind `ESC [` have 4 to 6 bits each, sequence or not, so
  that their sum says a little about them.
- About what is no text, everything that usual compression tells: whether colours, columns and blanks repeat those of the 4 KiB before. So a picture that
  looks like the one before can be told from one with another layout, better than by its plain length. A secret that is drawn as blanks, colours
  or blocks (a QR code) is not protected.
- **Binary data** that a program writes (`cat` of a file that is no text, a command whose output is a file) are not protected: whatever in them has the
  bytes of control characters, sequences or runs of blanks is compared.
- Other alphabets than Latin mostly go as they are, because their bytes have long codes, and one learns nothing new about them.

**Messages.** A CH_DATA with the flag COMP has, after `channel` and `stream`:

| Field | Type | Notes |
| --- | --- | --- |
| size | u16 | Length of the data, 1 to 32768 |
| bits | rest | See the appendix |

- A piece of fewer than 32 bytes (an echo, a prompt), and one that would not get shorter, goes as a usual CH_DATA. It becomes part of the history too.
- The **history** is the last 4096 bytes of output on this channel, stdout and stderr as they come. There is one for each channel,
  never one for two channels or two sessions.
- Windows (§6.4) and `history` (§8.8.4) count the data as they are after unpacking.
- **Resume.** The history goes on. The replay buffer has the packed messages, and a retransmission is the same message again under a new key. It
  must not be packed anew: the client may have it already and drops it by its `rseq`, and what comes next refers to one history only. Both sides have
  the same one because both have handled the same messages in the same order. Whether there is packing
  is not asked again at a resume: it is part of the session until an attach. The client offers it again nevertheless, because a declined resume
  (§8.4) goes on as a full handshake.
- **Attach.** All histories begin empty, as the reliable stream does (§8.8.4 step 3). Whether output is packed is what the
  hello messages of the attaching connection say. The server's own history ring (§8.8.6) has plain output and is packed on its way.
- **Rekeying** changes nothing.

**A client trusts nothing in it.** It has one buffer of 36 KiB for each channel of a program that it opened or was given, made when the first output
comes and never larger. `size` is checked before anything else; so one frame makes at most 32768 bytes, however short it is. A reference that goes back
further than there is history or 4096, data that end too early or are more than `size` says, remaining bits that are not zero, a `size` of 0 or above
32768, a message that is no CH_DATA, another channel, a flag that was not agreed on: PROTOCOL_ERROR, and the session ends.

**The server's memory** is 88 KiB for each channel that packs, made with the first output, for at most 8 channels of a session (704 KiB); what further
channels say goes as it is. It is wiped when the channel ends, at a detach and at an attach. The packing runs in the session process, as the
account, after the login; the process that talks to strangers has only the few lines that read the offer.

**Fast networks.** The server stops packing while the client acknowledges more than 800 000 bytes in 100 ms (64 Mbit/s), and starts again below that.
So a flood on a fast network is as fast as without. On a slow one it is faster: 20 MB of coloured text over 4 MB/s took 3.3 s instead of 5.1 s.

**Gathering.** Programs write a picture in several pieces, and each would become a frame. While packing, the server sends the first
piece at once, and if it has 64 bytes or more, it reads this terminal again only 3 ms later. An echo never waits.

### 6.7 SFTP and scp

SFTP is the subsystem `sftp`, protocol version 3 (`draft-ietf-secsh-filexfer-02`), the version
OpenSSH speaks. `bssh scp` uses SFTP, as OpenSSH's `scp` does by default since 9.0. For old `scp`
clients on the SSH-2 side the server MAY also provide the legacy `scp -t`/`-f` command.

### 6.8 X11

Graphical programs on the server show their windows on the client's display. This is the only thing for which a server opens a channel
to the client, so the rules are narrow:

1. The client asks, once for each session channel, in the CH_OPEN of that channel. Without that wish nothing of this section exists.
2. The server answers it with CH_X11. Until that has come with status 0, a CH_OPEN from the server is a protocol error.
3. Every CH_OPEN from the server names the session channel that it belongs to, and that must be one with status 0.
4. No more than 32 X11 connections are open at a time in a session. They do not count among the 64 channels of §11.3. A server that has 32 closes a further program's connection
   itself; a CH_OPEN that would be the 33rd is a protocol error.
5. Nothing of it exists before the login is through, on a connection without a session, or on a local attach (§8.8.8), where the client asks for nothing.

**The wish**, at the end of a CH_OPEN of kind 1:

| Field | Type | Notes |
| --- | --- | --- |
| screen | u16 | The number behind the dot in the client's `DISPLAY`, 0 if there is none; at most 400 |
| cookie | 16 bytes | A random number that the client has made for this channel: the **false cookie** |

**CH_X11**, `status u8`, on the same channel, directly behind the CH_OPEN_OK. The server sends it exactly if there was a wish. The program starts either way:

| status | Meaning |
| --- | --- |
| 0 | X11 is on for this channel. |
| 1 | `X11Forwarding yes` is missing in the server's settings. |
| 2 | The key's line in `authorized_keys` does not allow it (`restrict`, `no-X11-forwarding`). |
| 3 | The program `xauth` is missing (`XAuthLocation`). |
| 4 | No display number is free, or 8 channels of this session have X11 already. |

The client makes the sentence for the person itself. A status that it does not know counts as a refusal without a reason.

A second CH_X11 may come later on a channel with status 0, once, and only with **status 5**: somebody without the cookie was at a display of this session and was turned away. The server sends it once in a
session, and the client tells the person. Every other CH_X11 is a protocol error.

**What the server does**, all of it as the user, after the login: it listens on 127.0.0.1 and ::1, on port 6000 + N for the first N from `X11DisplayOffset` up where
both are free. The program gets `DISPLAY=localhost:N.S`, and before it starts, `xauth` writes the false cookie into the user's file, as `sshd` does it. With
`command=` the forced command gets all this in place of the requested one.

**Who comes in there** has to show the false cookie first. Every account of the server can connect to 127.0.0.1, and would otherwise only have to hold 32 silent connections to keep the session's own programs out.
The server reads the first message, up to 48 bytes, by the rules under *The cookie* below, and closes the connection as soon as it cannot be right any more, and after 10 s. At most 64 wait like this in a session;
when one more comes, the one that has waited longest is closed. The client hears of all of them only by status 5. When the cookie is right, the server sends:

CH_OPEN, kind 3:

| Field | Type | Notes |
| --- | --- | --- |
| kind, window | u8, u32 | §6.3 |
| session | u32 | The session channel that it belongs to |

What the server has read comes first in the data of the channel. The client answers with CH_OPEN_OK, or with CH_OPEN_FAIL reason 1 if it does not want this one, as after the time of an untrusted display. After that both sides send CH_DATA, stream 0,
CH_EOF and CH_CLOSE as for a direct TCP channel.

**The cookie.** The real cookie of the client's display never leaves the client's computer. An X11 connection begins with a message of at most 12 bytes and two
fields that are filled up to a multiple of 4: name and data of the authorisation. The client holds the first bytes back until that message is whole, and checks:

- The first byte is `0x42` (numbers with the highest byte first) or `0x6C` (lowest first).
- The name's length is exactly that of `MIT-MAGIC-COOKIE-1`, the data's exactly 16. This is checked as soon as the first 12 bytes are there, so never more than 48 bytes are held.
- The name is that, and the data are the false cookie of the channel that `session` names. The data are compared in constant time.

The client checks this for every server, also for one that says that it has done so. Only then does it connect to the display, and sends the same message with the real cookie in it; of what the program said, only the version of X11 goes along. Without a real one (a display that needs none) both fields are
empty; the false one never goes to the display. Anything else: CH_CLOSE, nothing reaches the display, and the person is told once. The same after 20 s without the whole message.
At an ordinary SSH server, which does not look at the cookie, 256 may wait there beside the 32 programs, and when another one comes, the one that has waited longest goes: fewer would let strangers who come
fast push out programs whose first bytes are still on their way. Connections that wait there do not count as programs that are connected, and nobody waits for them at the end.
This is what keeps other accounts of the server out, because everybody there can connect to 127.0.0.1.

**Untrusted and trusted.** The server does not learn which it is. For `-X` the client asks its X server for an untrusted cookie (`xauth generate ... untrusted`), and
if it gets none, X11 stays **off** with a sentence that says so; it never goes on with the trusted one. An untrusted cookie has an end: after `ForwardX11Timeout` the client
refuses new connections. The X server gets `timeout 60`: a minute after the last connection with this cookie has ended it forgets the cookie. The client's own connection (below) keeps it for as long as the session has X11.

A cookie that the X server does not know is no refusal everywhere: a display that takes programs of its own user without one (`xhost +si:localuser:NAME`, which desktops set) lets the program in as a **trusted** one,
because it is the client that connects. That happens when the X server has begun anew, or has forgotten the cookie. So the client has the display show what the cookie is worth. Before it asks the server for X11, it makes a connection of its own with
the untrusted cookie and sends `ListHosts` (opcode 110) behind the first message, which the extension SECURITY refuses with `BadAccess` to untrusted programs alone, and which changes nothing. Any other answer: X11 stays off.
The client keeps this connection. While the X server has it, it does not forget the cookie. But over TCP the client may never hear that the other end is gone. So for each program it first connects to the display, then sends `ListHosts` again on its own connection,
and only when the same refusal has come, with the number of this request, it sends the first message. If the connection is not there any more, or the refusal has not come after 3 s, it closes the new one, and X11 is off for this session. For `-Y` it takes the cookie of the user's own programs (§2.3).

**The shell goes first.** A window that draws must not make typing slow. Four rules, for both directions:

- The window of an X11 channel is 64 KiB.
- A side takes data for X11 channels only after those for all other channels.
- It takes them only while less than 128 KiB of X11 data altogether are not acknowledged (§7.2), so that never more than this stands before a key's echo.
- They are never packed (§6.6).

**Resume** keeps the X11 connections: they are channels like the others, nothing is lost or doubled, and while the connection is away the programs wait.

**What ends them.** A detach and an attach (§8.8.2, §8.8.4) close every X11 connection; a program that is still in the terminal then loses its display and mostly ends. The client SHOULD tell the person
before. `DISPLAY` in a shell that goes on after that leads nowhere, also after a new attach: its environment cannot be changed from outside, and the display
of the next client is another one, with another cookie. So the server closes every new connection there at once. It **keeps the port**
as long as the shell's channel is there: otherwise another account could take it and get to see whatever the shell's programs would show. Who wants X11 again opens a new session.
When the program of a session channel ends, its port closes. Connections that are open then stay until their programs end (a program in the background), and so does the client.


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
- The sender keeps every Data frame (as plaintext, packed if it was sent packed, §6.6) in its replay buffer until it is acknowledged.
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

A ping MUST be answered with a pong before any other new frame, except a Rekey and a Close. This also holds for
a message that answers another frame of the same read.

**When the send buffer is full.** A peer that does not read must cost neither memory nor the session. A
frame of the connection itself that finds no room is **owed**: it is not an error, it is not queued, and
it goes out once the socket took something, before any new Data frame. What is owed has a fixed size:

- **Ack:** one, with the `recv_next` of the moment it is sent. It is cumulative, so nothing is missed.
- **Pong:** one, for the newest ping. The peer has at most one probe outstanding, so nobody waits for the
  answer to an older one.
- **Rekey** (§10): one, asking for the other direction if any of those it stands for did.
- `SessionOpened` (§8.8.1), before any Data frame of the session.
- **The own ping.** The time of its rule below ("no frame received since it was sent") starts when it was
  due, not when it found room: a peer that neither reads nor sends is as dead as one that is silent.
  Its round-trip sample starts when it goes out.

While something is owed there is nothing to do until the socket takes bytes, so it MUST NOT count as a
timer that is due. Output that never drains ends the connection by the rules below, never the session.

A **probe** is a frame the peer must answer at once: a KeepAlive ping (answered by the pong with the
same token) or a Data frame with ACKREQ (answered by an Ack that covers it). A side has at most one
probe outstanding, except that ACKREQ may also be set because the replay buffer is nearly full.

**Round-trip time.** Every answered probe gives one sample (send time to answer time). `SRTT` and
`RTTVAR` are kept as in RFC 6298 §2, and `RTO = SRTT + 4 × RTTVAR`, limited to 100 ms .. 5 s (the
1-second minimum of RFC 6298 is not applied; this value never causes a retransmission). The first
sample is the time from `ClientHello` to `ServerHello` on the client and from `ServerFinished` to
`ClientFinished` on the server. Delayed Acks are never used as samples. One rule is not from the RFC: a sample
below half of `SRTT` starts anew, as if it were the first. The RFC would count it as a deviation, and `RTO`
would *rise* with every quick answer after a slow one. The first sample often is a slow one, because it has
the work of both sides for a new connection in it.

**Client**

| Event | Action |
| --- | --- |
| It sends a Data frame and has no probe outstanding | Set ACKREQ on that frame. |
| No frame received for `idle_ping` (default 15 s, allowed 5 s to 60 s, but never more than half of the server's `idle_timeout`, so that there is time for a second one) | Send a ping. |
| The OS reports a network change or wake from sleep, or a timer fired more than 5 s late | Send a ping at once (§7.4). |
| A probe is outstanding and **no frame at all** was received for `T_race = max(F, min(3 × RTO, 5 s))` since it was sent. `F` starts at 1.5 s. | Start a racing resume (§7.4). |
| No frame received for 45 s | Drop the connection and reconnect. |
| Connection failed or dropped | Resume with backoff 0.5 s, doubling to 30 s, ±25 % jitter (§8). The backoff returns to 0.5 s only after a connection has carried the session for 10 s (§4.1). |
| Somebody presses a key while the client waits for that | The next attempt is made at once, but not before 2 s after the last one began. |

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
- **Nobody waits longer than 5 s for the first race.** Without that limit a login that took 1.4 s (a busy
  computer, a radio that had to wake up) made the client wait 12 to 14 s on a dead link, although the answers
  after it came within 0.1 s. A race that was not needed costs a few KB, and `F` doubles after it, so a line
  that really needs longer soon gets the time.
- **A pause of the program is not silence.** A program that did not run for some seconds (a busy computer, a
  stopped process) finds the time passed and the answer unread in its socket. It MUST read what has arrived
  before it takes the time for the peer's silence, or it starts a race that nobody needs and doubles `F`.
- **The 500 ms Ack delay never matters**, because a probe is answered at once. A lone keystroke without
  echo (a password prompt) still gets its Ack within one round trip.
- **A slow link is not a dead link.** The timers ask for *any* frame, not for the answer to the probe.
  While a bulk transfer flows, the receiver sends an Ack every 64 KiB or 500 ms, so frames keep
  arriving even if the probe itself waits behind megabytes in a send buffer. Only real silence starts
  a race or a detach.
- **A person does not wait for a backoff.** On a link that drops every few seconds the backoff reaches 30 s,
  and somebody who looks at the notice would wait that long although the network is back. So a key press
  (of a person at a terminal, never input from a file or a pipe) brings the next attempt forward. It counts
  as any other attempt: the backoff doubles after it and is not reset, there is still only one at a time,
  and `F` of a race stays as it is. Held-down keys give one attempt in 2 s, so at most 5 connections of a
  client whose resets do not reach the server wait there for the 10 s of §11.2, below the 8 per source
  of §11.3. What an observer learns is that somebody types, which each key press on a working connection
  tells as well.
- **Idle costs little.** With nothing to send there are no ACKREQ probes. The only traffic is the
  client's idle ping: one small frame each way per `idle_ping`. The server pings only if the client
  failed to. A client on battery MAY raise `idle_ping` to 60 s; the price is slower detection of a
  dead link while nothing is typed, and NAT bindings shorter than that would break (the client then
  resumes).
- **The server detaches early** (8 s instead of 90 s) when it has output and hears nothing, so a pty
  program is not left blocked on a dead TCP connection for long (§8.6). A wrong guess costs the client
  one resume.

**A connection carried inside another one.** A bssh connection may run inside a direct-TCP channel of
another bssh connection (a jump host, cli.md §6). The wire protocol is the same. Its bytes are
ordinary channel data of the outer connection, delivered once and in order across outer resumes
(§7.2, Q11), so the inner connection never sees a gap. Rules for the **inner client**:

- While the outer connection is reconnecting, has a race in progress, or is **stalled** (a probe of
  its own unanswered for more than its `RTO` with no frame received since), the inner client stops all
  timers of this section and of §7.4 and opens nothing. When the outer connection carries the session
  again, the timers start afresh and the inner client sends a ping at once.
- A round-trip sample that spans such a pause is discarded.
- The inner **server** knows nothing of this and keeps its own timers. After an outage longer than
  those (8 s with output pending, otherwise `idle_timeout`) it has detached the inner session and
  closed its end, which closes the carrying channel. The inner client learns this when the outer
  connection is back and resumes through a **new** channel. This is the normal course, not an error.
- An inner race (§7.4) also uses a new channel of the outer connection. Because of the first rule it
  starts only while the outer connection answers, however long the outer one's own patience (`F` up
  to 30 s) has become.

Each side runs its timers locally; apart from `idle_timeout` nothing is negotiated. KeepAlive is used
only after authentication. Before that, the deadlines of §11.2 apply. `TCP_NODELAY` is set on all
native connections.

### 7.4 Racing resume

Because a verified resume replaces the old connection safely (§8.3), the client does not have to wait
until the old connection is certainly dead. There is a race only where there is something to resume: a
CH_OPEN or `SessionAttach` was sent (§8.8.1), `resume_timeout` is not 0, no race was declined (step 5) and
no `SessionDetach` went out. Otherwise a silent peer is given the 45 s of §7.3. When the `T_race` rule of
§7.3 fires:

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
4. If the new connection cannot be set up, or another host key answers on it (§8.4), the client retries
   with the reconnect backoff of §7.3. The old connection stays until its 45 s limit.
5. **Resume declined on the new connection** (§8.4). The client closes the new connection without
   logging in and starts no further race for this session. It MUST NOT treat the session as lost
   while the old connection is open: the session is still attached there and goes on for as long as
   frames verify on it. Only when the old connection ends by the rules of §7.3 does the client tell
   the user that the session can no longer be resumed (§8.4).
   **In SELECT** (a CH_OPEN or `SessionAttach` was sent and not answered) a decline is not final: the server may
   have declined only because that frame is still on its way, and the session begins afterwards. So the client
   starts no further race while it waits, but if the old connection ends it resumes once more, as in §8.8.1, and
   the answer to that counts. When `SessionOpened` or `SessionAttachOk` arrives on the old connection, the earlier
   decline has no meaning any more, and races are allowed again.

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
| The client's `ClientFinished` is lost with the new connection, or arrives late | Covered by the two identities and the rules of §8.3 and §8.5. |

**The server** handles the new connection as any resume and keeps serving the old one until
`ClientFinished` verifies, then supersedes it. A session has at most one resume handshake in progress:
a newer accepted one aborts the older (§8.3). A connection whose resume was accepted does not count
against the pre-auth limits (§11.3).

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

The client holds at most two pairs. From the moment it **sends** `ClientFinished` on a connection it
holds the pair derived from that connection (the new pair) and the pair the server **selected** in that
handshake (`resume_index`); any other pair is wiped. It wipes the selected pair as soon as a frame
under `s_app` of that connection verified. After a full login or an attach it holds only the new pair.
§8.5 explains why these two.

With each pair the client keeps an `attempt` counter. It starts at 1 and is increased for every
`ClientHello` that offers the pair. The server keeps, with the session's current pair, the highest
`attempt` it has accepted; it is 0 for a new pair. A pair whose `attempt` has reached 2^32 - 1 is good
for the handshake it was offered in, and is not offered again.

### 8.2 Resume handshake

```
Client                                                  Server
                                             <-- banner
ClientHello + resume{identities, binders}    -->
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
                 SHA-256("bssh-v1 binder" || 0x00 || header || payload up to the end of the last identity))
  ```

  with `binder_key_k` from `psk = resume_psk_k` (§4.5), and `header` the `ClientHello` frame header as
  sent (its PayloadLength includes the binders). The server checks the binder before any public-key
  operation. A resume attempt with a wrong binder costs the server one hash and one HMAC.
  The binder therefore covers `random`, the key shares and the attempt counters.
- **Accepting an identity.** The server takes the first offered identity that is the **current**
  `resume_id` of a session and whose binder verifies. It then requires that identity's `attempt` to be
  higher than the highest it has accepted for the pair, and records the new value.
- **A repeated or overtaken hello** (binder good, `attempt` not higher) is refused with `Close(BUSY)`
  in clear. Nothing else happens: no handshake in progress is touched, and the session is not
  declined. This is what a replayed `ClientHello` gets. A genuine client that meets it retries with a
  higher `attempt`.
- The state for this is 4 bytes per session. There is no table that could fill up, so no bound at
  which a user could be locked out. An attacker cannot raise the counter: the binder covers it. An
  attacker who holds a genuine hello back and delivers it first makes the genuine client retry once,
  which dropping the packet would do as well.
- Then come the checks of §8.3 that can decline, and only then the key exchange.

**Which server process holds what** (the processes are those of auth.md §A4.1):

| | Net process of the new connection (unprivileged, parses the network) | Helper (root) | Session process (the account; one per session) |
| --- | --- | --- | --- |
| Holds between connections | Nothing of any session | A table from current `resume_id` to session process. Ids are public names. No secret. | `resume_psk`, the highest `attempt`, `auth_hash` (§8.3), the stream state |
| `ClientHello` | Parses it. Passes on, in a fixed layout: the offered ids, attempts and binders, the bytes the binder covers, the client's key share. | Finds the session process by id. Applies §11.3. Takes the source address **from the socket itself**. | **Checks the binder** (constant time) and the `attempt`. Only a hello that it just found good, and that the helper did not decline, can go on to the key exchange, and only once. |
| Checks that decline | | `MfaMaxAge`, changed key options (reads `authorized_keys`) | Wipes its resume credentials when told to (`MfaMaxAge`). Only when no check declined: aborts an older handshake (§8.3). |
| Key exchange | Builds `ServerHello` around the server's key share and passes every transcript byte on | | Makes the server's ephemeral key, computes the shared secret and **runs the key schedule**. Keeps the transcript hash itself, over the bytes it is given. |
| Handshake frames | Gets only the AEAD `key` and `iv` of `c_hs` and `s_hs`, **not** the secrets, so it cannot compute a `Finished` value. Encrypts and decrypts the handshake frames. | | Computes `ServerFinished`. **Verifies `ClientFinished`** (constant time). Takes the peer's `recv_next` from the `ResumeState` bytes it hashed. |
| Takeover | Passes the socket on and exits | Refuses a new `resume_id` that is already in its table (below). Runs the re-checks of §8.3 item 4 and updates its id table. Both are complete **before** the new connection becomes active and before anything is sent on it. | **Decides the takeover** (identity still current), switches the stream, derives `c_app`, `s_app` and the new pair. These never leave it. |

Consequences:

- `resume_psk` exists in one process per session, which runs as the account and holds only that
  session. It is never in a process that parses unauthenticated network input, and never in the root
  helper.
- A net process that an attacker took over through a parsing bug holds, of a resume, two handshake
  AEAD keys of its own connection. It cannot forge the `ClientFinished` that moves a session, it sees
  neither application keys nor `resume_psk`, and its binder questions go through the limits of §11.3.
- The session process parses nothing free-form for this: 16-byte ids, 32-byte binders, a key share of
  exactly the size of its group, and opaque bytes that it only hashes. It reads ids and `attempt`s **from
  the bytes under the binder**, at their fixed distance from the end of the hello, never from separate
  fields: otherwise a net process that lies could push the counter up and lock the owner out.
- What a net process says about a resume is checked as a whole before anything else looks at it: known
  suite and group, a banner and a hello within their limits, one or two identities, a key share of the
  group's size, a hello long enough for its binders. A request that fails this does not exist for the
  helper or the session process; the sender is broken and the connection is closed.
- **The source address never comes from the net process.** `from=` and the limits of §11.3 depend on it,
  and a net process that an attacker took over would lie. The helper reads it from the socket.
- **An id that is taken.** Ids are hashes, so two sessions with the same `resume_id` do not happen by
  chance. A session process that lies could name the id of another session and draw its resumes to
  itself. The helper therefore refuses a new id that its table already has. The resume then fails like
  any dead handshake: the connection is closed without a frame, and the session keeps its old pair and
  its old connection. The client still holds the old pair (§8.5) and tries again.
  The same holds for the first id of a new session and for the id after an attach: an entry of the table is never
  replaced by another session's. A **new** session whose id is taken ends.
- **A verdict names an identity.** The helper compares it with the one it looked the session up by, and closes the
  connection if it is another: a session process that lies could otherwise have the checks of §8.3 made for the wrong one.
- The net process never reads from the socket past the frame it needs, so everything after
  `ClientFinished` is left for the session process.
- Between the helper's update of its id table and the switch of the stream nothing else is handled for
  that session.
- In a **full** handshake the net process does hold that connection's secrets until login, because it
  ends the encryption (auth.md §A4.1). It derives the first pair, hands everything to the session
  process at `AuthSuccess`, wipes its copy and exits. A net process never holds anything of another
  connection. It cannot say how the login went: the helper tells the session process the `AuthSuccess`
  it granted **on its own channel**, and a handover that carries another one is refused.
- At an attach (§8.8.4) the socket, the application keys and the pair of the attaching connection
  move from that login's session process to the process of the target session, **directly**. Both run as
  the account. After its checks the helper makes a socket pair and gives each of them one end; it never
  sees `resume_psk` or the keys.

**Unsure:** this costs four local messages per resume and puts the key exchange of a resume into the
session process. Neither was measured or prototyped (Q32).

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
4. The server does this only after it verified `ClientFinished` and found the identity of this
   handshake still current (below). Until then the previous connection, if still open, stays the
   session's connection and is served normally. At that moment the server:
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
     check fails, `Close(ACCESS_REVOKED)` and the session ends. The source address is the one the helper
     read from the socket (§8.2). No second factor is asked at a resume
     (auth.md §A13).

**Checks that decline.** Two checks are made earlier, when the `ClientHello` arrives and before
`ServerHello`, because their result is a **decline** (§8.4) and not the end of the session. The session
stays as it is (attached on its old connection if that still works, otherwise detached). The client
gives its resume credentials up, so from then on the session is reached by attach (§8.8), where the rules
of §8.8.5 decide who may:

- **`MfaMaxAge`** (auth.md §A13) is set and the session's last full login is longer ago than that, and it has passed a second factor, or it has
  passed none and the account would need one by now. The server wipes the session's resume credentials.
- **Changed key options.** At every full login and at every attach the server records `auth_hash`:
  the SHA-256 of the options field, exactly as written, of the `authorized_keys` line that let the key
  in (for a password login the fixed value of §8.8.5). At a resume the helper looks the key up again
  by the rule of §5.7, with the new source address. If the line that lets the key in now has options
  that hash differently, the resume is declined. A key that no line lets in any more (removed,
  expired, `from=` not matching) is not handled here: it reaches item 4 and gets `ACCESS_REVOKED`.
  The server does **not** wipe the credentials and aborts nothing: which line applies can depend on the
  source address, and at this point the hello may be a genuine one that an attacker held back and
  delivered from elsewhere. Nothing is lost by keeping them, because the check is made at every resume.

Why decline: otherwise a key whose line was tightened, for example to a forced command, would keep its
old and wider session alive through resumes without end. Why not end the session: the line may have
been edited for another reason, and an unrestricted key of the account can still pick the work up.
The changed key gets back in only if §8.8.5 lets it. A key that is now restricted reaches only
sessions whose `grant_hash` equals its present options, and this session's does not.

**One handshake in progress, and only under the current identity.**

- An accepted `ClientHello` (identity current, binder good, `attempt` higher, no check above
  declined) **aborts every older
  resume handshake in progress** for that session. The server closes those connections without a
  Close frame.
- When `ClientFinished` arrives, the server checks, in one step with the switch of item 4, that the
  identity this handshake was accepted under is **still the session's current pair**. If it is not,
  the handshake is dead: the connection is closed and nothing changes.
- A new `resume_id` that the helper's table already has makes the handshake dead in the same way (§8.2).
- Every event that replaces or wipes the session's resume credentials aborts all resume handshakes in
  progress: a completed resume, an attach (§8.8.4), a local attach (§8.8.8), an explicit detach
  (§8.8.2), the decline for `MfaMaxAge`, and the end of the session.

So a `ClientFinished` that arrives late, after the session moved on, can never pull the session onto a
connection the client has given up. §8.5 walks through the case.

Channels, windows and processes are untouched by a resume.

### 8.4 Resume declined

If the server knows none of the identities (expired, wiped, server restarted), no binder verifies, or
a check of §8.3 declines, it sets
`resume_index = 0xFF` and continues with a **full handshake** on the same connection: `HostKey`,
`HostVerify`, `ServerFinished`. The client then knows, authenticated by the host key, that the session
is gone. It tells the user, and may log in again on this connection (a full login: key or agent,
or password, and the second factor if one is set) and start a new shell. The session may in fact still exist, attached elsewhere or
explicitly detached (§8.8). The client MAY then show the session list, but MUST NOT attach to anything
without the user asking for it.

A decline is never an unauthenticated message, so an attacker cannot talk a client out of its session.

**Another host key.** A decline comes with a `HostKey`. A resuming client compares it with the key of the
host its session is on. The same: it goes on, and asks nobody. Another one: this connection has failed,
nothing more. The client sends nothing on it, asks nobody whether the key is all right, keeps its
credentials and retries with backoff until `resume_timeout` has passed, because anybody in between can
answer with a key of their own. It SHOULD tell the user that another host key answers; otherwise a server
that was set up anew looks like a dead network.

In general, **nothing that arrives before `ServerFinished` verified ends a session on the client**: no
Close in clear, no banner, no malformed or missing message, no host key. (After an authenticated decline
in a race the session ends with its old connection, however that is lost: §7.4 step 5.)

A wrong binder for a known identity changes nothing in the session, and neither does a refused repeat
(§8.2). A client that gets a decline on a racing connection keeps its old connection (§7.4 step 5).

### 8.5 Why two identities, and which two

The server replaces its credentials when it verifies `ClientFinished`. The client computes the new
pair when it sends `ClientFinished`, but cannot know whether that frame arrived if the connection
breaks right then. At that moment the server holds one of exactly two pairs: the one it **selected**
in this handshake (`ClientFinished` not handled) or the **new** one (handled). Those are the two the
client keeps (§8.1). It offers the new one first.

It cannot be a third pair. §8.3 allows one handshake in progress per session, and a `ClientFinished`
counts only while its identity is current, so between `ServerHello` and `ClientFinished` of a
handshake nothing but that handshake can change the session's pair without also killing the handshake.

The case that made these rules necessary, replayed. The session's pair is P0.

| # | Event | Server afterwards | Client holds |
| --- | --- | --- | --- |
| 1 | Connection N1: the hello offers P0, the server selects P0. The client sends `ClientFinished`; it is delayed in the network. | P0, N1 in progress | P1 (new), P0 (selected) |
| 2 | N2: the hello offers [P1, P0]. The server does not know P1, selects P0 and **aborts N1**. | P0, N2 in progress | P1, P0 |
| 3 | The client sends `ClientFinished` on N2. The server verifies it; P0 is still current. | P2, N2 carries the session | P2 (new), P0 (selected); P1 wiped |
| 4 | A frame under `s_app` of N2 verifies at the client. | P2 | P2 |
| 5 | N1's delayed `ClientFinished` arrives. | N1 was closed in step 2, nothing happens. Were N1 still open: its identity P0 is not current, closed, nothing changes. | P2 |

Variants:

| Variant | Outcome |
| --- | --- |
| N2's `ClientFinished` is lost as well | The server stays at P0. The client holds P2 and P0. N3 offers [P2, P0]; the server selects P0 and aborts N2. |
| N1's `ClientFinished` is handled before N2's hello | The server moved to P1. N2 offers [P1, P0]; the server selects P1. The client then holds P2 and P1. |
| N1's `ClientFinished` and N2's hello reach the server together | The session process handles one first, and the case is one of the two rows above. In both the server ends on a pair the client holds. |
| An attacker replays N1's hello while N2 is in progress | Its `attempt` is not higher: refused, N2 untouched (§8.2). |
| In step 3 the client wiped P1. Could the server be at P1? | No. That needs N1's `ClientFinished` to be handled, and N1 was aborted when the server selected P0 for N2. |

### 8.6 Detached sessions: limits, expiry, history, overflow

| Limit | Default |
| --- | --- |
| Time a session may stay detached (`resume_timeout`), after a lost connection or an explicit detach | 24 h (0 disables resume and detach; maximum 7 d) (Q13) |
| Detached sessions per user | 8 |
| Detached sessions in total | 256 |
| History ring per pty channel | 256 KiB (0 to 4 MiB; 0 disables it) |
| pty channels per session | 8 |

**Who gives way at a limit.** A limit is applied to the credential that **created** the session (its
key blob, or "password") before it is applied to the account. When one more detached session would
pass a limit:

1. If the creating key has another detached session, the oldest detached session **of that key** ends.
2. Otherwise, if the creating key is unrestricted (§8.8.5) or the session was created with a password,
   the oldest detached session of the account ends.
3. Otherwise (a restricted key with no older session of its own) the session that was about to become
   detached ends.

The total limit never reaches into another account: if the account has no older detached session, the
session that was about to become detached ends. So a restricted key can never end a session another
key created, and no user can end another user's. This changes the earlier rule ("the oldest detached
session is forced out"), under which a forced-command key could push out an administrator's shell.

The same rule decides which detached session gives way when a CH_OPEN would pass a session limit
(§11.3), so clients that died and left sessions behind do not lock their key out for a day. A
detached session whose command has **finished** is not ended early for that reason alone: a user
whose laptop slept wants the result of a long command after the resume.

On expiry, or when a session gives way under this rule, the server ends it: `HUP` to the processes,
ptys closed, forwarded connections closed, buffers and credentials wiped.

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

A client that was away several times can get several gaps on one channel. The order on the channel is
the order of the output: what came before the gap, CH_GAP, what came after it.

A gap can cut an escape sequence. After a CH_GAP the client SHOULD reset its terminal parser state,
and the server SHOULD make the foreground program redraw (signal `WINCH`).

While a connection is attached but silent, the server cannot write and a pty program may block until
the server declares the connection dead (8 s with output pending, §7.3).

The client side is simpler: when its replay buffer is full it stops accepting input.

### 8.7 Attacks on resume

| Attack | Result |
| --- | --- |
| Observer reads `resume_id` from a `ClientHello` | It is a name, not a secret. It changes on every connection, so resumes of one session cannot be linked by a passive observer. |
| Attacker replays an old `ClientHello` with a valid binder | Refused by the attempt counter without touching anything (§8.2). If the attacker holds the genuine hello back and delivers its copy first, the server starts a handshake; the attacker lacks the client's ephemeral private key and `resume_psk` and cannot produce `ClientFinished`, the server changes nothing before that, and the client's next hello aborts that handshake. |
| A `ClientFinished` arrives late, on a connection the client has given up | Its handshake was aborted by the newer one, or its identity is no longer current: nothing changes (§8.3, §8.5). |
| Attacker fills the pre-auth limits so that users cannot resume | Resumes with a valid binder have reserved room and are exempt from penalties and early drop (§11.3). Bounded, not absolute: see there. |
| Attacker takes over the server's net process through a parsing bug | It holds no `resume_psk` and cannot verify or forge a `ClientFinished` (§8.2). |
| A key's options are tightened while its session is detached or reconnecting | The resume is declined and the session becomes attach-only; the key gets in again only under §8.8.5 (§8.3). |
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
- Session frames are not in the replay buffer. So after **every resume** the server's first frame is
  `SessionOpened` again. If the stream was started by an attach and the client's `ResumeState` says
  `recv_next` 0, the `SessionAttachOk` of that attach follows again; the server keeps it until the
  first Ack arrives. A client ignores a repeat it does not need, one per connection. Any other
  `SessionAttachOk` that it did not ask for is a PROTOCOL_ERROR.
- On the connection of the attach itself there is no `SessionOpened`: the client knows the handle, it
  has asked for it.
- A client that loses its connection in SELECT **after sending** a CH_OPEN or a `SessionAttach`,
  answered or not, resumes with the pair of that connection (§8.1). Accepted: the session was created
  or attached, and the repeated frames give it the handle and the rest. Declined: nothing was created
  or attached, or the session was ended or taken since. The client logs in again and tells the user;
  it sends a **command** again only after asking, because it cannot tell which of these it was.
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
| `0x05` | SessionAttachFail | server | | `reason u8`: 1 NOT_FOUND, 2 IN_USE, 3 LIMIT; 4 is not used; 5 LOOP, only for a local attach (§8.8.8), on a network connection a PROTOCOL_ERROR |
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
| next_channel | u32 | Lowest channel id the client may use for new channels. MUST be higher than every id listed below; otherwise the message is malformed (PROTOCOL_ERROR). |
| n | u8 | Number of pty channels, 1 to 8 |
| per channel: channel | u32 | Channel id |
| per channel: window | u32 | Bytes the server will accept from the client on this channel |
| per channel: term | opaque8 | `TERM` the channel was opened with |
| per channel: history | u32 | Number of history bytes the server is about to send on this channel |

#### 8.8.2 Explicit detach

The client stops taking input, sends all Data that is queued, then `SessionDetach`, and wipes its resume
credentials. It does so only in OPEN and not while a racing connection (§7.4) is under way: then it waits
for the connection that carries the session afterwards. If the connection is lost **before** the
`SessionDetach` went out, the client resumes as usual and sends it then. **After** it the client sends
nothing more, no Ack, no pong and no Close, starts no race, and does not reconnect if the connection is
lost; it still shows output that arrives before the Close.

The server, having handled all earlier frames:

1. closes every channel that is not a pty session, as if the client had sent CH_CLOSE (§8.8.4 explains
   why), X11 connections among them, and closes from now on what comes in at the ports of §6.8;
2. wipes the session's resume credentials, so the session can from now on only be reached by attach, and
   aborts a resume handshake in progress (§8.3);
3. if at least one pty channel remains: marks the session detached, starts the expiry timer (§8.6)
   and answers `Close(DETACHED)`; otherwise ends the session and answers `Close(NORMAL)`.

A pty channel remains as long as it is in the session: also one whose program has ended, if the client
has not answered its CH_CLOSE yet. So whoever detaches while the program ends finds the exit status at
the next attach. With `resume_timeout` 0 nothing remains, and the answer is `Close(NORMAL)`. **Only
`Close(DETACHED)` tells the client that something goes on**, and what it tells the user MUST follow the
answer, not the request.

The client SHOULD warn the user before step 1 destroys running transfers or forwards. If the
connection breaks before the answer arrives, the session is either detached or will be once the
server notices the dead connection; in both cases it can be attached later.

This is distinct from `Close(NORMAL)`, which ends the session and its processes.

#### 8.8.3 Listing

`SessionList` returns the sessions of the authenticated account that this login is allowed to attach
(§8.8.5) and that have at least one pty channel. At most 32, newest first. Rate limit: one request per
second per connection. The server does not refuse a request that comes too early, it answers it later;
more than 8 without an answer are a PROTOCOL_ERROR. Meanwhile it answers other Session frames, so the
client tells the answers apart by their type and not by their order.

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

LIMIT is about a session that changes hands while somebody is in it: a forced attach to a detached
session does not count. One attach to a session is handled at a time. A second one that comes before
the first is through gets IN_USE, or LIMIT if it has `force`; NOT_FOUND also if the session does not
react. After any of these answers the client may try again on the same connection, with a new
`SessionAttach`. Between `SessionAttach` and the answer it sends no Data and no other Session frame:
until then it does not know in which session it is. The answer can take 10 s. If the connection ends
without one, §8.8.1 says what to do.

A connection can wait in SELECT for days. So at every `SessionAttach` the server asks again whether the
login behind it still counts, as at a resume (§8.3 items 4 and "Checks that decline"): the key is still in
`authorized_keys`, on a line with the same options, and lets in from this address; the password has not been
changed since, and could still be used for a login (`until-key`: the account has no key that counts by
now; auth.md §A6.4); the account is open. If not, the answer is NOT_FOUND, too, and the connection stays in SELECT.
At most 10 such checks in 10 s for one connection; then the answer is LIMIT.

Otherwise it does all of the following as one step:

1. **Previous client.** A connection that carries the session gets `Close(TAKEN_OVER)` and is dropped.
   Resume handshakes in progress for the session are aborted (§8.3).
2. **Credentials.** The session's resume credentials become those of the attaching connection (§4.5).
   The old ones are wiped, so the previous client process can never resume this session. The
   credential of this authentication (the key, or the fact that it was a password login) becomes the
   session's for later re-checks (§8.3).
3. **Reliable stream.** It starts again: both `rseq` counters are 0, both replay buffers are emptied.
   The new process has no receive state, so nothing of the old stream can continue. Input the previous
   client had sent but the server had not yet received is gone for good and is **never** delivered
   later. Input the server already handled stays handled.
4. **Non-pty channels.** Every channel that is not a pty session (commands without pty, sftp, direct
   TCP, X11) is closed as if the client had sent CH_CLOSE: stdin closed and `HUP` to the process, the TCP
   connection closed. Their byte streams had a consumer in the old process (a file being written, a
   local socket) that the new process cannot take over, and replaying part of a stream to nobody
   would corrupt it.
5. **pty channels** stay, with their processes untouched. Both windows are reset: server to client to
   `window` of the request, client to server to the value in the reply. That value can be smaller than
   it was in CH_OPEN_OK, even 0: input of the previous client that the program has not read yet still
   takes its room, and CH_WINDOW follows when it is read. The terminal size is set to
   the request's.
6. It sends `SessionAttachOk`, then on each pty channel the history as described in §8.8.6, then
   live output. Packing (§6.6) begins with empty histories, if this connection agreed on it. A pty channel on which the server has sent CH_CLOSE that no client answered (its
   program ended while the session was detached, or just before) is still in the session and is
   listed in the reply. The CH_EXIT, CH_EOF and CH_CLOSE that told of its end were in the replay
   buffer that step 3 emptied, so the server sends them **again, after that channel's history**. The
   new client answers CH_CLOSE and the channel is gone. For the rule of §6.2 the server counts as not
   having sent CH_CLOSE until this repeat: a CH_CLOSE from the new client that arrives earlier does
   not suppress it. The server then drops the rest of the history and still sends the three
   messages. All of this is ordinary Data from `rseq` 0, and the history obeys the windows.

The client continues with new channel ids from `next_channel`. The server's own ids (§6.8) go on as well; the new client takes any as the first.

The connection gets from the process of its login to the process of the session through a socket pair
between the two, whose ends the helper hands out once it has allowed the attach. The helper tells the
target process on its own channel which `AuthSuccess` it had granted; the request itself comes with the
connection. The helper never sees `resume_psk` (§8.2).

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
A key whose options were changed keeps a session it is **connected to** under the old grant for as
long as that connection lasts, as existing sessions do in OpenSSH. It cannot carry the session across
a reconnect: the next resume is declined and the session becomes attach-only (§8.3). After that the
rules above decide. The changed key reaches the session again only if it is now unrestricted (the
session keeps its old grant even then) or if its line is put back as it was. Otherwise an
unrestricted key of the account can attach it, the administrator can end it, or it expires.

**Unsure (Q14):** whether "any unrestricted key of the account" is the right default, or attach should
be limited to the creating key unless the server administrator allows more. The first is what users
expect (phone and laptop have different keys), the second exposes less when one key is stolen.

#### 8.8.6 What the user sees after attaching

The new process has no scrollback and no idea of the screen. v1 does **both** cheap things and no
terminal emulation on the server:

1. **Recent output.** On each pty channel the server sends `CH_GAP{lost}` if the channel has produced
   more output than its history ring holds (`lost` = total output minus ring content), then the ring
   content as CH_DATA. `history` in `SessionAttachOk` tells the client how many bytes of CH_DATA this is, without
   `lost`, so it can tell old from live output.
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

**All of it from the client's side:**

| The user wants | The client sends | The server answers | Then |
| --- | --- | --- | --- |
| to leave the session running | Its queued Data, `SessionDetach`, and nothing more | `Close(DETACHED)` | "The session goes on." |
| | | `Close(NORMAL)` | "The session has ended": no terminal was left, or the server keeps none |
| | | no Close, the connection is lost | Unknown. "It should go on"; the list says so for sure |
| to see the sessions | Full login, then `SessionList` | `SessionListReply`, perhaps with 0 entries | Shows them. The login has no session, `Close(NORMAL)` ends it |
| to attach | Full login, then `SessionAttach` | `SessionAttachOk` | On each channel CH_GAP if there is one, `history` bytes of CH_DATA, live output. New channels from `next_channel` |
| | | NOT_FOUND | "There is no such session", also if this key may not have it |
| | | IN_USE | Asks the user whether to take it over, then again with `force` |
| | | LIMIT | Waits a second, then asks the user again |
| | | no answer, the connection is lost | Resumes with the pair of this login (§8.8.1). Accepted: it has the session, and `SessionOpened` and `SessionAttachOk` come now. Declined: logs in again |
| nothing, but someone else attaches | | `Close(TAKEN_OVER)`, or a declined resume | Ends, as above |

#### 8.8.8 Attach from a shell on the server: `bssh attach`

**Purpose.** A user logs in from a phone with any SSH app, to the bssh server's SSH-2 side, and types
`bssh attach` to pick up the session left open on their computer. Nothing changes on the wire: an
SSH-2 connection still cannot list or attach. The command talks to the server over a local socket, and
the server treats the **login the command runs in** as if it were the attaching connection of §8.8.4.
What the user sees is in cli.md section 10.

**Transport**

| | Linux |
| --- | --- |
| Endpoint | Unix stream socket `/run/bssh/attach.sock`, or the path that the setting `LocalAttach` names. Programs of a login find it in the variable `BSSH_ATTACH`. |
| Owner and access | Directory root, mode 0755, writable for nobody else. Socket root, mode 0666. Access is decided per connection, not by file mode. |
| Listener | The **helper** (auth.md §A4.1). It **reads nothing** from the connection. For whoever may go on it starts a process that belongs to the account, and that one speaks. |
| Peer identity | uid and pid of the process that connected, from the kernel (`SO_PEERCRED`; `SO_PEERPIDFD`, where the kernel has it, says that this process is still there) |

The client first checks with `SO_PEERCRED` that the other end belongs to root or to its own uid, and sends nothing before it has the greeting.

| Step | From | Bytes |
| --- | --- | --- |
| 1 | server | A greeting of 41 bytes: `"BSSHLOC1"`, `answer u8`, 32 bytes. Answer 0: go on, and the 32 bytes are a fresh secret. 1 NO_LOGIN, 2 NOT_ALLOWED, 3 BUSY: the 32 bytes are zero and the connection ends. |
| 2 | both | The protocol of this document in the state after a login, with ChaCha20-Poly1305 and the traffic secrets `Label(secret, "c local", "", 32)` and `Label(secret, "s local", "", 32)` (§4.5); the same with `"local id"` takes the place of the transcript hash in the `session_id`. The server's first frame is `AuthSuccess` with `max_channels` 0 and no flags. There is no hello, no host key, no login and no resume. |

The encryption protects nothing here that the kernel does not protect already. It is there so that both sides have one
protocol and not two: the session process gets a connection like any other (§8.8.4), and lists, attaching, windows, history and detaching are those of
§8.8.1 to §8.8.6 without a change.

**Who may.** The same account is necessary and **not sufficient**. The helper decides, from kernel data and from what it knows about its own
logins. Nothing that the peer says counts, nor its environment.

| # | Check | Otherwise | What it stops |
| --- | --- | --- | --- |
| 1 | The peer runs in a **login of this server that is still open**, L: one of its parents is the login process of L, and between the two is at least the session process, which itself does not count. A parent that is younger than its child is none (the number belongs to somebody else by now). | NO_LOGIN | Everything that did not come in through this server: another SSH server, **also one that forwards a connection to this socket for a key that may do nothing else**, a console, cron, services, containers. Connections that a session opens for its own client. |
| 2 | The peer's uid is the account of L. | NO_LOGIN | `su`, `sudo`, programs that change who they are. **Root gets nothing special**: it is an account like the others, and reaches root's sessions from root's logins. |
| 3 | If L has a session of this protocol, somebody is in that session now. L counts then as the login that this client has made, which may be a later one than the one that began the session. | NO_LOGIN | Programs of a session that nobody is in |
| 4 | Neither L, nor the key that began the session, nor that of its client now is restricted (§8.8.5). | NOT_ALLOWED | A restricted key or a forced command gaining a terminal that it was not given |
| 5 | L is not only for enrolment (auth.md §A7.3), and if it has shown a second factor, it is not older than `MfaMaxAge`. | NOT_ALLOWED | |
| 6 | At the attach, for the session that is asked for: the rules of §8.8.5, and **the login's own checks again** as for a login that has waited (§8.8.4): the account is open, the key is still listed with the same options and from the address of L, the password is unchanged and passwords are still allowed, `MfaMaxAge`, and if L has shown no second factor, none is needed by now. | `SessionAttachFail` 1 NOT_FOUND | Logins that have lost their right since |
| 7 | The session is not one that the command runs in, nor one that shows such a session. | `SessionAttachFail` 5 LOOP | Output that is its own input |

What follows from that:

- **No new code is asked.** Whoever is refused for want of one logs in again.
- A login that is **restricted** may do nothing here, not even reach its own sessions. On the wire it can.
- Programs that have left the login are refused, because nobody can say any more where they came from: those that make themselves
  daemons, and the shells inside `tmux` or `screen`. There the user attaches from the login's own shell.
- A session that the command runs in has state 2 in the list ("you are here").

**Not here:** channels and forwards of its own (`CH_OPEN` is refused, and a connection that begins with one is ended), X11 (§6.8), registering or
removing keys (status 3), setting up or changing a second factor (status 4; `MfaStatus` works).

**Takeover** as §8.8.4, steps 1 to 6, with these differences:

- There are no new resume credentials, and the old ones are wiped. When the connection ends without a `Close(NORMAL)`, for whatever reason,
  the session is **detached and attach-only**.
- A `Close(NORMAL)` ends the session, as from any client. So a client that gets a hangup or loses its terminal **must not send one**: it sends
  `SessionDetach` or just goes.
- **When L ends**, the server detaches the session. The local client may live on, if it ignores the hangup.
- The displaced client gets `Close(TAKEN_OVER)` as always (§8.8.7).

**Loops.** The server knows for each local connection in which session its client runs, and follows that from session to session, so it also refuses A in B in A.
It cannot see a way that leads over another login: from a session with `ssh` to the same machine, and there `bssh attach`. Such a loop holds no human,
harms only that session, and ends with the next attach.

**Limits.** 10 connections of a uid within 10 s, then BUSY, without a line in the log; 4 connections of an account that have not
attached yet, then BUSY. The limits of §11.3 for attaching hold as on the wire. A client that does not read is cut off like any other (§7.3).

**Log.** Each connection that is let in, with pid, account and the address of L; each that is refused, with pid, uid and the reason; each
attach and detach as on the wire, with "with bssh attach on the server" behind the address.

**`LocalAttach`:** `yes` (default for a server that runs as root), `no`, or another path for the socket. A server without root makes none unless it has a path.
There is no value that lets in processes outside of a login.

**What is a real boundary here and what is only policy.**

| Against | Is it a boundary? |
| --- | --- |
| Another account | Yes. The kernel reports the uid. |
| A remote party that holds a restricted key (forced command, forwarding only, sftp only) and cannot run programs of its choice | Yes: checks 1 and 4. This is the case that matters. |
| A login that came through another SSH server, cron or `su` | Yes for the attach itself: refused. |
| A program that already runs arbitrary code as the account inside a qualifying bssh login | No. It can simply run `bssh attach`. It could equally read and type into that login's own terminal. The checks describe the login, not the program. |
| A program that runs arbitrary code as the account from elsewhere (cron, another SSH server) | Only partly. It is refused here, but it can usually reach the same terminals another way: tracing the programs in them where the system allows it, opening the pty device, changing shell start-up files so that the user's next login does what it wants, or adding a key to `authorized_keys`. The second factor is not a boundary against such a program either; only the seeds are (auth.md §A8.4). So this rule keeps bssh from being the easy route. It does not make the account safe from its own processes. |
| root | No. Root can read any terminal. There is no "attach as another user" all the same. |

**Windows and macOS.** Not built. On Windows a named pipe, the client's token and its logon session would take the place of socket, uid and parents; on
macOS `LOCAL_PEERCRED` and the audit token. All of that is **unconfirmed** (Q30).

### 8.9 Attacks on detach and attach

| Attack or event | Result |
| --- | --- |
| Attacker knows or guesses a session handle | Useless. The handle is a name. Attach needs a full authentication as the account and the grant rule. |
| Attacker with a stolen **unrestricted** key of the account | Can list the sessions, take over a live terminal, read up to one history ring of recent output per terminal and type into it. Such a key could already run anything as the account, including reading the memory of its processes, so no new right is gained, but it is now one step instead of several. The owner's client is told `TAKEN_OVER`, so a takeover of an attached session is visible. A takeover of a detached session is visible only as "gone from my list or attached elsewhere". **New risk, accepted; see Q14.** |
| Attacker who guessed or stole the account's **password** | Where a password login is possible for the account (auth.md §A2) it is unrestricted, so the row above applies. With `until-key` this ends when the account gets a key; with `always` it never does. |
| Restricted key (for example a backup key with a forced command) tries to reach an administrator's shell | The list shows only sessions it created itself under the same options. Attach to anything else answers NOT_FOUND. |
| A key's options are tightened after it created a session | `grant_hash` no longer matches, so that key cannot attach, and it cannot resume either: the resume is declined and the session becomes attach-only (§8.3). A client that stays connected keeps the old grant until its connection ends, as in OpenSSH. |
| A restricted key opens and detaches sessions until a limit is hit, to push out someone else's | It can only push out its own (§8.6), and can create at most 8 sessions (§11.3). |
| A program ends while its session is detached, and a new client attaches | The exit status and the last output are still there: history, then CH_EXIT, CH_EOF, CH_CLOSE again (§8.8.4 step 6). |
| A key is removed from `authorized_keys` | It cannot authenticate, so it cannot attach. A client still connected with it is not cut off (as in OpenSSH); its next resume is refused (§8.3). |
| Attach attempted on a resumed connection, or `SessionAttach` replayed | Protocol error: attach is only valid on a connection that did its own full login, whose signature covers this connection's `session_id` or whose password dialog ran inside this connection's keys. Frames cannot be replayed across connections (§8.7). |
| Keystrokes queued in the old client are executed later, after someone else attached | Cannot happen: the reliable stream restarts and the old client's credentials are wiped (§8.8.4). |
| The old client keeps resuming and the new one keeps attaching | Cannot loop: the old client cannot resume (credentials wiped) and MUST NOT attach by itself. |
| Attach used to grab a running file transfer, port forward or graphical program | They are closed at attach, never handed over. |
| Two holders of valid keys force-attach against each other | Both are authorised. Limited to one forced attach per second per session; each one is a user action. |
| A session's processes outlive the user's wish (explicit detach forgotten) | Bounded by `resume_timeout` and the per-user limits (§8.6). |
| The history ring keeps secrets that were on screen | True, like the replay buffer. It is in server memory only, wiped when the channel closes, and can be set to 0. |
| Malicious server sends invented history | The server is trusted for terminal content anyway. |
| A key restricted to port forwarding on **another** SSH server of the machine has a connection forwarded to the local attach socket | Refused: the peer is that server's process, which runs in no login to this one (§8.8.8 check 1). |
| A forced-command or other restricted bssh login runs, or causes, `bssh attach` | Refused altogether (§8.8.8 check 4). |
| A login that did not pass the second factor (another SSH server, cron, `su`) uses `bssh attach` | Refused (§8.8.8 checks 1, 2 and 6), and no setting changes that. A program with arbitrary code as the account has other routes to the terminals; see the boundary table in §8.8.8. |
| A process forges environment variables to look like a qualifying login | Nothing in the decision reads the environment. |
| A local process in a container or another namespace connects to the socket | It has no login of this server among its parents: refused. |
| `bssh attach` is run from inside the session it attaches | Refused (LOOP), also through other sessions. A loop over another login cannot be seen; it harms only that session and ends with the next attach (§8.8.8). |
| A local process takes sessions over again and again, or never reads | The limits of §8.8.8, and those for every client. |
| Someone takes a session over from a phone and the owner does not notice | The displaced client is told `TAKEN_OVER` with the reason; a detached session shows only as attached elsewhere. Every local attach is logged with the login it came from. |
| Client crashes right after `SessionDetach` | The session is detached or becomes so; attach works either way (§8.8.2). |

## 9. Close

Close frame (PacketType `0x05`): `code u16`, `text opaque8` (for logs and the user; never parsed).

After sending Close a side sends nothing more, shuts down its write half and waits up to 5 s for the
peer's FIN. A Close received before keys exist is unauthenticated: the client treats it as a hint for
its error message only and never acts on it beyond giving up this connection. A client that is
**resuming** treats every such Close, whatever its code, as a lost connection and retries with backoff:
anyone can write a clear Close into the stream, and it must not end a resume.

**No Close after a failure to send.** When sealing a frame or making the next sending key fails (libcrypto
returned an error, or a limit of §10 is reached), it is not certain which nonces were used or which key the peer
expects next. The side drops that frame and all keys of the connection, sends nothing more, no Close either,
and closes the TCP connection.

A TCP end without a Close is a connection loss, not a session end.

**No Close from the server during the handshake.** From `ServerHello` until it has verified
`ClientFinished` the server sends no Close frame. Whatever ends a connection in that window (a
deadline, a wrong `ClientFinished`, an aborted resume handshake, a limit), the server closes the TCP
connection and nothing else. The peer has proved nothing yet, a Close there would have to be sent
under handshake keys, and the client treats the closed connection as it would the frame: it retries
with backoff. Before `ServerHello` a Close is sent in clear; after `ClientFinished`, under `s_app`.

The client may send a Close in that window, under `c_hs`, and does so after a header failure or a failed check,
with two exceptions: not to a host with another key than the session's (§8.4), and not on a racing connection
(§7.4), which it just closes. It changes nothing for the server.

| Code | Name | Sent by | Session ends? | Client afterwards |
| --- | --- | --- | --- | --- |
| `0x0000` | NORMAL (the user ended the session) | both | yes | ends |
| `0x0001` | DETACHED (answer to `SessionDetach`, §8.8.2) | server | no | ends, no reconnect |
| `0x0101` | PROTOCOL_ERROR | both | yes | ends |
| `0x0102` | BAD_MAC (header failure of §4.1: a frame failed a check before or at the tag) | both | no | resumes |
| `0x0103` | UNSUPPORTED_VERSION | server | no session yet | reports; while resuming: as a lost connection |
| `0x0104` | NO_COMMON_ALGORITHM (suite, group or host key) | server | no session yet | reports; while resuming: as a lost connection |
| `0x0105` | HANDSHAKE_FAILED (signature or Finished wrong). The server never sends it: it closes the connection (above). | client | no | retries with backoff |
| `0x0106` | DEADLINE (a deadline before `ServerHello` or after `ClientFinished` passed, or an enrol-only connection ran out of time) | server | no session yet | retries with backoff |
| `0x0107` | BUSY (connection limits, §11.3; a repeated or overtaken resume hello, §8.2). In clear, before `ServerHello`; or after a login, when the account has too many connections without a session (§11.3). | server | no | retries with backoff; after a login: reports, and MUST NOT log in again by itself |
| `0x0201` | AUTH_LIMIT (too many attempts on this connection, key or password) | server | no session yet | reports; MUST NOT retry a password automatically |
| `0x0202` | ACCESS_REVOKED | server | yes | ends |
| `0x0301` | SUPERSEDED (this session was resumed on a newer connection) | server | no | see §8.8.7 |
| `0x0302` | RESUME_STATE_LOST | both | yes | ends |
| `0x0303` | KEEPALIVE_TIMEOUT | both | no | resumes |
| `0x0304` | TAKEN_OVER (the session was attached by another client, §8.8.4) | server | no | ends, MUST NOT reconnect |
| `0x0401` | SERVER_SHUTDOWN | server | yes | ends |
| `0x0402` | ADMIN_KILL | server | yes | ends |
| `0x0501` | INTERNAL_ERROR | both | yes | ends |

Unknown codes are treated as PROTOCOL_ERROR. A Close that ends a session is always a verified frame,
and PROTOCOL_ERROR is raised only for a frame whose tag verified (§4.1). So it can only come from the
authenticated peer: it is a bug or a hostile peer, and it ends the session instead of looping through
resumes. Everything an outsider can cause by writing into the TCP stream is a header failure, has the
BAD_MAC outcome and leaves the session alone.

## 10. Rekeying

Rekey frame (PacketType `0x07`): `request u8` (1: please rekey your direction too).

- A Rekey frame is sent under the current key. Every later frame from that sender uses
  `next(secret)` (§4.5) with a new `key` and `iv` and the counter back at 0. The old secret is wiped.
- Each direction rekeys independently. On receiving `request = 1` a side sends its own Rekey (with
  `request = 0`) before more than 16 further frames. Without room in the send buffer the Rekey is owed
  and goes before the next frame (§7.3).
- A sender MUST rekey before 2^24 frames or 1 GiB under one key, and SHOULD rekey after 1 hour. The
  frame limit follows the AES-GCM bound given in RFC 8446 §5.5 and is applied to both suites for
  simplicity. Where no Rekey is allowed (during the handshake and before `AuthSuccess`) the same limits
  end the connection: nothing is ever sent beyond them under one key.
- A receiver that sees more than 2^25 frames under one key closes with PROTOCOL_ERROR.

This is the TLS 1.3 `KeyUpdate` ratchet. It gives forward secrecy for past traffic but no new
Diffie-Hellman. A fresh key exchange happens on every resume. See Q5.

## 11. Limits and pre-auth protection

### 11.1 Frame size limits

| Phase of the connection | PacketType allowed (step 2 of §4.1) | Maximum PayloadLength |
| --- | --- | --- |
| Before keys | Handshake (`ClientHello`, `ServerHello`) | 2048 |
| Before keys | Close | 258 |
| Handshake keys | Handshake | 4096 |
| Handshake keys | Close (from the client only, §9) | 274 |
| Application keys, before `AuthSuccess` | Auth | 4096 |
| Application keys, before `AuthSuccess` | Data, Session (from the client only: pipelined, §5.2) | 4096 |
| Application keys, before `AuthSuccess` | Close | 274 |
| Authenticated | Data | 32832 (32768 data + 13 + 16, rounded up) |
| Authenticated | Session | 4096 (a `KeyRegister` with a large RSA key and signature) |
| Authenticated | KeepAlive, Ack, Rekey, Close | 33, 24, 17, 274 |

A type without a row for the current phase (Auth after success; KeepAlive, Ack or Rekey before it)
fails step 2. Which message inside an allowed type is valid in the exact state is decided after the
tag verified (§12).

A frame over its limit is a header failure (§4.1), found **before any payload byte is read**.
PayloadLength is not authenticated at that moment. That is why the outcome is the one of a wrong tag
and never the end of a session: a forged large length is rejected by the limit, and a forged in-range
length makes the tag check fail.

**The two fixed-size Auth messages.** The message type is inside the encrypted payload, so the 4096
limit is all that can be checked before decryption. After the tag verified, an `AuthPassword` MUST
have exactly 640 plaintext bytes (PayloadLength 656) and an `AuthAnswer` exactly 2112 (PayloadLength
2128). Another size is a protocol error. What hides the length of a password is that the client
always sends these sizes (auth.md §A3.1).

The limits are constants of v1, not negotiated. Receive buffers are sized from them once, at
connection setup (before `AuthSuccess`: one slot of 4102 bytes, header plus the 4096 of the largest
frame of that phase, from a fixed pool; authenticated: a ring large enough to
hold one maximal frame contiguously). No allocation happens per frame.

### 11.2 Deadlines

| Deadline | Default |
| --- | --- |
| First byte after accept | 10 s |
| Complete `ClientHello` after first byte | 10 s |
| `ClientFinished` after accept | 20 s |
| `AuthSuccess` after accept | 120 s (a person may be typing a password or a one-time code) |
| Enrol-only connection (auth.md §A7.3) | 10 minutes |
| Client: from opening the connection until the server's flight verified | 20 s, then the attempt has failed (while resuming: retry with backoff) |

A deadline that passes between `ServerHello` and `ClientFinished` closes the connection without a
frame (§9). A client never waits for a person inside that window: the question about an unknown host
is asked on a closed connection (§4.9).

A client that knows it will need a password or a code SHOULD ask the person before it connects, so
that the 120 s are rarely used. The longer deadline lets an attacker hold an unauthenticated slot four
times longer than before; the per-source and total limits of §11.3 are what bounds that.

### 11.3 Connection limits

| Limit | Default |
| --- | --- |
| Unauthenticated connections in total | 100, with random early drop from 10 upward (like OpenSSH `MaxStartups 10:30:100`) |
| Unauthenticated connections per source address (/32, /64 for IPv6) | 8 |
| Penalty after failed authentication or deadline, per source | Refuse new connections for a growing time (like OpenSSH `PerSourcePenalties`). Never caused by a connection whose resume was accepted, and a clean close before `ClientFinished` (§4.9) causes none. |
| Resume reserve (below) | 16 connections, at most 4 per source address, 3 s to a complete `ClientHello` |
| Failed binder checks per source address (/32, /64 for IPv6) | 50 per second; further resume hellos from that source are closed unchecked. There is **no limit per session**: a `resume_id` is visible to an observer, and such a limit would let anyone who saw one keep its owner out. |
| Authentication attempts per connection | 6, of which password attempts 3 |
| Password attempts per source, per account name, in total | See auth.md §A5 |
| Wrong one-time codes per account | See auth.md §A8.2 |
| `KeyRegister` and `KeyRemove` requests | 4 per connection, and 4 more after an attach; then NOT_ALLOWED. One at a time (auth.md §A6.1) |
| Channels per session | 64, of which pty channels 8. A channel counts from its CH_OPEN until both sides have sent CH_CLOSE. |
| X11 connections per session (§6.8) | 32, besides those 64. At the server's displays 64 more that have not shown the cookie, for 10 s each. At an ordinary SSH server 256 more at the client, for 20 s each |
| Sessions per user (attached and detached) | 32, of which at most 16 created by restricted keys (§8.8.5) and at most 8 by any one of these. A CH_OPEN that would create one more first makes the oldest **detached** session give way by the rule of §8.6 (a restricted key: only one of its own). If none can, it gets CH_OPEN_FAIL reason 4 and creates nothing. |
| Detached sessions | §8.6, with the rule who gives way |
| Resume handshakes in progress per session | 1. A newer accepted one aborts the older (§8.3). |
| Resumes per session whose binder was right | 10 in 10 s; until then further ones get `Close(BUSY)` in clear and the client tries again. Only whoever has `resume_psk` can bring this about. |
| `SessionList` requests | 1 per second per connection |
| Forced attaches | 1 per second per session |
| Local attach (§8.8.8) | 10 connections per uid in 10 s; 4 per account that have not attached yet; attaches as on the wire |
| Authenticated connections without a session (state SELECT) | Subject to `idle_timeout` like any other; no other limit in time, because a client that only forwards ports has no channel for hours. 16 per user, of which at most 8 with restricted keys (§8.8.5) and at most 4 with any one of these. Who gives way: below. |

**Who gives way before there is a session.** The rule is that of §8.6: when one more login would pass a limit
of the last row, the oldest connection without a session **of the same credential** gives way. If it has
none, a password or an unrestricted key takes the place of the oldest of the account, and a restricted key
is refused. So a key that may only run one command can never keep the owner of the account out. Both the
connection that gives way and a login that is refused get `Close(BUSY)` under the application keys. The
server decides this only after the login has fully succeeded, so that nobody else learns of it or can cause
it. A CH_OPEN that crosses the server's decision wins: the connection has a session then and stays.

When a limit refuses a connection the server sends `Close(BUSY)` in clear if it already knows the
client is native and has not yet sent `ServerHello`, otherwise it just closes (§9).

**Resumes during a flood.** The limits above act when a connection is accepted. At that moment nothing
tells a resume from a scanner, so a flood of unauthenticated connections would keep users with a
session from coming back. This is how room is kept for them:

1. A connection that the total limit, the random early drop, the per-source limit or a penalty would
   refuse is **not closed at accept** while the reserve has a free place. It gets a place there and
   3 s to deliver a complete `ClientHello`. One source address (/32, /64) holds at most 4 of the 16
   places, so one address cannot cycle the whole reserve and several users behind one address still
   fit.
2. No process is started per refused connection. One unprivileged, sandboxed **reserve process**
   holds all reserve sockets with fixed buffers, reads one frame from each and asks the helper as a
   net process would (auth.md §A4.1).
3. A connection goes on only if its hello offers a resume identity that is current, whose binder
   verifies and whose `attempt` is higher (§8.2), and the resume is **accepted**. It then gets a net
   process. The cost of finding out is one hash and one HMAC. Anything else is closed without an
   answer and without the key exchange or the host key signature.
4. A connection whose resume was **accepted**, whichever way it came in, stops counting as
   unauthenticated while that handshake lasts: not for the total, not per source, not for early drop,
   and it causes no penalty however it ends. Such connections are bounded differently: one per
   session (§8.3). A resume that is **declined** (§8.3) gets none of this: it counts as an ordinary
   unauthenticated connection from that moment, and is closed if the limits have no room or if it sits
   in the reserve. So nobody can buy unlimited full handshakes with a valid binder.
5. When the reserve is full, or a source is at its share, a new arrival takes the place of the
   connection that has waited longest without completing its hello (of that source, in the second
   case).

What this does and does not give. A flood that only fills the ordinary limits no longer stops a
resume. A flood that also opens more than 16 connections within one round trip of the genuine client,
again and again, can still push it out of the reserve; the client retries with backoff and each try
has a fresh chance. Against that rate only a packet filter in front helps. First logins have no such
protection. **Unsure:** the size 16 and the 3 s are not measured (Q31).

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

A PacketType without a row in §11.1 for the connection's phase is a header failure (§4.1): the
connection ends and the session stays. A frame that **verified** and is not listed for the state is a
fatal PROTOCOL_ERROR. Close is accepted in every state. KeepAlive and Rekey are accepted in every
state after `AuthSuccess`. From `ServerHello` until `ClientFinished` verified, "closed" means the
server closes the TCP connection without a frame (§9).

### 12.1 Server, per connection

| State | Accepts | Next |
| --- | --- | --- |
| S0 ACCEPTED | (sends banner) first byte `S` | SSH-2 engine (§13) |
| | first byte `0x01` | S1 |
| | anything else, or deadline | closed |
| S1 WAIT_HELLO | `ClientHello` valid, no usable resume identity → send `ServerHello`, `HostKey`, `HostVerify`, `ServerFinished` | S2 |
| | `ClientHello` with accepted resume identity (current, binder good, `attempt` higher) → abort older resume handshakes of that session, send `ServerHello`, `ResumeState`, `ServerFinished` | S3 |
| | resume identity current and binder good, but `attempt` not higher → `Close(BUSY)` in clear, nothing changes | closed |
| | resume identity good, but `MfaMaxAge` (wipe the session's resume credentials) or changed key options (wipe nothing) (§8.3) → continue as a full handshake | S2 |
| | `ClientHello` malformed → close, or `Close(PROTOCOL_ERROR)` in clear | closed |
| | no common version; no common suite, group or host key algorithm → `Close(UNSUPPORTED_VERSION)`; `Close(NO_COMMON_ALGORITHM)`, in clear | closed |
| | deadline of §11.2 → `Close(DEADLINE)` in clear | closed |
| S2 WAIT_CFIN | `ClientFinished` valid | S4 |
| | `ClientFinished` wrong, connection closed, or deadline | closed |
| S3 WAIT_RESUME | `ResumeState` then `ClientFinished`, both valid, and the identity is still the session's current one → take over the session's stream (§8.3), send `SessionOpened` and, after an attach nobody acknowledged, `SessionAttachOk` again (§8.8.1) | S6 |
| | connection closed, deadline, wrong `ClientFinished`, identity no longer current, or aborted by a newer handshake or a change of credentials: nothing changes | closed |
| S4 AUTH | `AuthRequest` query → `AuthKeyOk` or `AuthFailure` | S4 |
| | `AuthRequest` signed, valid, no second factor needed → `AuthSuccess` | S5 |
| | a login that is good in any way, without a place for it (§11.3) → `Close(BUSY)` | closed |
| | `AuthRequest` signed, valid, second factor needed → `AuthPrompt` | S4D |
| | `AuthRequest` signed, valid, second factor required but not set up → if the administrator has issued an enrolment code, `AuthPrompt` that asks for it; without one, or without a valid one, `AuthFailure` reason 4 (auth.md §A7.3) | S4D |
| | the same with a **restricted** key → `AuthFailure` reason 4 at once, no prompt (auth.md §A7.3) | S4 |
| | `AuthRequest` signed, invalid → `AuthFailure`, or `Close(AUTH_LIMIT)` | S4 or closed |
| | `AuthMethods` (once) → `AuthMethodsReply` | S4 |
| | `AuthPassword`, dialog complete and accepted → `AuthSuccess` | S5 |
| | `AuthPassword`, more input needed (system prompt, or a code prompt that is sent whatever the password was) → `AuthPrompt` | S4D |
| | `AuthPassword` refused → `AuthFailure`, or `Close(AUTH_LIMIT)` | S4 or closed |
| | Data, Session → discarded (§5.2) | S4 |
| S4D DIALOG | `AuthAnswer` → `AuthSuccess` (S5, or S5E with the enrol-only flag), `AuthPrompt` or `AuthFailure` | S5, S5E, S4D or S4 |
| | the answer uses up the last attempt → `Close(AUTH_LIMIT)` | closed |
| | after an `AuthPrompt` with `n` = 0 (a text only) the server waits for an `AuthAnswer` with `n` = 0, like after any other prompt (auth.md §A3) | S4D |
| | Data, Session → discarded (§5.2); any other Auth message | S4D; PROTOCOL_ERROR |
| S5E ENROL_ONLY | Second-factor management messages (auth.md §A10) → reply; enrolment complete | S5E; S5 |
| | anything else except KeepAlive, Rekey, Close; or 10 minutes | PROTOCOL_ERROR; `Close(DEADLINE)` |
| S5 SELECT (authenticated, no session) | Data with `rseq` 0 carrying CH_OPEN → create session, send `SessionOpened` | S6 |
| | `SessionList` → `SessionListReply` | S5 |
| | `SessionAttach` permitted → attach (§8.8.4), `SessionAttachOk` | S6 |
| | `SessionAttach` not permitted → `SessionAttachFail` | S5 |
| | `KeyRegister`, `KeyRemove`, second-factor management → reply (auth.md §A6, §A10) | S5 |
| | too many like this, and it is the one that gives way (§11.3) → `Close(BUSY)` | closed |
| | any other Data, Ack, `SessionDetach` | PROTOCOL_ERROR |
| S6 OPEN | Data, Ack | S6 |
| | `SessionList` → `SessionListReply` | S6 |
| | `KeyRegister`, `KeyRemove`, second-factor management → reply (auth.md §A6, §A10) | S6 |
| | `SessionDetach` → §8.8.2, `Close(DETACHED)` or `Close(NORMAL)` | closed |
| | `SessionAttach` | PROTOCOL_ERROR |
| | connection lost, header failure (BAD_MAC), dead by §7.3 → session detached | closed |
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
| ATTACHED or DETACHED, resumable | resume declined for `MfaMaxAge` (§8.3) | unchanged, but attach only (credentials wiped) |
| ATTACHED or DETACHED, resumable | resume declined for changed key options (§8.3) | unchanged; every further resume under these options is declined as well |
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
| | TCP up, mode `ssh2`; or mode `auto` and this connection's `V_S` (the `SSH-` line, after any earlier lines) has no `native=` | SSH-2 engine |
| | mode `auto`, SSH-2 engine meets a `V_S` with `native=` | ended with an error (§3.3) |
| | the native connection fails after a banner with `native=` was seen | ended with an error; no SSH-2 attempt (§3.3) |
| C1 WAIT_SHELLO | `ServerHello` with `resume_index = 0xFF` | C2 |
| | a Close in clear, any code: resuming → C7; otherwise report it | C7 or ended |
| | `ServerHello` with a resume index (only if offered) | C4 |
| C2 WAIT_HOST | resuming, and `HostKey` is not that of the session's host (§8.4) → close; the user is told, not asked | C7 |
| | `HostKey`, `HostVerify`, `ServerFinished` in this order, all valid → send `ClientFinished`. If a resume was offered, the session is lost: tell the user. | C3 |
| | not resuming, host key unknown: verify the rest, send nothing, close, ask the user; on yes connect again and require the same key (§4.9) | C0 |
| C3 AUTH | send `AuthRequest`; `AuthKeyOk` → send signed request; `AuthFailure` → next key or give up | C3 |
| | no key left or none configured: `AuthMethods` → `AuthMethodsReply`; if password is offered and the user agrees, send `AuthPassword` | C3 |
| | `AuthPrompt` (after a password, or after a signed request when a second factor follows) → show it, send `AuthAnswer` | C3 |
| | `AuthSuccess` with the enrol-only flag → set up the second factor (auth.md §A10), then continue | C5 |
| | `AuthSuccess` | C5 |
| | connection lost before the answer to a login that a CH_OPEN was sent behind (§5.2) → ended. The command may have run: the client says so and repeats it only after asking. A session it may have left behind gives way as in §8.6. | ended |
| C4 WAIT_RESUME | `ResumeState`, `ServerFinished` valid → (in a race: close the old connection first, §7.4) send `ResumeState`, `ClientFinished`, retransmit; the server's first frame is `SessionOpened` (§8.8.1) | C6 |
| C5 SELECT | sent CH_OPEN, `SessionOpened` received | C6 |
| | connection lost after a CH_OPEN or `SessionAttach` was sent, also if a racing connection was declined meanwhile (§7.4 step 5) | C7 (resume, §8.8.1) |
| | connection lost, nothing of the two sent | C0, full login |
| | `SessionListReply` | C5 |
| | sent `SessionAttach` (only on user request), `SessionAttachOk` received | C6 |
| | `SessionAttachFail` | C5 |
| C6 OPEN | Data, Ack, `SessionListReply` | C6 |
| | stall by §7.3, and a race is allowed (§7.4) → open a racing connection (C0 to C4 on it) while staying in C6 | C6 |
| | racing connection: a frame verified on the old connection before `ClientFinished` → abandon the racing connection | C6 |
| | racing connection: resume declined → close it, start no further race, stay on the old connection (§7.4 step 5) | C6 |
| | old connection ends after such a decline in this state | ended (the session cannot be resumed; attach on user request only) |
| | connection lost, BAD_MAC, 45 s silence, KEEPALIVE_TIMEOUT, SUPERSEDED without own race | C7 |
| | sent `SessionDetach` → DETACHED, or the connection is lost | ended (session lives on), no reconnect |
| | TAKEN_OVER | ended (session lives on), no reconnect |
| | other session-ending Close | ended |
| C7 RECONNECT | backoff timer fires, or a key press at least 2 s after the last attempt began (§7.3) | C0 with the resume extension |
| | user gives up, or `resume_timeout` passed | ended |

In C1 to C4 any message out of order, any failed check, or an unexpected resume index is fatal for the
connection. A connection the server closes during the handshake, with `Close(BUSY)` or without a
frame, sends a resuming client back to C7. The pipelined forms (CH_OPEN or `SessionAttach` sent right after `AuthRequest`) pass
through C3 and C5 without waiting.

### 12.4 Local attach connection (helper and a process of the account)

| State | Accepts | Next |
| --- | --- | --- |
| L0 CONNECTED | checks 1 to 5 of §8.8.8 pass → greeting 0, `AuthSuccess` | SELECT, without `CH_OPEN` |
| | a check fails, or a limit is hit → greeting 1, 2 or 3 | closed |
| SELECT, ATTACHING, OPEN | as on the wire, with checks 6 and 7 at the attach; no resume | as on the wire |
| any | the login L ends | closed (session detached) |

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
| Extensions | `ext-info-c` / `ext-info-s` with `server-sig-algs` and, from the server, `publickey-hostbound@openssh.com` = `0` (without it OpenSSH clients never use the host-bound method; `kex.c`); `kex-strict-c-v00@openssh.com` / `kex-strict-s-v00@openssh.com` | RFC 8308; `draft-miller-sshm-strict-kex` |
| User authentication | `publickey` and `publickey-hostbound-v00@openssh.com` with the algorithms of §5.6, including the two `sk-*` types; `password` and `keyboard-interactive` by policy (below); `none` only to return the method list | RFC 4252, RFC 4256, OpenSSH `PROTOCOL`, `PROTOCOL.u2f` |
| Channels | `session` with `pty-req`, `env`, `shell`, `exec`, `subsystem` (`sftp`), `window-change`, `signal`, `exit-status`, `exit-signal`; `direct-tcpip`; `x11-req` and `x11` (below) | RFC 4254 |
| Re-key | After 1 GiB or 1 hour, and whenever the peer starts one | RFC 4253 §9, RFC 4344 §3 |

Not offered: `sntrup761x25519-sha512` (OpenSSH's second default; libcrypto has no sntrup761, and the
rule is no primitives outside libcrypto), `diffie-hellman-group-exchange-*`, any SHA-1 algorithm
(`ssh-rsa`, `hmac-sha1`, `diffie-hellman-group14-sha1`), `ssh-dss`, CBC ciphers, `zlib`, UMAC, the
ML-DSA host key types OpenSSH has started to list.

Refused **by the bssh server** with the proper failure reply: `tcpip-forward`, `auth-agent-req@openssh.com`, unknown channel types and global requests. A global request
with `want reply` (for example `keepalive@openssh.com`) MUST get `SSH_MSG_REQUEST_FAILURE`, because
OpenSSH uses the reply as its liveness check.

**X11** follows RFC 4254 §6.3 with the rules of §6.8, as server and as client: false cookie, check at the client, listener, limits, order of the data. Different are:

- `x11-req` comes before `shell`, `exec` or `subsystem`, once for a channel; a second one is refused. `single connection` is honoured by the server and never asked for by the client. The server takes
  only `MIT-MAGIC-COOKIE-1` with a cookie of 16 bytes.
- Who has not shown the cookie at the bssh server's display gets no channel, as in §6.8; that somebody was turned away goes in an `SSH_MSG_DEBUG`, once. Of an ordinary server the client has up to 1024 channels `x11` at a time,
  32 of them for programs: the others are those that it has closed to make room and that the server has not closed yet.
- A refusal has no reason on the wire. The bssh server sends one beside it in an `SSH_MSG_DEBUG`, which `ssh -v` shows; the bssh client says what the usual ones are.
- The client takes a CHANNEL_OPEN `x11` only after its own `x11-req` was granted, and refuses it otherwise with reason 1, as every other channel that a server wants to open. OpenSSH does the same.
- There is no field that says to which session channel a connection belongs. The false cookie does.
- There is no acknowledgement for data. In place of the 128 KiB of §6.8, X11 data are taken only when nothing else waits to be sent.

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
- A stored password is bound to the account, host name and port it was saved for **and to the SHA-256
  fingerprint of the host key that was verified when it was saved**. It is sent without asking only
  to a host that proved that same key in this connection. If `known_hosts` accepts the host with
  another key (the host has several, or its key was replaced and the file updated), the client asks
  the person before it sends the stored password and then records the new fingerprint. It is never
  sent to another host, and never as an answer to a prompt other than a single hidden password prompt; anything
  else (a one-time code, several prompts, a new password) goes to the user. Prompt text comes from the
  server: show it with control characters removed and marked as coming from the server.
- No automatic retry after a rejected password, and none after `AUTH_LIMIT` or reason "try later".
- Over SSH-2 the client pads the packet that carries a password or an answer so that its length is a
  multiple of 64 bytes, as OpenSSH does (`sshpkt_add_padding(ssh, 64)` in `sshconnect2.c`, checked in
  version 10.2), because some SSH-2 ciphers leave the packet length visible. A multiple of
  256 is not possible: RFC 4253 §6 limits padding to 255 bytes. So over SSH-2 the length of a password
  is hidden only up to 64 bytes. Natively the frames have a fixed size (auth.md §A3).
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

If the peer did **not** negotiate strict KEX, bssh continues only when the negotiated pair is one that
the attack cannot touch, and disconnects otherwise:

| Negotiated without strict KEX | bssh | Reason |
| --- | --- | --- |
| `chacha20-poly1305@openssh.com` | disconnects | The mode Terrapin breaks in practice. |
| AES-CTR with an `-etm@openssh.com` MAC | disconnects | The MAC does not cover the packet's position in the cipher stream, so removed packets pass the MAC. The published attack is not practical here, because the stream goes out of step and the following packets decrypt to noise, but the integrity claim is gone. Excluded rather than argued about. |
| AES-GCM | continues | Its nonce is a counter of its own, independent of the packet sequence number, so after a removed packet the next tag fails. Not affected. |
| AES-CTR with `hmac-sha2-256` or `hmac-sha2-512` (not EtM) | continues | The MAC is over the sequence number and the plaintext, so the out-of-step cipher stream makes it fail. Not affected. |

CBC with EtM, the other broken mode, is not offered. Cost of the second row: a peer without strict KEX,
without AES-GCM and with EtM MACs. OpenSSH got GCM and EtM in the same release (6.2), so no OpenSSH
version is in that set (checked in its release notes). See Q10.

**Older peers are steered to a safe pair instead of being refused.** OpenSSH before 9.6 has no strict KEX and
likes ChaCha20 best, so with the full lists the table would refuse it by default.

- **Server:** it sends its own `KEXINIT` only after the client's has arrived. If that lacks the strict marker, the
  server leaves `chacha20-poly1305@openssh.com` and the EtM MACs out of its lists, also at later re-keys. Both
  `KEXINIT` messages are in the signed exchange hash, so removing the marker on the way fails the
  host key check. If the client's `KEXINIT` has not come 1 s after its version line, the server sends the
  reduced lists as well: a modern client can use AES-GCM. Only if nothing is left in them it sends the full ones; the
  table above still applies.
  A client whose version line says OpenSSH 9.6 or later gets the full lists at once, because those versions always send
  the marker and waiting costs a round trip. The version line is in the signed hash too, and a false claim only leads
  to the refusal of the table.
- **Client:** it does not wait, or two waiting sides would never start. When the table ends a connection, it
  connects **once** more with the reduced lists.

Re-keying does not start before the login is through: OpenSSH's client cannot handle it there. A bssh client sends
no `EXT_INFO`, because it has nothing to announce.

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
- **`resume_psk`** on the server lives in the session process only; the net process of a resume
  never gets it or a `Finished` key (§8.2).
- **Secrets** (`resume_psk`, traffic secrets, ephemeral private keys, a loaded user key) live in
  locked memory and are wiped with `OPENSSL_cleanse`. `docs/vaults.md` §0.3 describes what Blood can
  and cannot guarantee here.
- **Randomness** comes from `RAND_bytes` only.
- **Send queue.** Keep the kernel send buffer small (for example `TCP_NOTSENT_LOWAT` where it exists),
  so that probes and keystrokes are not queued behind megabytes of bulk data and so that a dead
  connection is not handed much output that then has to be retransmitted.
- **History rings** are allocated when a pty channel opens, never on the output path. A packer or unpacker (§6.6) is made with the first output of its
  channel; after that packing allocates nothing.
- The server keeps host private keys in a separate process that only signs, and checks passwords and
  reads `authorized_keys` in another one (auth.md §A4). These are MUSTs once password login is enabled.

## 15. Fixed decisions that need care

These were given as fixed. They are safe as specified here, with these conditions:

| Decision | Risk | How this document handles it |
| --- | --- | --- |
| Flags byte carries "encryption state" | A flag that can switch encryption off is a downgrade | ENC only describes; the state machine decides; a mismatch ends the connection, never the session (§4.1) |
| Flags byte carries "compression" | Compression before encryption leaks content through length (CRIME-style), and decompression conflicts with fixed buffers and in-place processing | Off unless the user asks; only output of programs; a format that never compares text with text; fixed buffers (§6.6) |
| Flat clear header with length | Frame lengths are visible; SSH's ChaCha mode hides them | Accepted and documented (§2.3, Q2) |
| Payload decrypted in place | OpenSSL hands out plaintext before the tag is verified | Rule 7 of §4.1 |
| Resume without the private key | The resume secret is a bearer secret in client memory | Never sent, never stored, ratcheted, bound to a fresh key exchange, access re-checked (§8). Attach from a new process uses a fresh login instead (§8.8). |
| Private key wiped right after login | A declined resume needs the key again | Stated in §5.5 and §8.4; an agent avoids the prompt |
| Password login for first contact (changed decision; earlier: keys only) | Passwords are guessable, reusable and handed to the server | Default `until-key`, uniform answers, guessing limits, fixed-size frames, privileged accounts off, key registration with proof (auth.md §A2 to auth.md §A14) |
| Optional second factor (added decision) | A factor that the holder of the first one can enrol or probe adds nothing | Off by default; first enrolment needs a ticket from the administrator; no "password accepted" signal; seeds readable only by short-lived processes of root's (auth.md §A7 to §A13) |
| Crypto only from OpenSSL 3 libcrypto | ML-KEM needs 3.5+; sntrup761 is not available at all | Hybrid group optional; SSH-2 list without sntrup761 (§4.3, §13) |

## 16. Open questions

| # | Question | Recommendation |
| --- | --- | --- |
| Q1 | (Decided: there is compression for the output of programs, off unless the user asks for it, §6.6.) Remaining: should there be a second way that also refers to text, for hosts where nobody else can get text onto the screen? | Not now. It would need no other format and half the bytes again, but nobody can say for sure of which hosts that is true. |
| Q2 | Should frame lengths be hidden or padded (keystroke timing)? | Accept the leak in v1. Later: a negotiated padding rule for small pty frames, as OpenSSH 9.5 did with `ObscureKeystrokeTiming`. Encrypting the length would break the "validate length before reading" rule unless done as in `chacha20-poly1305@openssh.com`. |
| Q3 | Require the hybrid post-quantum group? | Offer it whenever libcrypto has ML-KEM, prefer it on both sides, do not require it in v1. Add a client option to require it. |
| Q4 | Default for pty output when the replay buffer overflows while detached: keep only the newest output (history ring) with a gap marker, or block the program? | Keep newest with marker (§8.6): "the shell stays alive" should mean jobs keep running. Make `block` a per-server and per-session option. Uncertain. |
| Q5 | Is the hash ratchet enough for rekeying, or is an in-band fresh key exchange needed for sessions that stay connected for weeks? | Ratchet only in v1. If wanted later, the cheapest form is to run the resume handshake over a new TCP connection on a timer. |
| Q6 | (Changed: the server verifies FIDO `sk-*` keys in v1, auth.md §A11.) Remaining: OpenSSH certificates for users and hosts, and direct FIDO device access in the client. | Certificates not in v1. Client: through an agent in v1, libfido2 and the Windows WebAuthn API after it. |
| Q7 | (Decided: attach from a new client process is in v1, by fresh login, §8.8.) Remaining: should the server track terminal state so that an attach restores the screen exactly? | Not in v1. History ring plus redraw (§8.8.6) is cheap and honest about its limits. A state tracker is the right fix later and would also improve resume after a gap. |
| Q8 | Do third-party agents (1Password, Bitwarden, Keeper) sign a userauth request with a 40-byte session id, and what do they display? | Test before freezing. If one refuses, fall back to a 32-byte id `SHA-256("bssh-v1" || 0x00 || TH_hk)`; separation from SSH-2 then rests on hash collision resistance instead of length. **Not available as it stands:** the signer tells native from SSH-2 input by the 40-byte length (auth.md §A4.1), so a 32-byte native id would also need a signer that is told which protocol it signs for. |
| Q9 | Allow RSA host keys in native? | Allow but warn, and require Ed25519 to exist. RSA signing is the costliest pre-auth step. |
| Q10 | SSH-2 peers without strict KEX that negotiate ChaCha20-Poly1305 (OpenSSH before 9.6 without backports) or AES-CTR with an EtM MAC? | Refuse both by default on both sides (§13), with a server option to allow. Check how many real clients this hits. |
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
| Q27 | Local attach finds the login by the parents of the process (§8.8.8 check 1). Should it use an identity that survives terminal multiplexers and daemons (the Linux audit session id)? | Parents in v1: they need nothing but `/proc`, and what has left the login is refused. Test the audit session id as an addition. |
| Q28 | Should a key whose line is `command="bssh attach"` be allowed to attach sessions of other keys? The owner wrote that line on purpose, for a phone key that can do nothing else. | Not in v1: it would be the first exception to "a restricted key never reaches a session of a less restricted key". If wanted, make it an explicit option name, not an inference from the command string. |
| Q29 | Should a local attach be able to **share** a session with the client already attached (both see and type, as in tmux) instead of taking it over? | Not in v1. It needs two receivers with different window sizes and a rule for who may type. Takeover reuses §8.8.4 unchanged. |
| Q30 | Does `bssh attach` work on Windows as designed (logon session per login, pipe client identity)? | **Unconfirmed.** Ship it on Linux and macOS first if the tests are not clean. |
| Q31 | Is the resume reserve (16 places, 3 s, longest-waiting gives way, §11.3) the right shape and size? | Keep the mechanism, measure the numbers under a simulated flood before freezing. |
| Q32 | A resume's key exchange and `Finished` checks run in the session process so that the net process never holds `resume_psk` or a `Finished` key (§8.2). Is the cost (four local messages, more code in the session process) acceptable? | Yes. The alternative, the secret in the root helper or in the parsing process, is worse. Prototype it early. |
| Q33 | After a program ends in a detached session, the session stays until someone collects the exit status or it expires (§6.5). Should such a session end sooner when it has no pty channel? | No: the result of a long command must survive a laptop's sleep. Such sessions give way when a limit needs room (§8.6, §11.3). |
| Q34 | `KeyRegister` and the `bssh-new:` tag write to an open descriptor (auth.md §A6.4). An editor that replaces the file by rename leaves that descriptor on the old file. And `KeyRemove` must take out a line that may not be the last, under "never rewrite, rename or truncate". | Decided, see auth.md §A6.4. After a write the key is looked up through the path; if that leads to another file by now, the server starts again there, three times at most. A pending line goes by truncating when it is the last line, otherwise it is overwritten in place with a comment line of the same length. |

## Appendix. The packed form

What `bits` of §6.6 are. The highest bit of each byte comes first. They say one symbol after the other until `size` bytes are there; the rest of the last
byte is zero.

- **Three codes.** TEXT and CONTROL have 276 symbols: 0 to 255 are a byte that stands for itself, the others are a reference with a length class of
  symbol - 256. DISTANCE has 24. Each code is given by the number of bits of each symbol, one hexadecimal digit for each, in the order of the symbols.
  The codes follow from that as in RFC 1951 §3.2.2: shorter ones first, and among those of one length smaller symbols first. All three are
  complete, so every sequence of bits means something.
- **Which code.** The state is `text` at the start of each piece, and follows each byte of output, also those of references. After the byte `0x1B`
  it is `escape`, whatever it was. In `escape`, `[` leads to `sequence`, one of `( ) * +` to `one more`, everything else to `text`. In `sequence`
  the bytes `0x20` to `0x3F` stay there, everything else leads to `text`. In `one more` every byte leads to `text`. The next byte or the length class of a
  reference comes in TEXT if the state is `text`, otherwise in CONTROL.
- **Reference.** A length class, its further bits, a distance class in DISTANCE, its further bits. It copies `length` bytes from `distance` bytes back, one by
  one, so the two may overlap. `length` is 3 to `size` minus what is there; `distance` is at most 4096 and does not go back before the first byte of the channel.
- **Classes.** A length class `c` below 8 is the length `c + 3`. From 8 on take `v = c - 2`: `length = ((2 + v mod 2) << (v / 2 - 1)) + (v / 2 - 1 further bits) + 3`.
  A distance class `d` below 4 is the distance `d + 1`. From 4 on: `distance = ((2 + d mod 2) << (d / 2 - 1)) + (d / 2 - 1 further bits) + 1`.

What a sender refers to is not a matter of the format, but it MUST keep to this: a reference covers and copies only bytes that are no text. These are:

- An escape sequence that stands whole in the piece: `ESC` and one of `7 8 = > M \`; `ESC`, one of `( ) * +` and `B` or `0`; or `ESC [`, any number of bytes
  `0x30` to `0x3F`, any number of bytes `0x20` to `0x2F` and one from `0x40` to `0x7E`, together at most 48 bytes. A reference covers and copies such a sequence
  whole or not at all: it neither begins nor ends inside one, on either side.
- Any other byte below `0x20`, and `0x7F`. But not an `ESC` that begins none of these sequences; what follows it is judged like any
  other byte, whatever the state is and in whichever code it is written.
- A blank with another blank beside it.
- The three bytes `E2`, `94` to `96`, `80` to `BF` of a character from U+2500 to U+25BF.

A sender that does otherwise loses the protection of §6.6, and the client cannot see it.

```
TEXT        0  ccccccccb97cc7cccccccccccccacccc3c8bbaca7796755666666666667a988b
           64  aaaaaaaaaaaaaaaaaaaaaaaaaaa9aac7866666666666666666666666666a7acc
          128  cccccccccccccccccccccccccccccccccccccccbccccccccccccccccccccbccc
          192  ccb9cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
          256  7777989979aabcbccccc
CONTROL     0  cccccccccccccccccccccccccccccccccccccccccccccccc5545554566c6cbc9
           64  ccccccc76cc9cbccbcccccccbcc6cbcccccc6ccc8ccc83ccccbcbccccccccccc
          128  cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
          192  cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
          256  34655567558abccccccc
DISTANCE    0  488645563544343556566766
```

An example, the first message on channel 1 (`04 00000001 00`, then `size` 38 and the bits):

```
output:   ESC[1;32mok ESC[0m 3 blanks 12 2 blanks ESC[1;32mok ESC[0m 3 blanks CR LF        (blanks here only where they are named)
message:  04 00000001 00 0026 ebb67e9041345d76ce0003d003a61cd174c3cb90
```
