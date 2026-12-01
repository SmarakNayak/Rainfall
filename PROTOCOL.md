# Protocol

Settled protocol decisions for `meshchain` and Rainfall. Open proposals and unreviewed byte-level details live in [PROTOCOL-PROPOSED.md](PROTOCOL-PROPOSED.md); the top-level thesis lives in [DESIGN.md](DESIGN.md).

## Chain Structure

- **One linear chain per person.** A person's identity, key management, and content (posts, profile updates) live in a single hash-linked chain. Each action has at most one parent (`None` for genesis, `Some(id)` thereafter).
- **No concurrent offline authoring.** Honest devices append to the current chain head online (`parent = Some(head)`), and relays enforce fast-forward appends. There is no multi-parent DAG merge.
- **Genesis identifier.** A person's permanent identifier (`genesis_id`) is the hash of their genesis action, which commits to their initial public key. Rotating or revoking keys later does not change their `genesis_id`.
- **Order is ancestry.** There are no protocol-trusted timestamps; "before" means "is an ancestor of" in the chain.
- **Forks mean equivocation.** Because honest writes are linear, a fork only occurs when a compromised or rogue key signs a competing branch.

## Keys, Signatures, and Revocation

- **Typed keys and signatures.** Public keys and signatures carry a `u8` `KeyType` tag (`0 = Ed25519`; `0xFF` reserved) so wire decoding stays stateless across key algorithms. Each signed action also carries the ordinal `key_index` of the signing key on that chain (`0` for the genesis key, incrementing with each `AddKey`), giving single-lookup $O(1)$ verification with no cap on active keys.
- **Strict canonical Ed25519.** Public key decoding rejects non-canonical field encodings, small-order points, and points with a torsion component, and signature verification uses strict checks (`verify_strict`, rejecting small-order `R` points and non-canonical `S` scalars), so different Ed25519 implementations cannot disagree on key or signature validity.
- **Authorised keys.** At any point in the chain, the authorised keys are the genesis key plus every valid `AddKey` minus every valid `RemoveKey` up to that action.
- **Forking off the last good action.** When a key `K` is compromised, the owner publishes `RemoveKey(K)` with `parent` set to the last valid action *before* `K`'s rogue actions. When competing branches exist under the same `genesis_id`, observers resolve which branch is genuine via their social neighbourhood—evaluating that person's neighbourhood strictly at the fork's common ancestor so neither branch can add or remove connections after the fork to influence resolution.
- **Signing the action ID.** Signatures cover the action's ID rather than raw inline body bytes, so a non-critical action's body can be replaced with its hash (**stubbed**) without changing the action's ID or invalidating its signature.
- **Domain-separated signing.** Signing never operates on raw caller-supplied bytes: every signing path hashes its input via `blake3::derive_key` under a fixed compile-time scope (a closed enum in code, never taken from wire input), and chain signing takes a structured `Action` rather than a precomputed hash. Reusing an authorised key across subsystems (such as relay authentication) therefore cannot be exploited to sign a rogue chain action.

## Framing, Payloads, and Versioning

- **Borsh-compatible wire encoding.** Wire formats match Borsh's byte layout (`u8` tags, `u32` little-endian lengths, fixed-size arrays without length prefixes), implemented by hand with explicit bounds and canonicality checks.
- **Action version (`u8`).** Covers the frame layout and cryptographic suite (`0` is the only supported version; `0xFF` is reserved). Because all bytes after the version byte belong to that version, a client must stop decoding immediately upon seeing an unknown action version.
- **Three-variant `Payload` (`Critical`, `NonCritical`, `Stub`).** An action's payload is a 3-variant enum: `Critical { kind: u8, body: Vec<u8> }` (`0`), `NonCritical { kind: u8, body: Vec<u8> }` (`1`), or `Stub([u8; 32])` (`2`). Critical actions affect trust state (`authorised_keys`); non-critical actions carry application content and never affect trust state.
- **Payload kinds (`u8`).** Critical and non-critical variants have separate `u8` kind namespaces (`0..=254`; `0xFF` reserved). Kind numbers are never reused and do not have versions; changing a body's byte layout requires assigning a new kind.
- **Stubs.** A `NonCritical` payload may be replaced by `Stub(blake3(kind || body))` for post deletion and chain pruning: because `NonCritical` and `Stub` both feed that same 32-byte hash into the action ID, stubbing preserves the action ID and signature without revealing which non-critical kind was deleted. Critical actions have no stub variant and may never be stubbed.

## Version Compatibility

### Why we skip unknown non-criticals (and stub malformed ones)

Forward compatibility comes down to a two-way trade-off:
- **Stop at every unknown kind:** Old clients halt as soon as they see an action they can't parse, which lets new clients reject malformed actions outright with no risk of forking—**but** every new post feature either freezes un-updated friends' feeds or requires waiting weeks in a "read first, write later" rollout before anyone can write it.
- **Validate the link and continue past unknown non-criticals *(chosen)*:** Because non-critical actions promise `authorised_keys` did not change, an old client can still verify signatures on actions *after* an unknown post kind—so it validates the link and keeps reading the rest of the feed.

The consequence of letting old clients advance past an unknown non-critical action `A_n` without parsing its body is that **new clients must also advance past `A_n`'s link even if its body turns out to be malformed** (for example, if `A_n` is followed by `RemoveKey`, rejecting `A_n` on new clients while old clients accepted it would split them onto different branches and opposite trust states). Converting a malformed non-critical body into a **stub** keeps the link intact without storing or forwarding corrupt bytes, reusing the exact stub mechanism already needed for deleting posts.

This lets **non-critical content features ship and go live immediately** while casual users on older builds keep getting working feeds, reserving two-phase **"read first, write later"** rollouts strictly for rare **critical** trust/crypto changes (where `authorised_keys` semantics change and old clients can no longer know who is allowed to sign subsequent actions).

### Rules by case

Within a supported action version, **whether a chain link is valid never depends on the reader's version**:

1. **Frame, parent, or signature invalid:** Rejected as malformed by every client version.
2. **Unknown action `version` (`!= 0`):** Ignored unless preceded by a signed `version = 0` critical action announcing the version upgrade. Because a `v0` client stops at byte 0 on `version != 0` and cannot verify any signature on it, pausing a feed on bare `version != 0` bytes would let a malicious relay send a random `0x01` byte to freeze anyone's feed.
3. **Unsupported non-critical action** *(valid frame, parent, and signature; unknown non-critical kind)*: Old clients **incorporate the action into the chain** without rendering it and continue verifying subsequent actions, keeping `parent` links unbroken across newer content types. Once the client updates, stored raw bodies can be decoded.
4. **Malformed non-critical body** *(valid frame, parent, and signature; known non-critical kind, corrupt body)*: New clients **discard the corrupt body immediately and store a stub**, advancing the chain head without keeping or re-gossiping malformed bytes. Because old clients advanced past the same action ID without inspecting its body, keeping the stub prevents old and new clients from forking.
5. **Unsupported critical action** *(valid frame, parent, and signature; unknown critical kind or unsupported inner `KeyType`)*: Old clients store the verified action at the tip and **stop advancing** that chain past it. Any update indicator is scoped strictly to that person's chain and only shown as an update prompt when a newer client release actually exists, preventing a peer from trolling followers with unassigned critical kinds.
6. **Malformed critical body** *(known critical kind; corrupt body or bad key)*: Rejected outright. Because old clients halted at the unknown critical action rather than advancing past it, rejecting it on new clients cannot cause a fork.

## Recovery and Relays

- **Recovery.** MVP recovery relies on platform key backup (iOS Keychain / Android Block Store). Subsequent stages add explicit recovery keys, followed by social recovery using a friend set and threshold committed in advance on the chain.
- **Relays.** Relays are untrusted mailboxes (offered as SaaS with self-hosting supported). Self-hosted relays use a push gateway (similar to Matrix's Sygnal) to wake mobile clients without holding trust over chain contents.
