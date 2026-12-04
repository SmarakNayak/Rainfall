use crate::encoding::{DecodeError, EncodeError};

/// The payload of an [`Action`](crate::action::Action), split by whether it affects trust state.
///
/// Criticality is modeled as a 3-variant enum rather than a bit/flag so invalid
/// states (like a critical stub, or a stub carrying a `kind`/`body`) are
/// unrepresentable, callers must exhaustively match the opposite compatibility
/// rules, and the wire format maps 1-to-1 to a Borsh `u8` tag without stealing
/// a bit from the `u8` kind namespaces.
#[derive(Debug, PartialEq)]
pub enum Payload {
    /// Changes trust state (`authorised_keys`, e.g. adding or revoking keys).
    /// Never stubbed; unknown kinds halt chain advancement because the client
    /// can no longer verify later signatures, and malformed bodies are rejected.
    Critical { kind: u8, body: Vec<u8> },
    /// Application content (posts, profile updates) that never affects trust
    /// state. Unknown kinds are skipped so older clients keep reading, and
    /// malformed bodies are replaced with a [`Payload::Stub`].
    NonCritical { kind: u8, body: Vec<u8> },
    /// Hash commitment (`blake3(kind || body)`) replacing a pruned, deleted, or
    /// malformed [`Payload::NonCritical`] without changing the action's ID or
    /// invalidating its signature.
    Stub([u8; 32]),
}

impl Payload {
    const TAG_CRITICAL: u8 = 0;
    const TAG_NON_CRITICAL: u8 = 1;
    const TAG_STUB: u8 = 2;

    fn tag(&self) -> u8 {
        match self {
            Payload::Critical { .. } => Self::TAG_CRITICAL,
            Payload::NonCritical { .. } => Self::TAG_NON_CRITICAL,
            Payload::Stub(_) => Self::TAG_STUB,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Payload::Critical { kind, body } | Payload::NonCritical { kind, body } => {
                if *kind == 0xFF {
                    return Err(EncodeError::Unsupported);
                }
                let len = u32::try_from(body.len()).map_err(|_| EncodeError::TooLarge)?;
                out.push(self.tag());
                out.push(*kind);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(body);
            }
            Payload::Stub(stub) => {
                out.push(self.tag());
                out.extend_from_slice(stub);
            }
        }
        Ok(())
    }

    pub fn decode(input: &[u8]) -> Result<(Payload, &[u8]), DecodeError> {
        let (&tag, rest) = input.split_first().ok_or(DecodeError::Malformed)?;
        match tag {
            Self::TAG_CRITICAL | Self::TAG_NON_CRITICAL => {
                let (&kind, rest) = rest.split_first().ok_or(DecodeError::Malformed)?;
                if kind == 0xFF {
                    return Err(DecodeError::Unsupported);
                }
                let (len_bytes, rest) = rest
                    .split_first_chunk::<4>()
                    .ok_or(DecodeError::Malformed)?;
                let len = u32::from_le_bytes(*len_bytes) as usize;
                let (body, rest) = rest.split_at_checked(len).ok_or(DecodeError::Malformed)?;
                let payload = if tag == Self::TAG_CRITICAL {
                    Payload::Critical {
                        kind,
                        body: body.to_vec(),
                    }
                } else {
                    Payload::NonCritical {
                        kind,
                        body: body.to_vec(),
                    }
                };
                Ok((payload, rest))
            }
            Self::TAG_STUB => {
                let (stub, rest) = rest
                    .split_first_chunk::<32>()
                    .ok_or(DecodeError::Malformed)?;
                Ok((Payload::Stub(*stub), rest))
            }
            _ => Err(DecodeError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;
    use borsh::BorshSerialize;

    #[derive(BorshSerialize)]
    enum BorshPayload {
        Critical { kind: u8, body: Vec<u8> },
        NonCritical { kind: u8, body: Vec<u8> },
        Stub([u8; 32]),
    }

    #[test]
    fn encode_matches_borsh() {
        #[track_caller]
        fn case(normal: Payload, borsh: BorshPayload) {
            let mut encoded = vec![];
            normal.encode(&mut encoded).unwrap();
            let encoded_borsh = borsh::to_vec(&borsh).unwrap();
            assert_eq!(encoded, encoded_borsh);
        }

        case(
            Payload::Critical {
                kind: 1,
                body: vec![1, 2, 3],
            },
            BorshPayload::Critical {
                kind: 1,
                body: vec![1, 2, 3],
            },
        );
        case(
            Payload::NonCritical {
                kind: 2,
                body: vec![0; 0x01020304],
            },
            BorshPayload::NonCritical {
                kind: 2,
                body: vec![0; 0x01020304],
            },
        );
        case(
            Payload::Stub([
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ]),
            BorshPayload::Stub([
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ]),
        );
    }

    #[test]
    fn encode_decode_round_trip() {
        #[track_caller]
        fn case(payload: Payload, expected: &str) {
            let mut encoded = Vec::new();
            payload.encode(&mut encoded).unwrap();
            assert_eq!(hex::encode(&encoded), expected);
            let (decoded, rest) = Payload::decode(&encoded).unwrap();
            assert!(rest.is_empty());
            assert_eq!(payload, decoded);
        }

        // critical: empty body, min kind (0x00)
        case(
            Payload::Critical {
                kind: 0x00,
                body: vec![],
            },
            "000000000000",
        );
        // critical: non-empty body
        case(
            Payload::Critical {
                kind: 1,
                body: vec![1, 2, 3],
            },
            "000103000000010203",
        );
        // critical: max valid kind (0xFE) and multi-byte little-endian length
        case(
            Payload::Critical {
                kind: 0xFE,
                body: vec![0; 0x0102],
            },
            &format!("00fe02010000{}", "00".repeat(0x0102)),
        );
        // non-critical: empty body, min kind (0x00)
        case(
            Payload::NonCritical {
                kind: 0x00,
                body: vec![],
            },
            "010000000000",
        );
        // non-critical: non-empty body, max valid kind (0xFE)
        case(
            Payload::NonCritical {
                kind: 0xFE,
                body: vec![1, 2, 3],
            },
            "01fe03000000010203",
        );
        // non-critical: multi-byte little-endian length across all 4 bytes
        case(
            Payload::NonCritical {
                kind: 2,
                body: vec![0; 0x01020304],
            },
            &format!("010204030201{}", "00".repeat(0x01020304)),
        );
        // stub: all zeros
        case(Payload::Stub([0; 32]), &format!("02{}", "00".repeat(32)));
        // stub: starts with 0xFF (not treated as reserved kind)
        case(Payload::Stub([0xFF; 32]), &format!("02{}", "ff".repeat(32)));
    }

    #[test]
    fn reserved_kind() {
        for payload in [
            Payload::Critical {
                kind: 0xFF,
                body: vec![],
            },
            Payload::NonCritical {
                kind: 0xFF,
                body: vec![],
            },
        ] {
            assert_matches!(
                payload.encode(&mut Vec::new()),
                Err(EncodeError::Unsupported)
            );
        }

        for tag in [0, 1] {
            // Valid tail follows: rejected at the reserved kind.
            assert_matches!(
                Payload::decode(&[tag, 0xFF, 0, 0, 0, 0]),
                Err(DecodeError::Unsupported)
            );
            // No length bytes follow: confirms decode stops at kind before reading length.
            assert_matches!(Payload::decode(&[tag, 0xFF]), Err(DecodeError::Unsupported));
        }
    }

    #[test]
    fn invalid_tag() {
        for tag in 3..=u8::MAX {
            assert_matches!(
                Payload::decode(&[tag, 0, 0, 0, 0, 0]),
                Err(DecodeError::Malformed)
            );
            // Even when byte 1 is 0xFF, an unknown tag is Malformed, not Unsupported.
            assert_matches!(
                Payload::decode(&[tag, 0xFF, 0, 0, 0, 0]),
                Err(DecodeError::Malformed)
            );
        }
    }

    #[test]
    fn encode_appends() {
        #[track_caller]
        fn case(payload: Payload, expected: &str) {
            let mut bytes = vec![0xFF];
            payload.encode(&mut bytes).unwrap();
            assert_eq!(hex::encode(&bytes), expected);
        }

        case(
            Payload::Critical {
                kind: 1,
                body: vec![1, 2, 3],
            },
            "ff000103000000010203",
        );
        case(
            Payload::NonCritical {
                kind: 2,
                body: vec![4, 5],
            },
            "ff0102020000000405",
        );
        case(
            Payload::Stub([0x07; 32]),
            &format!("ff02{}", "07".repeat(32)),
        );
    }

    #[test]
    fn failed_encode_leaves_out_untouched() {
        for payload in [
            Payload::Critical {
                kind: 0xFF,
                body: vec![1, 2, 3],
            },
            Payload::NonCritical {
                kind: 0xFF,
                body: vec![1, 2, 3],
            },
        ] {
            // Start with bytes in `out`, so clearing them would also be caught.
            let mut bytes = vec![0xFF];
            payload.encode(&mut bytes).unwrap_err();
            assert_eq!(bytes, [0xFF]);
        }
    }

    #[test]
    fn too_large_body() {
        let mut bytes = vec![0xFF];
        let critical = Payload::Critical {
            kind: 0,
            body: vec![0; u32::MAX as usize + 1],
        };
        assert_matches!(critical.encode(&mut bytes), Err(EncodeError::TooLarge));
        assert_eq!(bytes, [0xFF]);

        // Reuse the buffer rather than allocating a second 4 GiB Vec.
        let Payload::Critical { body, .. } = critical else {
            unreachable!();
        };
        let non_critical = Payload::NonCritical { kind: 0, body };
        assert_matches!(non_critical.encode(&mut bytes), Err(EncodeError::TooLarge));
        assert_eq!(bytes, [0xFF]);
    }

    #[test]
    fn truncated() {
        #[track_caller]
        fn case(input: &str) {
            assert_matches!(
                Payload::decode(&hex::decode(input).unwrap()),
                Err(DecodeError::Malformed)
            );
        }

        // no tag
        case("");

        for tag in ["00", "01"] {
            // no kind
            case(tag);
            // kind present, no length
            case(&format!("{tag}00"));
            // length cut short (3 of 4 bytes)
            case(&format!("{tag}00030000"));
            // body cut short (1 of 3 bytes)
            case(&format!("{tag}000300000001"));
            // length far past input: rejected, not allocated
            case(&format!("{tag}00ffffffff010203"));
        }

        // stub: no hash bytes
        case("02");
        // stub: one byte short (31 of 32 bytes)
        case(&format!("02{}", "07".repeat(31)));
    }

    #[test]
    fn trailing_bytes_are_returned() {
        #[track_caller]
        fn case(input: &str, expected: Payload) {
            let bytes = hex::decode(input).unwrap();
            assert_eq!(Payload::decode(&bytes).unwrap(), (expected, &[0xFF][..]));
        }

        case(
            "000000000000ff",
            Payload::Critical {
                kind: 0,
                body: vec![],
            },
        );
        case(
            "010201000000aaff",
            Payload::NonCritical {
                kind: 2,
                body: vec![0xAA],
            },
        );
        case(
            &format!("02{}ff", "07".repeat(32)),
            Payload::Stub([0x07; 32]),
        );
    }
}
