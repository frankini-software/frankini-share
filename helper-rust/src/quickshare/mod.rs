// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Quick Share, Google's file sharing between Android phones and Windows, over the local network.
//!
//! The message definitions are Google's (`third_party/README.md` gives their origin and licences). Layers, bottom up:
//! `proto` (the message types), then framing, the UKEY2 key exchange and the secure channel, then
//! the Nearby Connections frames and payloads, and finally the sharing layer that turns an
//! introduction into an [`crate::transfer::Offer`].

/// The Protocol Buffers messages of the protocol, generated at build time from the definitions in
/// `third_party/`. The module tree follows the protobuf packages:
///
/// - `location::nearby::connections`: Nearby Connections frames (`OfflineFrame` and friends);
/// - `nearby::sharing::service::proto`: the sharing layer (`IntroductionFrame`, `Frame`, ...);
/// - `securegcm`: UKEY2 (`Ukey2Message` and friends) and the device-to-device message;
/// - `securemessage`: the encrypted envelope (`SecureMessage`, `HeaderAndBody`).
// Generated: the files define more messages than this program reads or writes.
#[allow(clippy::all, dead_code)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/quickshare_protos.rs"));
}

pub mod base64url;
pub mod ble;
pub mod coexist;
pub mod crypto;
pub mod discovery;
pub mod framing;
#[cfg(test)]
mod fuzz;
pub mod gatt_client;
pub mod hotspot;
mod log_budget;
pub mod medium;
pub mod pairing;
pub mod payload;
pub mod receiver;
pub mod rfcomm;
pub mod scan;
pub mod secure;
pub mod sender;
pub mod sharing;
pub mod softap;
pub mod stick_ble;
pub mod stick_wifi;
pub mod ukey2;
pub mod upgrade;
pub mod weave;

#[cfg(test)]
mod tests {
    use super::proto::securegcm::{ukey2_message, DeviceToDeviceMessage, Ukey2HandshakeCipher, Ukey2Message};
    use super::proto::securemessage::{EncScheme, PublicKeyType, SigScheme};
    use prost::Message;

    // The numeric values below are part of the wire format. They are asserted so that replacing a
    // `.proto` file with a different version cannot silently change what we put on the wire.

    #[test]
    fn handshake_cipher_values_match_the_ukey2_specification() {
        assert_eq!(Ukey2HandshakeCipher::P256Sha512 as i32, 100);
        assert_eq!(Ukey2HandshakeCipher::Curve25519Sha512 as i32, 200);
    }

    #[test]
    fn ukey2_message_types_match_the_specification() {
        assert_eq!(ukey2_message::Type::Alert as i32, 1);
        assert_eq!(ukey2_message::Type::ClientInit as i32, 2);
        assert_eq!(ukey2_message::Type::ServerInit as i32, 3);
        assert_eq!(ukey2_message::Type::ClientFinish as i32, 4);
    }

    #[test]
    fn secure_message_schemes_match_the_key_derivation_purposes() {
        // The purposes "ENC:2" and "SIG:1" used to derive keys are built from these numbers.
        assert_eq!(EncScheme::Aes256Cbc as i32, 2);
        assert_eq!(SigScheme::HmacSha256 as i32, 1);
        assert_eq!(PublicKeyType::EcP256 as i32, 1);
    }

    #[test]
    fn a_message_survives_encoding_and_decoding() {
        let message = Ukey2Message {
            message_type: Some(ukey2_message::Type::ClientInit as i32),
            message_data: Some(vec![1, 2, 3]),
        };
        let bytes = message.encode_to_vec();
        assert_eq!(Ukey2Message::decode(bytes.as_slice()).unwrap(), message);
    }

    #[test]
    fn the_device_to_device_message_carries_a_sequence_number() {
        let message = DeviceToDeviceMessage {
            message: Some(prost::bytes::Bytes::from_static(b"hello")),
            sequence_number: Some(1),
        };
        let decoded = DeviceToDeviceMessage::decode(message.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.sequence_number, Some(1));
        assert_eq!(decoded.message.as_deref(), Some(&b"hello"[..]));
    }

    #[test]
    fn malformed_bytes_are_an_error_not_a_panic() {
        for garbage in [&[0xff, 0xff, 0xff][..], &[0x0a, 0x05, 0x01][..], &[0x08][..]] {
            assert!(Ukey2Message::decode(garbage).is_err(), "{garbage:?}");
        }
    }
}
