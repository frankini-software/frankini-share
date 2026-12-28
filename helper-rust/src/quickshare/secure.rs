// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The encrypted channel that carries everything after the UKEY2 handshake.
//!
//! Each message is a `SecureMessage`: a signed `HeaderAndBody` whose body is a
//! `DeviceToDeviceMessage` encrypted with AES-256-CBC. Each direction has its own key, from which an
//! encryption key and a signing key are derived. The format is Google's SecureMessage with the
//! "device to device" payload.
//!
//! What a receiver enforces, in this order: the signature (before anything inside is parsed or
//! decrypted), the header (schemes, IV, metadata), the padding, and the sequence number, which must be
//! exactly the next one, so a replayed, dropped or reordered message ends the channel.

use std::fmt;

use aes::Aes256;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use prost::bytes::Bytes;
use prost::Message;

use super::crypto::{hkdf, hmac_sha256, hmac_sha256_verify, random, SECURE_MESSAGE_SALT};
use super::proto::securegcm::{DeviceToDeviceMessage, GcmMetadata, Type};
use super::proto::securemessage::{EncScheme, Header, HeaderAndBody, SecureMessage, SigScheme};

const IV_BYTES: usize = 16;
/// The protocol version in the public metadata.
const PROTOCOL_VERSION: i32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecureError {
    /// No secure randomness for the IV.
    Random,
    /// The signature does not match: the message was altered, or is not from our peer.
    BadSignature,
    /// Signed correctly but not what we expect; the text says which part.
    Malformed(&'static str),
    /// A message arrived out of order, twice, or after one was dropped.
    BadSequence,
    /// 2^31 messages in one direction: the channel must not continue.
    SequenceExhausted,
}

impl fmt::Display for SecureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random => f.write_str("no secure randomness available"),
            Self::BadSignature => f.write_str("the message signature is wrong"),
            Self::Malformed(part) => write!(f, "malformed secure message: {part}"),
            Self::BadSequence => f.write_str("the message is out of sequence"),
            Self::SequenceExhausted => f.write_str("the sequence numbers are exhausted"),
        }
    }
}

impl std::error::Error for SecureError {}

/// The two keys of one direction, derived from the direction's key: one to encrypt, one to sign.
struct DirectionKeys {
    encryption: [u8; 32],
    signing: [u8; 32],
}

impl DirectionKeys {
    fn derive(key: &[u8; 32]) -> Self {
        // The purposes are "ENC:" and "SIG:" followed by the number of the scheme: AES_256_CBC is 2
        // and HMAC_SHA256 is 1.
        let purpose = |prefix: &str, scheme: i32| format!("{prefix}:{scheme}");
        Self {
            encryption: hkdf(key, &SECURE_MESSAGE_SALT, purpose("ENC", EncScheme::Aes256Cbc as i32).as_bytes()),
            signing: hkdf(key, &SECURE_MESSAGE_SALT, purpose("SIG", SigScheme::HmacSha256 as i32).as_bytes()),
        }
    }
}

/// One end of the secure channel. Not `Clone`: the sequence counters make a copy dangerous.
pub struct SecureChannel {
    send: DirectionKeys,
    receive: DirectionKeys,
    last_sent: i32,
    last_received: i32,
}

impl fmt::Debug for SecureChannel {
    /// Never shows key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureChannel")
            .field("last_sent", &self.last_sent)
            .field("last_received", &self.last_received)
            .finish_non_exhaustive()
    }
}

impl SecureChannel {
    /// `send_key` protects what we send, `receive_key` what we receive. They are the two "D2D" keys
    /// of the handshake, swapped between the two roles.
    pub fn new(send_key: &[u8; 32], receive_key: &[u8; 32]) -> Self {
        Self {
            send: DirectionKeys::derive(send_key),
            receive: DirectionKeys::derive(receive_key),
            last_sent: 0,
            last_received: 0,
        }
    }

    /// Wraps `message` as the next secure message. The sequence number only advances on success.
    pub fn encrypt(&mut self, message: &[u8]) -> Result<Vec<u8>, SecureError> {
        let sequence = self.last_sent.checked_add(1).ok_or(SecureError::SequenceExhausted)?;
        let payload =
            DeviceToDeviceMessage { message: Some(Bytes::copy_from_slice(message)), sequence_number: Some(sequence) }
                .encode_to_vec();

        let iv = random::<IV_BYTES>().map_err(|_| SecureError::Random)?;
        let body = cbc::Encryptor::<Aes256>::new(&self.send.encryption.into(), &iv.into())
            .encrypt_padded_vec::<Pkcs7>(&payload);

        let metadata =
            GcmMetadata { r#type: Type::DeviceToDeviceMessage as i32, version: Some(PROTOCOL_VERSION) }.encode_to_vec();
        let header_and_body = HeaderAndBody {
            header: Header {
                signature_scheme: SigScheme::HmacSha256 as i32,
                encryption_scheme: EncScheme::Aes256Cbc as i32,
                verification_key_id: None,
                decryption_key_id: None,
                iv: Some(iv.to_vec()),
                public_metadata: Some(metadata),
                associated_data_length: None,
            },
            body: body.into(),
        }
        .encode_to_vec();
        let signature = hmac_sha256(&self.send.signing, &header_and_body).to_vec();

        self.last_sent = sequence;
        Ok(SecureMessage { header_and_body: header_and_body.into(), signature: signature.into() }.encode_to_vec())
    }

    /// [`SecureChannel::open`] for a borrowed message, with the payload in a vector of its own.
    #[cfg(any(test, feature = "test-support"))]
    pub fn decrypt(&mut self, secure_message: &[u8]) -> Result<Vec<u8>, SecureError> {
        self.open(Bytes::copy_from_slice(secure_message)).map(Vec::from)
    }

    /// Checks and opens a secure message from the peer and returns its payload. The sequence number
    /// only advances on success; any error means the channel should be closed.
    ///
    /// The envelope and the payload are decoded as views into `secure_message` and into the one buffer the
    /// decryption fills, so a file chunk is not copied on its way through the layers.
    pub fn open(&mut self, secure_message: Bytes) -> Result<Bytes, SecureError> {
        let outer = SecureMessage::decode(secure_message).map_err(|_| SecureError::Malformed("envelope"))?;
        // The signature first: nothing inside is parsed or decrypted until it checks out, which also
        // keeps padding errors from being usable as an oracle.
        if !hmac_sha256_verify(&self.receive.signing, &outer.header_and_body, &outer.signature) {
            return Err(SecureError::BadSignature);
        }

        let inner = HeaderAndBody::decode(outer.header_and_body.clone())
            .map_err(|_| SecureError::Malformed("header and body"))?;
        let header = &inner.header;
        if header.signature_scheme != SigScheme::HmacSha256 as i32 {
            return Err(SecureError::Malformed("signature scheme"));
        }
        if header.encryption_scheme != EncScheme::Aes256Cbc as i32 {
            return Err(SecureError::Malformed("encryption scheme"));
        }
        let iv: [u8; IV_BYTES] = header
            .iv
            .as_deref()
            .and_then(|iv| iv.try_into().ok())
            .ok_or(SecureError::Malformed("initialisation vector"))?;
        let metadata = header
            .public_metadata
            .as_deref()
            .ok_or(SecureError::Malformed("public metadata"))
            .and_then(|bytes| GcmMetadata::decode(bytes).map_err(|_| SecureError::Malformed("public metadata")))?;
        if metadata.r#type != Type::DeviceToDeviceMessage as i32 || metadata.version.unwrap_or(0) != PROTOCOL_VERSION {
            return Err(SecureError::Malformed("message type or version"));
        }

        let payload = cbc::Decryptor::<Aes256>::new(&self.receive.encryption.into(), &iv.into())
            .decrypt_padded_vec::<Pkcs7>(&inner.body)
            .map_err(|_| SecureError::Malformed("padding"))?;
        let device_message =
            DeviceToDeviceMessage::decode(Bytes::from(payload)).map_err(|_| SecureError::Malformed("payload"))?;

        let expected = self.last_received.checked_add(1).ok_or(SecureError::SequenceExhausted)?;
        if device_message.sequence_number != Some(expected) {
            return Err(SecureError::BadSequence);
        }
        let message = device_message.message.ok_or(SecureError::Malformed("empty payload"))?;
        self.last_received = expected;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two ends of one channel: what one sends, the other receives.
    fn pair() -> (SecureChannel, SecureChannel) {
        let (client_key, server_key) = ([0x11u8; 32], [0x22u8; 32]);
        (SecureChannel::new(&client_key, &server_key), SecureChannel::new(&server_key, &client_key))
    }

    #[test]
    fn messages_travel_in_both_directions() {
        let (mut client, mut server) = pair();
        let to_server = client.encrypt(b"hello server").unwrap();
        assert_eq!(server.decrypt(&to_server).unwrap(), b"hello server");
        let to_client = server.encrypt(b"hello client").unwrap();
        assert_eq!(client.decrypt(&to_client).unwrap(), b"hello client");
    }

    #[test]
    fn empty_and_large_messages_work() {
        let (mut client, mut server) = pair();
        let empty = client.encrypt(b"").unwrap();
        assert_eq!(server.decrypt(&empty).unwrap(), b"");
        let big = vec![0xa5u8; 1 << 20];
        let encrypted = client.encrypt(&big).unwrap();
        assert_eq!(server.decrypt(&encrypted).unwrap(), big);
    }

    #[test]
    fn the_same_message_encrypts_differently_each_time() {
        let (mut client, _) = pair();
        assert_ne!(client.encrypt(b"same").unwrap(), client.encrypt(b"same").unwrap());
    }

    #[test]
    fn the_message_does_not_appear_in_the_ciphertext() {
        let (mut client, _) = pair();
        let encrypted = client.encrypt(b"a very recognisable plaintext").unwrap();
        assert!(!encrypted.windows(10).any(|window| window == b"recognisab"));
    }

    #[test]
    fn a_replayed_message_is_refused() {
        let (mut client, mut server) = pair();
        let message = client.encrypt(b"once").unwrap();
        server.decrypt(&message).unwrap();
        assert_eq!(server.decrypt(&message).unwrap_err(), SecureError::BadSequence);
    }

    #[test]
    fn messages_out_of_order_are_refused() {
        let (mut client, mut server) = pair();
        let first = client.encrypt(b"first").unwrap();
        let second = client.encrypt(b"second").unwrap();
        assert_eq!(server.decrypt(&second).unwrap_err(), SecureError::BadSequence, "a message was skipped");
        // The failed attempt did not move the counter: the right order still works.
        assert_eq!(server.decrypt(&first).unwrap(), b"first");
        assert_eq!(server.decrypt(&second).unwrap(), b"second");
    }

    #[test]
    fn a_message_sent_back_to_its_sender_is_refused() {
        let (mut client, _server) = pair();
        let message = client.encrypt(b"reflected").unwrap();
        // The directions have different keys, so reflecting a message fails the signature check.
        assert_eq!(client.decrypt(&message).unwrap_err(), SecureError::BadSignature);
    }

    #[test]
    fn a_message_from_another_channel_is_refused() {
        let (mut client, _) = pair();
        let mut stranger = SecureChannel::new(&[0x33; 32], &[0x44; 32]);
        let message = stranger.encrypt(b"hi").unwrap();
        assert_eq!(client.decrypt(&message).unwrap_err(), SecureError::BadSignature);
    }

    #[test]
    fn changing_any_single_byte_is_detected() {
        let (mut client, mut server) = pair();
        let message = client.encrypt(b"do not touch").unwrap();
        for index in 0..message.len() {
            let mut damaged = message.clone();
            damaged[index] ^= 0x01;
            assert!(server.decrypt(&damaged).is_err(), "byte {index} was changed without notice");
        }
        // After all those attempts the genuine message still works: failures change nothing.
        assert_eq!(server.decrypt(&message).unwrap(), b"do not touch");
    }

    #[test]
    fn truncated_or_garbage_input_is_an_error_not_a_panic() {
        let (mut client, mut server) = pair();
        let message = client.encrypt(b"payload").unwrap();
        for length in 0..message.len() {
            assert!(server.decrypt(&message[..length]).is_err(), "length {length}");
        }
        for garbage in [&[][..], &[0xff; 40][..], &[0x0a, 0xff][..]] {
            assert!(server.decrypt(garbage).is_err());
        }
    }

    /// Builds a correctly signed secure message with a header that differs from the normal one.
    fn forged(channel_key: &[u8; 32], edit: impl FnOnce(&mut Header, &mut Vec<u8>)) -> Vec<u8> {
        let keys = DirectionKeys::derive(channel_key);
        let iv = [7u8; IV_BYTES];
        let payload =
            DeviceToDeviceMessage { message: Some(Bytes::from_static(b"x")), sequence_number: Some(1) }.encode_to_vec();
        let mut body =
            cbc::Encryptor::<Aes256>::new(&keys.encryption.into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(&payload);
        let mut header = Header {
            signature_scheme: SigScheme::HmacSha256 as i32,
            encryption_scheme: EncScheme::Aes256Cbc as i32,
            verification_key_id: None,
            decryption_key_id: None,
            iv: Some(iv.to_vec()),
            public_metadata: Some(
                GcmMetadata { r#type: Type::DeviceToDeviceMessage as i32, version: Some(PROTOCOL_VERSION) }
                    .encode_to_vec(),
            ),
            associated_data_length: None,
        };
        edit(&mut header, &mut body);
        let header_and_body = HeaderAndBody { header, body: body.into() }.encode_to_vec();
        let signature = hmac_sha256(&keys.signing, &header_and_body).to_vec();
        SecureMessage { header_and_body: header_and_body.into(), signature: signature.into() }.encode_to_vec()
    }

    #[test]
    fn a_correctly_signed_message_with_a_wrong_header_is_still_refused() {
        let key = [0x11u8; 32];
        type Edit = Box<dyn FnOnce(&mut Header, &mut Vec<u8>)>;
        let receive = |edit: Edit| {
            let mut server = SecureChannel::new(&[0x22; 32], &key);
            server.decrypt(&forged(&key, edit))
        };

        // Control: the unedited forgery is accepted, so the refusals below come from the edits.
        assert_eq!(receive(Box::new(|_, _| {})).unwrap(), b"x");

        let cases: Vec<(&str, Edit)> = vec![
            ("signature scheme", Box::new(|h, _| h.signature_scheme = SigScheme::EcdsaP256Sha256 as i32)),
            ("encryption scheme", Box::new(|h, _| h.encryption_scheme = EncScheme::None as i32)),
            ("short iv", Box::new(|h, _| h.iv = Some(vec![0; 8]))),
            ("missing iv", Box::new(|h, _| h.iv = None)),
            ("missing metadata", Box::new(|h, _| h.public_metadata = None)),
            ("garbage metadata", Box::new(|h, _| h.public_metadata = Some(vec![0xff, 0xff]))),
            (
                "wrong metadata type",
                Box::new(|h, _| {
                    h.public_metadata = Some(
                        GcmMetadata { r#type: Type::TxPing as i32, version: Some(PROTOCOL_VERSION) }.encode_to_vec(),
                    )
                }),
            ),
            (
                "wrong metadata version",
                Box::new(|h, _| {
                    h.public_metadata = Some(
                        GcmMetadata { r#type: Type::DeviceToDeviceMessage as i32, version: Some(2) }.encode_to_vec(),
                    )
                }),
            ),
            ("body not a multiple of the block size", Box::new(|_, b| b.truncate(b.len() - 1))),
        ];
        for (name, edit) in cases {
            assert!(receive(edit).is_err(), "{name} should be refused");
        }
    }

    #[test]
    fn exhausted_sequence_numbers_end_the_channel() {
        let (mut client, _) = pair();
        client.last_sent = i32::MAX;
        assert_eq!(client.encrypt(b"x").unwrap_err(), SecureError::SequenceExhausted);
    }

    #[test]
    fn the_debug_output_shows_no_key_material() {
        let (client, _) = pair();
        let shown = format!("{client:?}");
        assert!(shown.contains("SecureChannel") && !shown.contains("17") && !shown.contains("encryption"));
    }
}
