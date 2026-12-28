// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The UKEY2 handshake (Google's authenticated Diffie-Hellman key exchange) in both roles.
//!
//! Three messages: the client sends `ClientInit` (a commitment to its public key and the protocol it
//! wants), the server answers `ServerInit` (its public key), and the client ends with `ClientFinish`
//! (its public key, which must match the commitment). Both sides then derive the same 32-byte
//! authentication string, from which a four-digit PIN is made for the users to compare, and the keys
//! of the secure channel. Without that comparison the exchange protects against eavesdroppers but not
//! against someone sitting in the middle.
//!
//! This module only transforms messages: it reads and writes no sockets. Each message is the
//! serialized `Ukey2Message`, without the length prefix that the framing layer adds. Only the
//! `P256_SHA512` cipher is supported, which is what the phones offer first.

use std::fmt;

use p256::{PublicKey, SecretKey};
use prost::Message;
use sha2::{Digest, Sha512};

use super::crypto::{
    self, decode_public_key, encode_public_key, generate_key_pair, hkdf, shared_secret, CryptoError, D2D_SALT,
    NEXT_PROTOCOL, UKEY2_AUTH_SALT, UKEY2_NEXT_SALT,
};
use super::proto::securegcm::ukey2_alert::AlertType;
use super::proto::securegcm::ukey2_client_init::CipherCommitment;
use super::proto::securegcm::ukey2_message::Type as MessageType;
use super::proto::securegcm::{
    Ukey2Alert, Ukey2ClientFinished, Ukey2ClientInit, Ukey2HandshakeCipher, Ukey2Message, Ukey2ServerInit,
};
use super::secure::SecureChannel;

const VERSION: i32 = 1;
const RANDOM_BYTES: usize = 32;
const COMMITMENT_BYTES: usize = 64;

/// Why a handshake step failed. Most failures map to an alert that should be sent to the peer before
/// the connection is closed (see [`Ukey2Error::alert_type`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ukey2Error {
    BadMessage,
    BadMessageType,
    IncorrectMessage,
    BadMessageData,
    BadVersion,
    BadRandom,
    BadHandshakeCipher,
    BadNextProtocol,
    BadPublicKey,
    /// The key in `ClientFinish` is not the one `ClientInit` committed to: someone tampered with the
    /// exchange. The specification says to terminate without an alert.
    CommitmentMismatch,
    /// The peer sent an alert and ended the handshake.
    PeerAlert(Option<String>),
    /// Randomness was unavailable.
    Internal,
}

impl Ukey2Error {
    /// The alert to send to the peer, if the specification defines one for this failure.
    pub fn alert_type(&self) -> Option<AlertType> {
        Some(match self {
            Self::BadMessage => AlertType::BadMessage,
            Self::BadMessageType => AlertType::BadMessageType,
            Self::IncorrectMessage => AlertType::IncorrectMessage,
            Self::BadMessageData => AlertType::BadMessageData,
            Self::BadVersion => AlertType::BadVersion,
            Self::BadRandom => AlertType::BadRandom,
            Self::BadHandshakeCipher => AlertType::BadHandshakeCipher,
            Self::BadNextProtocol => AlertType::BadNextProtocol,
            Self::BadPublicKey => AlertType::BadPublicKey,
            Self::Internal => AlertType::InternalError,
            Self::CommitmentMismatch | Self::PeerAlert(_) => return None,
        })
    }
}

impl fmt::Display for Ukey2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerAlert(Some(text)) => write!(f, "the peer ended the handshake: {text}"),
            Self::PeerAlert(None) => f.write_str("the peer ended the handshake"),
            Self::CommitmentMismatch => f.write_str("the client's key does not match its commitment"),
            other => write!(f, "UKEY2 handshake failed: {other:?}"),
        }
    }
}

impl std::error::Error for Ukey2Error {}

impl From<CryptoError> for Ukey2Error {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Random => Self::Internal,
            CryptoError::InvalidPublicKey => Self::BadPublicKey,
        }
    }
}

/// The serialized `Ukey2Message` for an alert, to send before closing the connection.
pub fn alert_message(alert: AlertType) -> Vec<u8> {
    let body = Ukey2Alert { r#type: Some(alert as i32), error_message: None }.encode_to_vec();
    Ukey2Message { message_type: Some(MessageType::Alert as i32), message_data: Some(body) }.encode_to_vec()
}

/// A finished handshake: what both users compare, and the channel for everything that follows.
#[derive(Debug)]
pub struct Session {
    auth_string: [u8; 32],
    pub channel: SecureChannel,
}

impl Session {
    /// The four digits both users must compare. If they differ, someone is in the middle: refuse.
    pub fn pin(&self) -> String {
        crypto::pin(&self.auth_string)
    }
}

/// Everything derived from the shared secret and the first two messages.
struct Derived {
    auth_string: [u8; 32],
    client_key: [u8; 32],
    server_key: [u8; 32],
}

/// `first_client_message` and `first_server_message` are the serialized `Ukey2Message`s of
/// `ClientInit` and `ServerInit` exactly as they travelled.
fn derive(secret: &SecretKey, peer: &PublicKey, first_client_message: &[u8], first_server_message: &[u8]) -> Derived {
    let shared = shared_secret(secret, peer);
    let transcript = [first_client_message, first_server_message].concat();
    let auth_string = hkdf(&shared, UKEY2_AUTH_SALT, &transcript);
    let master = hkdf(&shared, UKEY2_NEXT_SALT, &transcript);
    Derived {
        auth_string,
        client_key: hkdf(&master, &D2D_SALT, b"client"),
        server_key: hkdf(&master, &D2D_SALT, b"server"),
    }
}

/// The longest text of a peer's alert that is kept.
const MAX_ALERT_CHARS: usize = 200;

/// Opens a `Ukey2Message` and returns its data, checking that it is the type we expect now.
fn open(bytes: &[u8], expected: MessageType) -> Result<Vec<u8>, Ukey2Error> {
    let message = Ukey2Message::decode(bytes).map_err(|_| Ukey2Error::BadMessage)?;
    let kind = message.message_type.ok_or(Ukey2Error::BadMessageType)?;
    let known = MessageType::try_from(kind).map_err(|_| Ukey2Error::BadMessageType)?;
    let data = message.message_data.ok_or(Ukey2Error::BadMessageData)?;

    match known {
        MessageType::Alert => {
            let alert = Ukey2Alert::decode(data.as_slice()).ok();
            // The peer's words reach the log and the error shown, before anything is authenticated: kept short and
            // printable.
            let text =
                alert.and_then(|alert| alert.error_message).map(|text| crate::peer_text::clean(&text, MAX_ALERT_CHARS));
            Err(Ukey2Error::PeerAlert(text.filter(|text| !text.is_empty())))
        }
        MessageType::UnknownDoNotUse => Err(Ukey2Error::BadMessageType),
        _ if known != expected => Err(Ukey2Error::IncorrectMessage),
        _ => Ok(data),
    }
}

fn wrap(kind: MessageType, data: Vec<u8>) -> Vec<u8> {
    Ukey2Message { message_type: Some(kind as i32), message_data: Some(data) }.encode_to_vec()
}

/// The initiating side (the sender of the files).
pub struct Client {
    secret: SecretKey,
    first_message: Vec<u8>,
    finish_message: Vec<u8>,
}

impl Client {
    /// Starts the handshake and returns the `ClientInit` message to send.
    pub fn start() -> Result<(Self, Vec<u8>), Ukey2Error> {
        let (secret, public) = generate_key_pair()?;

        // The commitment is the hash of the `ClientFinish` message we will send at the end, so the key
        // is fixed before the server shows its own.
        let finish_message = wrap(
            MessageType::ClientFinish,
            Ukey2ClientFinished { public_key: Some(encode_public_key(&public)) }.encode_to_vec(),
        );
        let commitment = Sha512::digest(&finish_message).to_vec();

        let init = Ukey2ClientInit {
            version: Some(VERSION),
            random: Some(crypto::random::<RANDOM_BYTES>()?.to_vec()),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
                commitment: Some(commitment),
            }],
            next_protocol: Some(NEXT_PROTOCOL.to_string()),
        };
        let first_message = wrap(MessageType::ClientInit, init.encode_to_vec());
        Ok((Self { secret, first_message: first_message.clone(), finish_message }, first_message))
    }

    /// Takes the server's `ServerInit`, and returns the `ClientFinish` message to send together with
    /// the finished session.
    pub fn finish(self, server_init: &[u8]) -> Result<(Vec<u8>, Session), Ukey2Error> {
        let data = open(server_init, MessageType::ServerInit)?;
        let init = Ukey2ServerInit::decode(data.as_slice()).map_err(|_| Ukey2Error::BadMessageData)?;
        if init.version != Some(VERSION) {
            return Err(Ukey2Error::BadVersion);
        }
        if init.random.as_ref().map(Vec::len) != Some(RANDOM_BYTES) {
            return Err(Ukey2Error::BadRandom);
        }
        // We offered only one cipher, so the server must have chosen it.
        if init.handshake_cipher != Some(Ukey2HandshakeCipher::P256Sha512 as i32) {
            return Err(Ukey2Error::BadHandshakeCipher);
        }
        let server_key = decode_public_key(init.public_key.as_deref().ok_or(Ukey2Error::BadPublicKey)?)?;

        let derived = derive(&self.secret, &server_key, &self.first_message, server_init);
        let session = Session {
            auth_string: derived.auth_string,
            channel: SecureChannel::new(&derived.client_key, &derived.server_key),
        };
        Ok((self.finish_message, session))
    }
}

/// The accepting side (the receiver of the files).
pub struct Server {
    secret: SecretKey,
    first_client_message: Vec<u8>,
    first_server_message: Vec<u8>,
    commitment: Vec<u8>,
}

impl Server {
    /// Checks the client's `ClientInit` and returns the `ServerInit` message to answer with.
    pub fn accept(client_init: &[u8]) -> Result<(Self, Vec<u8>), Ukey2Error> {
        let data = open(client_init, MessageType::ClientInit)?;
        let init = Ukey2ClientInit::decode(data.as_slice()).map_err(|_| Ukey2Error::BadMessageData)?;
        if init.version != Some(VERSION) {
            return Err(Ukey2Error::BadVersion);
        }
        if init.random.as_ref().map(Vec::len) != Some(RANDOM_BYTES) {
            return Err(Ukey2Error::BadRandom);
        }
        let commitment = init
            .cipher_commitments
            .iter()
            .find(|entry| entry.handshake_cipher == Some(Ukey2HandshakeCipher::P256Sha512 as i32))
            .ok_or(Ukey2Error::BadHandshakeCipher)?
            .commitment
            .clone()
            .filter(|commitment| commitment.len() == COMMITMENT_BYTES)
            .ok_or(Ukey2Error::BadMessageData)?;
        if init.next_protocol.as_deref() != Some(NEXT_PROTOCOL) {
            return Err(Ukey2Error::BadNextProtocol);
        }

        let (secret, public) = generate_key_pair()?;
        let server_init = Ukey2ServerInit {
            version: Some(VERSION),
            random: Some(crypto::random::<RANDOM_BYTES>()?.to_vec()),
            handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
            public_key: Some(encode_public_key(&public)),
        };
        let first_server_message = wrap(MessageType::ServerInit, server_init.encode_to_vec());
        let server = Self {
            secret,
            first_client_message: client_init.to_vec(),
            first_server_message: first_server_message.clone(),
            commitment,
        };
        Ok((server, first_server_message))
    }

    /// Takes the client's `ClientFinish`, checks it against the commitment, and returns the finished
    /// session.
    pub fn finish(self, client_finish: &[u8]) -> Result<Session, Ukey2Error> {
        // The commitment ties the client to the key it announced before it saw ours. Both values are
        // public, so a plain comparison is enough.
        if Sha512::digest(client_finish).as_slice() != self.commitment.as_slice() {
            return Err(Ukey2Error::CommitmentMismatch);
        }
        let data = open(client_finish, MessageType::ClientFinish)?;
        let finished = Ukey2ClientFinished::decode(data.as_slice()).map_err(|_| Ukey2Error::BadMessageData)?;
        let client_key = decode_public_key(finished.public_key.as_deref().ok_or(Ukey2Error::BadPublicKey)?)?;

        let derived = derive(&self.secret, &client_key, &self.first_client_message, &self.first_server_message);
        Ok(Session {
            auth_string: derived.auth_string,
            channel: SecureChannel::new(&derived.server_key, &derived.client_key),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs a whole handshake in memory and returns both sessions.
    fn handshake() -> (Session, Session) {
        let (client, client_init) = Client::start().unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        let (client_finish, client_session) = client.finish(&server_init).unwrap();
        let server_session = server.finish(&client_finish).unwrap();
        (client_session, server_session)
    }

    fn client_init_fields(edit: impl FnOnce(&mut Ukey2ClientInit)) -> Vec<u8> {
        let (_, message) = Client::start().unwrap();
        let data = open(&message, MessageType::ClientInit).unwrap();
        let mut init = Ukey2ClientInit::decode(data.as_slice()).unwrap();
        edit(&mut init);
        wrap(MessageType::ClientInit, init.encode_to_vec())
    }

    fn server_init_fields(edit: impl FnOnce(&mut Ukey2ServerInit)) -> (Client, Vec<u8>) {
        let (client, client_init) = Client::start().unwrap();
        let (_, server_init) = Server::accept(&client_init).unwrap();
        let data = open(&server_init, MessageType::ServerInit).unwrap();
        let mut init = Ukey2ServerInit::decode(data.as_slice()).unwrap();
        edit(&mut init);
        (client, wrap(MessageType::ServerInit, init.encode_to_vec()))
    }

    // --- the handshake works ---

    #[test]
    fn both_sides_end_with_the_same_authentication_string_and_pin() {
        let (client, server) = handshake();
        assert_eq!(client.auth_string, server.auth_string);
        assert_eq!(client.pin(), server.pin());
        assert_eq!(client.pin().len(), 4);
        assert!(client.pin().chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn the_session_channels_carry_data_in_both_directions() {
        let (mut client, mut server) = handshake();
        let to_server = client.channel.encrypt(b"introduction").unwrap();
        assert_eq!(server.channel.decrypt(&to_server).unwrap(), b"introduction");
        let to_client = server.channel.encrypt(b"accepted").unwrap();
        assert_eq!(client.channel.decrypt(&to_client).unwrap(), b"accepted");
        // And again, to show the sequence numbers advance on both sides.
        let second = client.channel.encrypt(b"chunk").unwrap();
        assert_eq!(server.channel.decrypt(&second).unwrap(), b"chunk");
    }

    #[test]
    fn every_handshake_gets_different_secrets() {
        let (first, _) = handshake();
        let (second, _) = handshake();
        assert_ne!(first.auth_string, second.auth_string);
    }

    #[test]
    fn a_session_from_one_handshake_cannot_read_another() {
        let (mut client_a, _) = handshake();
        let (_, mut server_b) = handshake();
        let message = client_a.channel.encrypt(b"secret").unwrap();
        assert!(server_b.channel.decrypt(&message).is_err());
    }

    // --- someone in the middle ---

    #[test]
    fn a_man_in_the_middle_ends_up_with_different_authentication_strings_on_each_side() {
        // The attacker runs one handshake as a server towards the client, and another as a client
        // towards the server, relaying data. The two halves cannot share an authentication string.
        let (client, client_init) = Client::start().unwrap();
        let (mitm_as_server, init_for_client) = Server::accept(&client_init).unwrap();
        let (client_finish, client_session) = client.finish(&init_for_client).unwrap();
        let mitm_towards_client = mitm_as_server.finish(&client_finish).unwrap();

        let (mitm_as_client, init_for_server) = Client::start().unwrap();
        let (server, server_init) = Server::accept(&init_for_server).unwrap();
        let (finish_for_server, mitm_towards_server) = mitm_as_client.finish(&server_init).unwrap();
        let server_session = server.finish(&finish_for_server).unwrap();

        assert_eq!(client_session.auth_string, mitm_towards_client.auth_string);
        assert_eq!(server_session.auth_string, mitm_towards_server.auth_string);
        assert_ne!(
            client_session.auth_string, server_session.auth_string,
            "the users would see different PINs and refuse the connection"
        );
    }

    #[test]
    fn a_substituted_key_in_the_last_message_breaks_the_commitment() {
        let (client, client_init) = Client::start().unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        let (_genuine_finish, _) = client.finish(&server_init).unwrap();

        // The attacker replaces the client's final message with one carrying its own key.
        let (_, attacker_public) = generate_key_pair().unwrap();
        let forged = wrap(
            MessageType::ClientFinish,
            Ukey2ClientFinished { public_key: Some(encode_public_key(&attacker_public)) }.encode_to_vec(),
        );
        assert_eq!(server.finish(&forged).err(), Some(Ukey2Error::CommitmentMismatch));
    }

    #[test]
    fn any_change_to_the_last_message_is_detected() {
        let (client, client_init) = Client::start().unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        let (finish, _) = client.finish(&server_init).unwrap();
        for index in 0..finish.len() {
            let mut damaged = finish.clone();
            damaged[index] ^= 0x01;
            // The server is consumed by `finish`, so give each attempt its own copy of the state.
            let attempt = Server {
                secret: server.secret.clone(),
                first_client_message: server.first_client_message.clone(),
                first_server_message: server.first_server_message.clone(),
                commitment: server.commitment.clone(),
            };
            assert!(attempt.finish(&damaged).is_err(), "byte {index}");
        }
    }

    // --- what the server refuses ---

    #[test]
    fn the_server_refuses_a_client_init_with_the_right_alert() {
        let refuse = |bytes: Vec<u8>| Server::accept(&bytes).err().expect("refused");

        assert_eq!(refuse(b"not a protobuf message \xff".to_vec()), Ukey2Error::BadMessage);
        assert_eq!(refuse(wrap(MessageType::ServerInit, vec![])), Ukey2Error::IncorrectMessage);
        assert_eq!(refuse(wrap(MessageType::ClientInit, vec![0xff, 0xff])), Ukey2Error::BadMessageData);
        assert_eq!(refuse(client_init_fields(|init| init.version = Some(2))), Ukey2Error::BadVersion);
        assert_eq!(refuse(client_init_fields(|init| init.version = None)), Ukey2Error::BadVersion);
        assert_eq!(refuse(client_init_fields(|init| init.random = Some(vec![0; 31]))), Ukey2Error::BadRandom);
        assert_eq!(refuse(client_init_fields(|init| init.random = None)), Ukey2Error::BadRandom);
        assert_eq!(refuse(client_init_fields(|init| init.cipher_commitments.clear())), Ukey2Error::BadHandshakeCipher);
        assert_eq!(
            refuse(client_init_fields(|init| {
                init.cipher_commitments[0].handshake_cipher = Some(Ukey2HandshakeCipher::Curve25519Sha512 as i32)
            })),
            Ukey2Error::BadHandshakeCipher,
            "only P256_SHA512 is supported"
        );
        assert_eq!(
            refuse(client_init_fields(|init| init.cipher_commitments[0].commitment = Some(vec![0; 32]))),
            Ukey2Error::BadMessageData
        );
        assert_eq!(
            refuse(client_init_fields(|init| init.next_protocol = Some("AES_256_GCM_SIV".into()))),
            Ukey2Error::BadNextProtocol
        );
        assert_eq!(refuse(client_init_fields(|init| init.next_protocol = None)), Ukey2Error::BadNextProtocol);
    }

    #[test]
    fn the_server_picks_the_supported_cipher_among_several() {
        let init = client_init_fields(|init| {
            let supported = init.cipher_commitments[0].clone();
            init.cipher_commitments.insert(
                0,
                CipherCommitment {
                    handshake_cipher: Some(Ukey2HandshakeCipher::Curve25519Sha512 as i32),
                    commitment: Some(vec![0; 64]),
                },
            );
            init.cipher_commitments.push(supported);
        });
        assert!(Server::accept(&init).is_ok());
    }

    // --- what the client refuses ---

    #[test]
    fn the_client_refuses_a_server_init_with_the_right_alert() {
        let refuse = |(client, bytes): (Client, Vec<u8>)| client.finish(&bytes).expect_err("refused");

        assert_eq!(refuse(server_init_fields(|init| init.version = Some(2))), Ukey2Error::BadVersion);
        assert_eq!(refuse(server_init_fields(|init| init.random = Some(vec![0; 16]))), Ukey2Error::BadRandom);
        assert_eq!(
            refuse(server_init_fields(
                |init| init.handshake_cipher = Some(Ukey2HandshakeCipher::Curve25519Sha512 as i32)
            )),
            Ukey2Error::BadHandshakeCipher,
            "a cipher we did not offer"
        );
        assert_eq!(refuse(server_init_fields(|init| init.public_key = None)), Ukey2Error::BadPublicKey);
        assert_eq!(refuse(server_init_fields(|init| init.public_key = Some(vec![1, 2, 3]))), Ukey2Error::BadPublicKey);

        let (client, _) = Client::start().unwrap();
        assert_eq!(client.finish(&wrap(MessageType::ClientInit, vec![])).err(), Some(Ukey2Error::IncorrectMessage));
        let (client, _) = Client::start().unwrap();
        assert_eq!(client.finish(&[0xff, 0xff, 0xff]).err(), Some(Ukey2Error::BadMessage));
    }

    // --- alerts ---

    #[test]
    fn an_alert_from_the_peer_ends_the_handshake() {
        let alert = alert_message(AlertType::BadVersion);
        let (client, _) = Client::start().unwrap();
        assert_eq!(client.finish(&alert).err(), Some(Ukey2Error::PeerAlert(None)));
        assert_eq!(Server::accept(&alert).err(), Some(Ukey2Error::PeerAlert(None)));
    }

    #[test]
    fn an_alert_message_decodes_as_an_alert_of_the_right_kind() {
        let message = Ukey2Message::decode(alert_message(AlertType::BadRandom).as_slice()).unwrap();
        assert_eq!(message.message_type, Some(MessageType::Alert as i32));
        let alert = Ukey2Alert::decode(message.message_data.unwrap().as_slice()).unwrap();
        assert_eq!(alert.r#type, Some(AlertType::BadRandom as i32));
    }

    #[test]
    fn failures_map_to_the_alerts_the_specification_defines() {
        assert_eq!(Ukey2Error::BadVersion.alert_type(), Some(AlertType::BadVersion));
        assert_eq!(Ukey2Error::BadNextProtocol.alert_type(), Some(AlertType::BadNextProtocol));
        assert_eq!(Ukey2Error::Internal.alert_type(), Some(AlertType::InternalError));
        assert_eq!(Ukey2Error::CommitmentMismatch.alert_type(), None, "terminate without an alert");
        assert_eq!(Ukey2Error::PeerAlert(None).alert_type(), None, "answering an alert is pointless");
    }

    // --- the derivation ---

    #[test]
    fn the_keys_depend_on_the_whole_transcript() {
        let (secret_a, public_a) = generate_key_pair().unwrap();
        let (secret_b, public_b) = generate_key_pair().unwrap();
        let base = derive(&secret_a, &public_b, b"client init", b"server init");
        let same = derive(&secret_b, &public_a, b"client init", b"server init");
        assert_eq!(base.auth_string, same.auth_string, "both sides derive the same values");
        assert_eq!(base.client_key, same.client_key);
        assert_eq!(base.server_key, same.server_key);
        assert_ne!(base.client_key, base.server_key, "each direction has its own key");

        for (client_message, server_message) in
            [(&b"client inif"[..], &b"server init"[..]), (b"client init", b"server inif")]
        {
            let changed = derive(&secret_a, &public_b, client_message, server_message);
            assert_ne!(changed.auth_string, base.auth_string);
            assert_ne!(changed.client_key, base.client_key);
            assert_ne!(changed.server_key, base.server_key);
        }
    }
}
