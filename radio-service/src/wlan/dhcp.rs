// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! A DHCP client's messages (RFC 2131, options from RFC 2132): DISCOVER and REQUEST written, OFFER, ACK and NAK read.
//! Only what the client uses is read: the address offered, the server's identifier, the lease, the subnet mask and
//! the router. Options are walked with every length checked; an option repeated keeps its first value.

use std::net::Ipv4Addr;
use std::time::Duration;

use super::Mac;

pub const CLIENT_PORT: u16 = 68;
pub const SERVER_PORT: u16 = 67;
/// BOOTP's fixed part, then the magic cookie.
const FIXED: usize = 236;
const COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const ACK: u8 = 5;
pub const NAK: u8 = 6;

const OPT_PAD: u8 = 0;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE: u8 = 51;
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAMETERS: u8 = 55;
const OPT_RENEWAL: u8 = 58;
const OPT_END: u8 = 255;

/// What a server's message says, as far as the client reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub kind: u8,
    pub xid: u32,
    /// `yiaddr`: the address offered or given.
    pub address: Ipv4Addr,
    pub server: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub lease: Option<Duration>,
    pub renewal: Option<Duration>,
}

/// A server's message to the client `own` for the exchange `xid`: BOOTREPLY, Ethernet hardware addresses, the client's
/// own `chaddr`, the magic cookie and a message type; anything else is `None`.
pub fn parse_reply(bytes: &[u8], own: Mac, xid: u32) -> Option<Reply> {
    if bytes.len() < FIXED + COOKIE.len() || bytes[0] != 2 || bytes[1] != 1 || bytes[2] != 6 {
        return None;
    }
    if u32::from_be_bytes(bytes[4..8].try_into().ok()?) != xid
        || bytes[28..34] != own
        || bytes[FIXED..FIXED + 4] != COOKIE
    {
        return None;
    }
    let ip = |b: &[u8]| -> Option<Ipv4Addr> { (b.len() == 4).then(|| Ipv4Addr::new(b[0], b[1], b[2], b[3])) };
    let mut reply = Reply {
        kind: 0,
        xid,
        address: ip(&bytes[16..20])?,
        server: None,
        mask: None,
        router: None,
        lease: None,
        renewal: None,
    };
    let seconds =
        |b: &[u8]| -> Option<Duration> { Some(Duration::from_secs(u64::from(u32::from_be_bytes(b.try_into().ok()?)))) };
    let mut options = &bytes[FIXED + 4..];
    while let Some((&code, rest)) = options.split_first() {
        match code {
            OPT_PAD => {
                options = rest;
                continue;
            }
            OPT_END => break,
            _ => {}
        }
        let (&len, rest) = rest.split_first()?;
        let value = rest.get(..usize::from(len))?;
        options = &rest[usize::from(len)..];
        match code {
            OPT_MESSAGE_TYPE if reply.kind == 0 && value.len() == 1 => reply.kind = value[0],
            OPT_SERVER_ID if reply.server.is_none() => reply.server = ip(value),
            OPT_SUBNET_MASK if reply.mask.is_none() => reply.mask = ip(value),
            // A list of routers: the first.
            OPT_ROUTER if reply.router.is_none() && value.len() >= 4 => reply.router = ip(&value[..4]),
            OPT_LEASE if reply.lease.is_none() => reply.lease = seconds(value),
            OPT_RENEWAL if reply.renewal.is_none() => reply.renewal = seconds(value),
            _ => {}
        }
    }
    matches!(reply.kind, OFFER | ACK | NAK).then_some(reply)
}

/// A client's message: DISCOVER, or REQUEST for `requested` from `server` (selecting an offer), or a renewal (with
/// `ciaddr` set and neither option).
pub struct Message {
    pub kind: u8,
    pub xid: u32,
    pub own: Mac,
    /// Seconds since the client began.
    pub secs: u16,
    pub ciaddr: Option<Ipv4Addr>,
    pub requested: Option<Ipv4Addr>,
    pub server: Option<Ipv4Addr>,
}

impl Message {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; FIXED];
        b[0] = 1;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&self.xid.to_be_bytes());
        b[8..10].copy_from_slice(&self.secs.to_be_bytes());
        if self.ciaddr.is_none() {
            // Broadcast flag: the client has no address to be answered at yet.
            b[10] = 0x80;
        }
        if let Some(ciaddr) = self.ciaddr {
            b[12..16].copy_from_slice(&ciaddr.octets());
        }
        b[28..34].copy_from_slice(&self.own);
        b.extend_from_slice(&COOKIE);
        b.extend_from_slice(&[OPT_MESSAGE_TYPE, 1, self.kind]);
        if let Some(requested) = self.requested {
            b.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
            b.extend_from_slice(&requested.octets());
        }
        if let Some(server) = self.server {
            b.extend_from_slice(&[OPT_SERVER_ID, 4]);
            b.extend_from_slice(&server.octets());
        }
        b.extend_from_slice(&[OPT_PARAMETERS, 3, OPT_SUBNET_MASK, OPT_ROUTER, OPT_LEASE]);
        b.push(OPT_END);
        // BOOTP's minimum message (300 bytes), which some servers expect.
        b.resize(b.len().max(300), 0);
        b
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A server's reply, as a phone's hotspot sends it.
    pub fn reply(kind: u8, xid: u32, own: Mac, address: Ipv4Addr, server: Ipv4Addr, lease_secs: u32) -> Vec<u8> {
        let mut b = vec![0u8; FIXED];
        b[0] = 2;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&xid.to_be_bytes());
        b[16..20].copy_from_slice(&address.octets());
        b[28..34].copy_from_slice(&own);
        b.extend_from_slice(&COOKIE);
        b.extend_from_slice(&[OPT_MESSAGE_TYPE, 1, kind, OPT_PAD]);
        b.extend_from_slice(&[OPT_SERVER_ID, 4]);
        b.extend_from_slice(&server.octets());
        b.extend_from_slice(&[OPT_SUBNET_MASK, 4, 255, 255, 255, 0]);
        b.extend_from_slice(&[OPT_ROUTER, 8]);
        b.extend_from_slice(&server.octets());
        b.extend_from_slice(&[1, 1, 1, 1]);
        b.extend_from_slice(&[OPT_LEASE, 4]);
        b.extend_from_slice(&lease_secs.to_be_bytes());
        b.push(OPT_END);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: Mac = [2, 0, 0, 0, 0, 9];

    #[test]
    fn an_offer_is_read_as_a_hotspot_writes_it() {
        let bytes =
            testing::reply(OFFER, 77, OWN, Ipv4Addr::new(192, 168, 49, 23), Ipv4Addr::new(192, 168, 49, 1), 3600);
        let reply = parse_reply(&bytes, OWN, 77).unwrap();
        assert_eq!(reply.kind, OFFER);
        assert_eq!(reply.address, Ipv4Addr::new(192, 168, 49, 23));
        assert_eq!(reply.server, Some(Ipv4Addr::new(192, 168, 49, 1)));
        assert_eq!(reply.mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(reply.router, Some(Ipv4Addr::new(192, 168, 49, 1)));
        assert_eq!(reply.lease, Some(Duration::from_secs(3600)));
        // Another exchange, another client, or a request is not for us.
        assert_eq!(parse_reply(&bytes, OWN, 78), None);
        assert_eq!(parse_reply(&bytes, [2, 0, 0, 0, 0, 8], 77), None);
        let mut request = bytes.clone();
        request[0] = 1;
        assert_eq!(parse_reply(&request, OWN, 77), None);
    }

    #[test]
    fn options_that_run_past_the_end_are_refused() {
        let mut bytes = testing::reply(ACK, 1, OWN, Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 60);
        bytes.pop();
        bytes.extend_from_slice(&[OPT_ROUTER, 200, 1, 2]);
        assert_eq!(parse_reply(&bytes, OWN, 1), None);
        // Without a message type it is no DHCP reply.
        let mut plain = testing::reply(ACK, 1, OWN, Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 60);
        plain[FIXED + 6] = 9;
        assert_eq!(parse_reply(&plain, OWN, 1), None);
    }

    #[test]
    fn a_request_names_the_offer_it_takes() {
        let message = Message {
            kind: REQUEST,
            xid: 5,
            own: OWN,
            secs: 1,
            ciaddr: None,
            requested: Some(Ipv4Addr::new(10, 0, 0, 2)),
            server: Some(Ipv4Addr::new(10, 0, 0, 1)),
        };
        let bytes = message.to_bytes();
        assert!(bytes.len() >= 300);
        assert_eq!((bytes[0], bytes[10]), (1, 0x80));
        assert_eq!(&bytes[28..34], &OWN);
        let options = &bytes[FIXED + 4..];
        assert_eq!(&options[..3], &[OPT_MESSAGE_TYPE, 1, REQUEST]);
        assert_eq!(&options[3..9], &[OPT_REQUESTED_IP, 4, 10, 0, 0, 2]);
        assert_eq!(&options[9..15], &[OPT_SERVER_ID, 4, 10, 0, 0, 1]);
    }
}
