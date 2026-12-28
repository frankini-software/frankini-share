// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Attribute Protocol and as much of GATT as Quick Share's "Weave" socket needs (Bluetooth Core 5.3, Vol 3
//! Parts F and G): a server holding a small attribute database (services, characteristics with their
//! declarations and client configuration descriptors) that answers a client's requests, and the requests and
//! answers a client uses to find a service, its characteristics, and to write and subscribe. Bytes only: the
//! link is [`crate::ble`]'s.

/// ATT opcodes.
pub mod op {
    pub const ERROR: u8 = 0x01;
    pub const MTU_REQ: u8 = 0x02;
    pub const MTU_RSP: u8 = 0x03;
    pub const FIND_INFO_REQ: u8 = 0x04;
    pub const FIND_INFO_RSP: u8 = 0x05;
    pub const FIND_BY_TYPE_REQ: u8 = 0x06;
    pub const FIND_BY_TYPE_RSP: u8 = 0x07;
    pub const READ_BY_TYPE_REQ: u8 = 0x08;
    pub const READ_BY_TYPE_RSP: u8 = 0x09;
    pub const READ_REQ: u8 = 0x0a;
    pub const READ_RSP: u8 = 0x0b;
    pub const READ_BLOB_REQ: u8 = 0x0c;
    pub const READ_BLOB_RSP: u8 = 0x0d;
    pub const READ_BY_GROUP_REQ: u8 = 0x10;
    pub const READ_BY_GROUP_RSP: u8 = 0x11;
    pub const WRITE_REQ: u8 = 0x12;
    pub const WRITE_RSP: u8 = 0x13;
    pub const NOTIFY: u8 = 0x1b;
    pub const INDICATE: u8 = 0x1d;
    pub const CONFIRM: u8 = 0x1e;
    pub const WRITE_CMD: u8 = 0x52;
}

/// ATT error codes used here.
pub mod error {
    pub const INVALID_HANDLE: u8 = 0x01;
    pub const READ_NOT_PERMITTED: u8 = 0x02;
    pub const WRITE_NOT_PERMITTED: u8 = 0x03;
    pub const INVALID_PDU: u8 = 0x04;
    pub const INVALID_OFFSET: u8 = 0x07;
    pub const REQUEST_NOT_SUPPORTED: u8 = 0x06;
    pub const NOT_FOUND: u8 = 0x0a;
    pub const INVALID_LENGTH: u8 = 0x0d;
    pub const UNSUPPORTED_GROUP: u8 = 0x10;
}

/// The default ATT MTU of an LE link, and the largest we offer.
pub const DEFAULT_MTU: u16 = 23;
pub const OUR_MTU: u16 = 517;

/// GATT attribute types.
pub const PRIMARY_SERVICE: u16 = 0x2800;
pub const CHARACTERISTIC: u16 = 0x2803;
pub const CLIENT_CONFIG: u16 = 0x2902;
pub const GAP_SERVICE: u16 = 0x1800;
pub const DEVICE_NAME: u16 = 0x2a00;

/// Characteristic properties.
pub mod prop {
    pub const READ: u8 = 0x02;
    pub const WRITE_NO_RESPONSE: u8 = 0x04;
    pub const WRITE: u8 = 0x08;
    pub const NOTIFY: u8 = 0x10;
    pub const INDICATE: u8 = 0x20;
}

/// Quick Share's Weave service and characteristics (Google's `ble_v2`): FEF3, write `...0101`, indicate `...0102`.
pub const WEAVE_SERVICE: u16 = 0xfef3;
pub const WEAVE_WRITE: u128 = 0x0000_0100_0004_1000_8000_001a_1100_0101;
pub const WEAVE_INDICATE: u128 = 0x0000_0100_0004_1000_8000_001a_1100_0102;

/// A UUID, 16-bit (on the Bluetooth base) or 128-bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Uuid {
    Short(u16),
    Long(u128),
}

const BASE: u128 = 0x0000_0000_0000_1000_8000_0080_5f9b_34fb;

impl Uuid {
    /// The 128-bit form.
    pub fn full(self) -> u128 {
        match self {
            Uuid::Short(u) => BASE | u128::from(u) << 96,
            Uuid::Long(u) => u,
        }
    }

    /// Over-the-air bytes: 2 for a 16-bit UUID, 16 (little-endian) otherwise.
    pub fn bytes(self) -> Vec<u8> {
        match self {
            Uuid::Short(u) => u.to_le_bytes().to_vec(),
            Uuid::Long(u) => u.to_le_bytes().to_vec(),
        }
    }

    pub fn from_bytes(b: &[u8]) -> Option<Uuid> {
        match b.len() {
            2 => Some(Uuid::Short(u16::from_le_bytes([b[0], b[1]]))),
            16 => Some(Uuid::Long(u128::from_le_bytes(b.try_into().ok()?))),
            _ => None,
        }
    }

    /// The same UUID whatever its form.
    pub fn is(self, other: Uuid) -> bool {
        self.full() == other.full()
    }
}

fn le16(p: &[u8], at: usize) -> Option<u16> {
    p.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// An Error Response to `request` about `handle`.
pub fn error_rsp(request: u8, handle: u16, code: u8) -> Vec<u8> {
    let mut p = vec![op::ERROR, request];
    p.extend_from_slice(&handle.to_le_bytes());
    p.push(code);
    p
}

// ---- Server ----

#[derive(Debug, Clone)]
struct Attribute {
    handle: u16,
    kind: Uuid,
    value: Vec<u8>,
    /// The characteristic properties that apply to the value (0 for declarations, which are read-only).
    props: u8,
    /// For a client configuration descriptor: the value handle it configures.
    configures: Option<u16>,
}

impl Attribute {
    /// Whether a client may read it: declarations and configuration descriptors, and values with the read
    /// property.
    fn readable(&self) -> bool {
        self.configures.is_some() || self.props == 0 || self.props & prop::READ != 0
    }
}

/// The attribute database of a GATT server.
#[derive(Debug, Clone, Default)]
pub struct Database {
    attributes: Vec<Attribute>,
}

impl Database {
    fn next_handle(&self) -> u16 {
        self.attributes.last().map_or(1, |a| a.handle + 1)
    }

    fn push(&mut self, kind: Uuid, value: Vec<u8>, props: u8, configures: Option<u16>) -> u16 {
        let handle = self.next_handle();
        self.attributes.push(Attribute { handle, kind, value, props, configures });
        handle
    }

    /// Starts a primary service.
    pub fn service(&mut self, uuid: Uuid) -> u16 {
        self.push(Uuid::Short(PRIMARY_SERVICE), uuid.bytes(), 0, None)
    }

    /// Adds a characteristic to the last service: its declaration, its value, and a client configuration
    /// descriptor if it notifies or indicates. Returns the value handle.
    pub fn characteristic(&mut self, uuid: Uuid, props: u8, value: &[u8]) -> u16 {
        let value_handle = self.next_handle() + 1;
        let mut declaration = vec![props];
        declaration.extend_from_slice(&value_handle.to_le_bytes());
        declaration.extend_from_slice(&uuid.bytes());
        self.push(Uuid::Short(CHARACTERISTIC), declaration, 0, None);
        self.push(uuid, value.to_vec(), props, None);
        if props & (prop::NOTIFY | prop::INDICATE) != 0 {
            self.push(Uuid::Short(CLIENT_CONFIG), vec![0, 0], prop::READ | prop::WRITE, Some(value_handle));
        }
        value_handle
    }

    /// The GAP service with the device name, and the Weave service; returns (write handle, indicate handle).
    pub fn weave(name: &str) -> (Database, u16, u16) {
        let mut db = Database::default();
        db.service(Uuid::Short(GAP_SERVICE));
        db.characteristic(Uuid::Short(DEVICE_NAME), prop::READ, name.as_bytes());
        db.service(Uuid::Short(WEAVE_SERVICE));
        let write = db.characteristic(Uuid::Long(WEAVE_WRITE), prop::WRITE | prop::WRITE_NO_RESPONSE, &[]);
        let indicate = db.characteristic(Uuid::Long(WEAVE_INDICATE), prop::READ | prop::INDICATE, &[]);
        (db, write, indicate)
    }

    fn get(&self, handle: u16) -> Option<&Attribute> {
        self.attributes.iter().find(|a| a.handle == handle)
    }

    /// The end handle of the group (service) starting at `start`.
    fn group_end(&self, start: u16) -> u16 {
        self.attributes
            .iter()
            .find(|a| a.handle > start && a.kind == Uuid::Short(PRIMARY_SERVICE))
            .map_or(0xffff, |a| a.handle - 1)
            .min(self.attributes.last().map_or(start, |a| a.handle).max(start))
    }

    /// The configuration descriptor's handle of a characteristic value.
    pub fn config_of(&self, value_handle: u16) -> Option<u16> {
        self.attributes.iter().find(|a| a.configures == Some(value_handle)).map(|a| a.handle)
    }
}

/// What a client did that the server's user hears about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Served {
    /// A write to a characteristic value (`acknowledged`: a Write Request, answered).
    Written {
        handle: u16,
        value: Vec<u8>,
        acknowledged: bool,
    },
    /// A client configuration written: notifications (bit 0) and indications (bit 1) for `handle`.
    Subscribed {
        handle: u16,
        bits: u16,
    },
    Mtu(u16),
    /// The client confirmed our indication.
    Confirmed,
}

/// A GATT server on one connection.
#[derive(Debug, Clone)]
pub struct Server {
    pub db: Database,
    pub mtu: u16,
    /// Whether the client has exchanged the MTU already.
    mtu_exchanged: bool,
}

impl Server {
    pub fn new(db: Database) -> Server {
        Server { db, mtu: DEFAULT_MTU, mtu_exchanged: false }
    }

    /// A PDU from the client: the answer to send, if any, and what happened.
    pub fn handle(&mut self, pdu: &[u8]) -> (Option<Vec<u8>>, Option<Served>) {
        let Some(&opcode) = pdu.first() else { return (None, None) };
        let mtu = usize::from(self.mtu);
        match opcode {
            op::MTU_REQ => {
                let Some(client) = le16(pdu, 1) else { return (Some(error_rsp(opcode, 0, error::INVALID_PDU)), None) };
                let mut rsp = vec![op::MTU_RSP];
                rsp.extend_from_slice(&OUR_MTU.to_le_bytes());
                // The exchange happens once per connection (Core Vol 3 Part F 3.4.2.1): a client asking again gets
                // our answer, and the MTU agreed first stays.
                if self.mtu_exchanged {
                    return (Some(rsp), None);
                }
                self.mtu_exchanged = true;
                self.mtu = client.clamp(DEFAULT_MTU, OUR_MTU);
                (Some(rsp), Some(Served::Mtu(self.mtu)))
            }
            op::FIND_INFO_REQ => {
                let (Some(start), Some(end)) = (le16(pdu, 1), le16(pdu, 3)) else {
                    return (Some(error_rsp(opcode, 0, error::INVALID_PDU)), None);
                };
                let found: Vec<&Attribute> =
                    self.db.attributes.iter().filter(|a| a.handle >= start && a.handle <= end).collect();
                let Some(first) = found.first() else {
                    return (Some(error_rsp(opcode, start, error::NOT_FOUND)), None);
                };
                let short = matches!(first.kind, Uuid::Short(_));
                let mut rsp = vec![op::FIND_INFO_RSP, if short { 1 } else { 2 }];
                for a in found.into_iter().take_while(|a| matches!(a.kind, Uuid::Short(_)) == short) {
                    let entry = [a.handle.to_le_bytes().to_vec(), a.kind.bytes()].concat();
                    if rsp.len() + entry.len() > mtu {
                        break;
                    }
                    rsp.extend_from_slice(&entry);
                }
                (Some(rsp), None)
            }
            op::FIND_BY_TYPE_REQ => {
                // Primary service discovery by UUID: (found handle, group end) of attributes of the 16-bit type
                // whose value is the one asked for.
                let (Some(start), Some(end), Some(kind)) = (le16(pdu, 1), le16(pdu, 3), le16(pdu, 5)) else {
                    return (Some(error_rsp(opcode, 0, error::INVALID_PDU)), None);
                };
                if start == 0 || start > end {
                    return (Some(error_rsp(opcode, start, error::INVALID_HANDLE)), None);
                }
                let value = &pdu[7..];
                let mut rsp = vec![op::FIND_BY_TYPE_RSP];
                for a in self.db.attributes.iter().filter(|a| {
                    a.handle >= start
                        && a.handle <= end
                        && a.kind == Uuid::Short(kind)
                        && Uuid::from_bytes(value).zip(Uuid::from_bytes(&a.value)).is_some_and(|(x, y)| x.is(y))
                }) {
                    if rsp.len() + 4 > mtu {
                        break;
                    }
                    let group_end = if kind == PRIMARY_SERVICE { self.db.group_end(a.handle) } else { a.handle };
                    rsp.extend_from_slice(&a.handle.to_le_bytes());
                    rsp.extend_from_slice(&group_end.to_le_bytes());
                }
                if rsp.len() == 1 {
                    return (Some(error_rsp(opcode, start, error::NOT_FOUND)), None);
                }
                (Some(rsp), None)
            }
            op::READ_BY_GROUP_REQ | op::READ_BY_TYPE_REQ => {
                let (Some(start), Some(end), Some(kind)) =
                    (le16(pdu, 1), le16(pdu, 3), pdu.get(5..).and_then(Uuid::from_bytes))
                else {
                    return (Some(error_rsp(opcode, 0, error::INVALID_PDU)), None);
                };
                if start == 0 || start > end {
                    return (Some(error_rsp(opcode, start, error::INVALID_HANDLE)), None);
                }
                let group = opcode == op::READ_BY_GROUP_REQ;
                if group && !kind.is(Uuid::Short(PRIMARY_SERVICE)) {
                    return (Some(error_rsp(opcode, start, error::UNSUPPORTED_GROUP)), None);
                }
                let matching: Vec<&Attribute> = self
                    .db
                    .attributes
                    .iter()
                    .filter(|a| a.handle >= start && a.handle <= end && a.kind.is(kind))
                    .collect();
                let Some(first) = matching.first() else {
                    return (Some(error_rsp(opcode, start, error::NOT_FOUND)), None);
                };
                if !group && !first.readable() {
                    return (Some(error_rsp(opcode, first.handle, error::READ_NOT_PERMITTED)), None);
                }
                // Consecutive entries of one length, the first's, up to the first one not readable: the client
                // asks again from the handle after the last one given (Core Vol 3 Part F 3.4.4.2), so none may be
                // skipped.
                let room = if group { mtu - 2 - 4 } else { mtu - 2 - 2 };
                let length = first.value.len().min(room).min(253);
                let mut rsp = vec![if group { op::READ_BY_GROUP_RSP } else { op::READ_BY_TYPE_RSP }, 0];
                for a in matching
                    .into_iter()
                    .take_while(|a| (group || a.readable()) && a.value.len().min(room).min(253) == length)
                {
                    let mut entry = a.handle.to_le_bytes().to_vec();
                    if group {
                        entry.extend_from_slice(&self.db.group_end(a.handle).to_le_bytes());
                    }
                    entry.extend_from_slice(&a.value[..length]);
                    if rsp.len() + entry.len() > mtu {
                        break;
                    }
                    rsp[1] = entry.len() as u8;
                    rsp.extend_from_slice(&entry);
                }
                (Some(rsp), None)
            }
            op::READ_REQ | op::READ_BLOB_REQ => {
                let Some(handle) = le16(pdu, 1) else { return (Some(error_rsp(opcode, 0, error::INVALID_PDU)), None) };
                let offset = if opcode == op::READ_BLOB_REQ { usize::from(le16(pdu, 3).unwrap_or(0)) } else { 0 };
                let Some(a) = self.db.get(handle) else {
                    return (Some(error_rsp(opcode, handle, error::INVALID_HANDLE)), None);
                };
                if !a.readable() {
                    return (Some(error_rsp(opcode, handle, error::READ_NOT_PERMITTED)), None);
                }
                if offset > a.value.len() {
                    return (Some(error_rsp(opcode, handle, error::INVALID_OFFSET)), None);
                }
                let end = a.value.len().min(offset + mtu - 1);
                let mut rsp = vec![if opcode == op::READ_REQ { op::READ_RSP } else { op::READ_BLOB_RSP }];
                rsp.extend_from_slice(&a.value[offset..end]);
                (Some(rsp), None)
            }
            op::WRITE_REQ | op::WRITE_CMD => {
                let acknowledged = opcode == op::WRITE_REQ;
                let Some(handle) = le16(pdu, 1) else {
                    return (acknowledged.then(|| error_rsp(opcode, 0, error::INVALID_PDU)), None);
                };
                let value = pdu[3..].to_vec();
                let fail = |code| (acknowledged.then(|| error_rsp(opcode, handle, code)), None);
                let Some(index) = self.db.attributes.iter().position(|a| a.handle == handle) else {
                    return fail(error::INVALID_HANDLE);
                };
                let a = &mut self.db.attributes[index];
                if let Some(configured) = a.configures {
                    if value.len() != 2 {
                        return fail(error::INVALID_LENGTH);
                    }
                    a.value = value.clone();
                    let bits = u16::from_le_bytes([value[0], value[1]]);
                    return (
                        acknowledged.then(|| vec![op::WRITE_RSP]),
                        Some(Served::Subscribed { handle: configured, bits }),
                    );
                }
                let allowed = if acknowledged { prop::WRITE } else { prop::WRITE_NO_RESPONSE };
                if a.props & allowed == 0 {
                    return fail(error::WRITE_NOT_PERMITTED);
                }
                a.value = value.clone();
                (acknowledged.then(|| vec![op::WRITE_RSP]), Some(Served::Written { handle, value, acknowledged }))
            }
            op::CONFIRM => (None, Some(Served::Confirmed)),
            // Commands and notifications are never answered.
            op::NOTIFY | op::INDICATE | op::MTU_RSP => (None, None),
            other if other & 0x40 != 0 => (None, None),
            other => (Some(error_rsp(other, 0, error::REQUEST_NOT_SUPPORTED)), None),
        }
    }

    /// An indication of `value` on `handle`; an error when the value does not fit the MTU (3 bytes less).
    pub fn indication(&self, handle: u16, value: &[u8]) -> Result<Vec<u8>, String> {
        let room = usize::from(self.mtu) - 3;
        if value.len() > room {
            return Err(format!("an indication of {} bytes over an MTU that carries {room}", value.len()));
        }
        let mut p = vec![op::INDICATE];
        p.extend_from_slice(&handle.to_le_bytes());
        p.extend_from_slice(value);
        Ok(p)
    }
}

// ---- Client ----

/// Client requests.
pub fn mtu_req(mtu: u16) -> Vec<u8> {
    [vec![op::MTU_REQ], mtu.to_le_bytes().to_vec()].concat()
}

pub fn read_by_group_req(start: u16, end: u16) -> Vec<u8> {
    [
        vec![op::READ_BY_GROUP_REQ],
        start.to_le_bytes().to_vec(),
        end.to_le_bytes().to_vec(),
        PRIMARY_SERVICE.to_le_bytes().to_vec(),
    ]
    .concat()
}

pub fn read_by_type_req(start: u16, end: u16, kind: Uuid) -> Vec<u8> {
    [vec![op::READ_BY_TYPE_REQ], start.to_le_bytes().to_vec(), end.to_le_bytes().to_vec(), kind.bytes()].concat()
}

pub fn find_info_req(start: u16, end: u16) -> Vec<u8> {
    [vec![op::FIND_INFO_REQ], start.to_le_bytes().to_vec(), end.to_le_bytes().to_vec()].concat()
}

pub fn read_req(handle: u16) -> Vec<u8> {
    [vec![op::READ_REQ], handle.to_le_bytes().to_vec()].concat()
}

pub fn write_req(handle: u16, value: &[u8], acknowledged: bool) -> Vec<u8> {
    [vec![if acknowledged { op::WRITE_REQ } else { op::WRITE_CMD }], handle.to_le_bytes().to_vec(), value.to_vec()]
        .concat()
}

/// A service found: its handles and UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    pub start: u16,
    pub end: u16,
    pub uuid: Uuid,
}

/// A characteristic found: its properties, value handle and UUID (and its declaration's handle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Characteristic {
    pub declaration: u16,
    pub props: u8,
    pub value: u16,
    pub uuid: Uuid,
}

/// A server's services as discovered, each with its characteristics.
pub type Services = Vec<(Service, Vec<Characteristic>)>;

/// The most services a server may show, and characteristics in all of them: a phone has a few dozen of either.
pub const MAX_SERVICES: usize = 256;
pub const MAX_CHARACTERISTICS: usize = 1024;

/// A client's discovery of a server: the MTU exchange, the services, and each service's characteristics. `request` puts
/// a request to the server and gives its answer; its error ends the discovery. Handles only grow (Core Vol 3 Part G
/// 4.4.1 and 4.6.1): an answer with one before the handle asked for, out of order or outside its service is refused, so
/// a server cannot keep the discovery going round, nor past [`MAX_SERVICES`] and [`MAX_CHARACTERISTICS`].
pub fn discover(mut request: impl FnMut(&[u8]) -> Result<Vec<u8>, String>) -> Result<(u16, Services), String> {
    let mtu = match request(&mtu_req(OUR_MTU))?.as_slice() {
        [op::MTU_RSP, a, b] => u16::from_le_bytes([*a, *b]).clamp(DEFAULT_MTU, OUR_MTU),
        _ => DEFAULT_MTU,
    };
    let mut services: Services = Vec::new();
    let mut from = Some(1u16);
    while let Some(start) = from {
        let Some(found) = parse_services(&request(&read_by_group_req(start, 0xffff))?) else { break };
        if found.is_empty() {
            break;
        }
        for service in found {
            if from.is_none_or(|from| service.start < from) || service.end < service.start {
                return Err(format!("the server gave a service at {}-{} out of order", service.start, service.end));
            }
            if services.len() >= MAX_SERVICES {
                return Err(format!("the server has more than {MAX_SERVICES} services"));
            }
            from = service.end.checked_add(1);
            services.push((service, Vec::new()));
        }
    }
    let mut count = 0;
    for (service, characteristics) in &mut services {
        let mut from = Some(service.start);
        while let Some(start) = from.filter(|start| *start <= service.end) {
            let answer = request(&read_by_type_req(start, service.end, Uuid::Short(CHARACTERISTIC)))?;
            let Some(found) = parse_characteristics(&answer) else { break };
            if found.is_empty() {
                break;
            }
            for c in found {
                if from.is_none_or(|from| c.declaration < from) || c.value <= c.declaration || c.value > service.end {
                    return Err(format!("the server gave a characteristic at {} out of order", c.declaration));
                }
                count += 1;
                if count > MAX_CHARACTERISTICS {
                    return Err(format!("the server has more than {MAX_CHARACTERISTICS} characteristics"));
                }
                from = c.value.checked_add(1);
                characteristics.push(c);
            }
        }
    }
    Ok((mtu, services))
}

/// The entries of a Read By Group Type Response.
pub fn parse_services(rsp: &[u8]) -> Option<Vec<Service>> {
    if rsp.first() != Some(&op::READ_BY_GROUP_RSP) || rsp.len() < 2 || rsp[1] < 6 {
        return None;
    }
    let length = usize::from(rsp[1]);
    rsp[2..]
        .chunks(length)
        .map(|e| Some(Service { start: le16(e, 0)?, end: le16(e, 2)?, uuid: Uuid::from_bytes(e.get(4..)?)? }))
        .collect()
}

/// The characteristic declarations of a Read By Type Response.
pub fn parse_characteristics(rsp: &[u8]) -> Option<Vec<Characteristic>> {
    if rsp.first() != Some(&op::READ_BY_TYPE_RSP) || rsp.len() < 2 || rsp[1] < 7 {
        return None;
    }
    let length = usize::from(rsp[1]);
    rsp[2..]
        .chunks(length)
        .map(|e| {
            Some(Characteristic {
                declaration: le16(e, 0)?,
                props: *e.get(2)?,
                value: le16(e, 3)?,
                uuid: Uuid::from_bytes(e.get(5..)?)?,
            })
        })
        .collect()
}

/// The (handle, type) pairs of a Find Information Response.
pub fn parse_find_info(rsp: &[u8]) -> Option<Vec<(u16, Uuid)>> {
    if rsp.first() != Some(&op::FIND_INFO_RSP) || rsp.len() < 2 {
        return None;
    }
    let width = match rsp[1] {
        1 => 4,
        2 => 18,
        _ => return None,
    };
    rsp[2..].chunks(width).map(|e| Some((le16(e, 0)?, Uuid::from_bytes(e.get(2..)?)?))).collect()
}

/// The error of an Error Response: (request, handle, code).
pub fn parse_error(rsp: &[u8]) -> Option<(u8, u16, u8)> {
    (rsp.first() == Some(&op::ERROR) && rsp.len() >= 5).then(|| (rsp[1], u16::from_le_bytes([rsp[2], rsp[3]]), rsp[4]))
}

/// A notification or indication: (handle, value, indication).
pub fn parse_value(pdu: &[u8]) -> Option<(u16, &[u8], bool)> {
    match pdu.first() {
        Some(&op::NOTIFY) | Some(&op::INDICATE) => Some((le16(pdu, 1)?, pdu.get(3..)?, pdu[0] == op::INDICATE)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client discovering the Weave service on our server, both in memory.
    #[test]
    fn a_client_finds_the_weave_service_and_its_characteristics() {
        let (db, write, indicate) = Database::weave("Frankini");
        let mut server = Server::new(db);
        let ask = |server: &mut Server, pdu: Vec<u8>| server.handle(&pdu).0.expect("an answer");
        // MTU.
        assert_eq!(server.handle(&mtu_req(517)), (Some(vec![op::MTU_RSP, 0x05, 0x02]), Some(Served::Mtu(517))));
        // Services: GAP 1-3, FEF3 4-9.
        let services = parse_services(&ask(&mut server, read_by_group_req(1, 0xffff))).unwrap();
        assert_eq!(
            services,
            vec![
                Service { start: 1, end: 3, uuid: Uuid::Short(GAP_SERVICE) },
                Service { start: 4, end: 9, uuid: Uuid::Short(WEAVE_SERVICE) },
            ]
        );
        let after = ask(&mut server, read_by_group_req(10, 0xffff));
        assert_eq!(parse_error(&after), Some((op::READ_BY_GROUP_REQ, 10, error::NOT_FOUND)));
        // Characteristics of FEF3.
        let chars =
            parse_characteristics(&ask(&mut server, read_by_type_req(4, 9, Uuid::Short(CHARACTERISTIC)))).unwrap();
        assert_eq!(chars.len(), 2);
        assert_eq!(
            (chars[0].value, chars[0].uuid, chars[0].props),
            (write, Uuid::Long(WEAVE_WRITE), prop::WRITE | prop::WRITE_NO_RESPONSE)
        );
        assert_eq!((chars[1].value, chars[1].uuid), (indicate, Uuid::Long(WEAVE_INDICATE)));
        assert_eq!((write, indicate), (6, 8));
        // The descriptors after the indicate value: its configuration at 9.
        let info = parse_find_info(&ask(&mut server, find_info_req(9, 9))).unwrap();
        assert_eq!(info, vec![(9, Uuid::Short(CLIENT_CONFIG))]);
        // Subscribing to indications, then the Weave connection request written.
        let (rsp, served) = server.handle(&write_req(9, &[2, 0], true));
        assert_eq!((rsp, served), (Some(vec![op::WRITE_RSP]), Some(Served::Subscribed { handle: indicate, bits: 2 })));
        let request = [0x80, 0x00, 0x01, 0x00, 0x01, 0x01, 0xfd];
        let (rsp, served) = server.handle(&write_req(write, &request, false));
        assert_eq!(rsp, None);
        assert_eq!(served, Some(Served::Written { handle: write, value: request.to_vec(), acknowledged: false }));
        // Our indication, the client's confirmation.
        let ind = server.indication(indicate, &[0x81, 0x00, 0x01, 0x01, 0xfd]).unwrap();
        assert_eq!(parse_value(&ind), Some((indicate, &[0x81, 0x00, 0x01, 0x01, 0xfd][..], true)));
        assert_eq!(server.handle(&[op::CONFIRM]), (None, Some(Served::Confirmed)));
        // The device name reads back.
        assert_eq!(ask(&mut server, read_req(3)), [&[op::READ_RSP][..], b"Frankini"].concat());
    }

    #[test]
    fn discovery_walks_a_whole_server() {
        let (mut db, write, indicate) = Database::weave("Frankini");
        // Enough more services for several answers at the default MTU.
        for i in 0..8 {
            db.service(Uuid::Short(0x1810 + i));
            db.characteristic(Uuid::Short(0x2a10 + i), prop::READ | prop::NOTIFY, &[]);
        }
        let mut server = Server::new(db);
        let mut asked = 0;
        let (mtu, services) = discover(|pdu| {
            asked += 1;
            // The answers stay at the default MTU.
            let answer = server.handle(pdu).0.ok_or("no answer".to_string());
            server.mtu = DEFAULT_MTU;
            answer
        })
        .unwrap();
        assert_eq!(mtu, OUR_MTU);
        assert_eq!(services.len(), 10);
        assert!(asked > 10);
        let weave = services.iter().find(|(s, _)| s.uuid.is(Uuid::Short(WEAVE_SERVICE))).unwrap();
        assert_eq!(weave.1.iter().map(|c| c.value).collect::<Vec<_>>(), vec![write, indicate]);
        assert_eq!(services[9].1[0].uuid, Uuid::Short(0x2a17));
    }

    /// The outcome of a discovery whose services, then characteristics, come as given, answered `rounds` times at most.
    fn discovery(services: &[(u16, u16)], characteristics: &[(u16, u16)], rounds: usize) -> Result<Services, String> {
        let mut left = rounds;
        discover(|pdu| {
            left = left.checked_sub(1).expect("the discovery goes on");
            let mut rsp = match pdu[0] {
                op::MTU_REQ => return Ok(vec![op::MTU_RSP, 23, 0]),
                op::READ_BY_GROUP_REQ => vec![op::READ_BY_GROUP_RSP, 6],
                _ => vec![op::READ_BY_TYPE_RSP, 7],
            };
            let entries = if pdu[0] == op::READ_BY_GROUP_REQ { services } else { characteristics };
            for (a, b) in entries {
                rsp.extend_from_slice(&a.to_le_bytes());
                if pdu[0] == op::READ_BY_TYPE_REQ {
                    rsp.push(prop::READ);
                }
                rsp.extend_from_slice(&b.to_le_bytes());
                rsp.extend_from_slice(&[0xf3, 0xfe]);
            }
            Ok(rsp)
        })
        .map(|(_, services)| services)
    }

    #[test]
    fn a_server_whose_handles_go_back_ends_the_discovery() {
        // A service ending at 0, one before the handle asked for, two out of order.
        assert!(discovery(&[(1, 0)], &[], 8).is_err());
        assert!(discovery(&[(1, 5)], &[], 8).is_err(), "the same service for ever");
        assert!(discovery(&[(6, 9), (1, 5)], &[], 8).is_err());
        assert!(discovery(&[(1, 5), (5, 9)], &[], 8).is_err());
        // The same characteristic for ever, a value before its declaration, one outside the service.
        assert!(discovery(&[(1, 0xffff)], &[(2, 3)], 8).is_err());
        assert!(discovery(&[(1, 0xffff)], &[(3, 2)], 8).is_err());
        assert!(discovery(&[(1, 5), (6, 0xffff)], &[(2, 9)], 8).is_err());
        // The last handles there are: nothing to ask after them.
        let whole = discovery(&[(1, 0xffff)], &[(0xfffe, 0xffff)], 8).unwrap();
        assert_eq!((whole.len(), whole[0].1[0].value), (1, 0xffff));
        // Answers without entries end it as an error does.
        assert_eq!(discovery(&[], &[], 8), Ok(Vec::new()));
        assert_eq!(discovery(&[(1, 0xffff)], &[], 8).unwrap()[0].1, Vec::new());
    }

    #[test]
    fn a_server_with_no_end_of_handles_is_cut_off() {
        let services = discover(|pdu| {
            let start = le16(pdu, 1).unwrap();
            Ok(match pdu[0] {
                op::MTU_REQ => vec![op::MTU_RSP, 23, 0],
                _ => [&[op::READ_BY_GROUP_RSP, 6][..], &start.to_le_bytes(), &start.to_le_bytes(), &[0xf3, 0xfe]]
                    .concat(),
            })
        });
        assert_eq!(services, Err("the server has more than 256 services".into()));
        let characteristics = discover(|pdu| {
            let start = le16(pdu, 1).unwrap();
            Ok(match pdu[0] {
                op::MTU_REQ => vec![op::MTU_RSP, 23, 0],
                op::READ_BY_GROUP_REQ => vec![op::READ_BY_GROUP_RSP, 6, 1, 0, 0xff, 0xff, 0xf3, 0xfe],
                _ => {
                    let value = (start + 1).to_le_bytes();
                    [&[op::READ_BY_TYPE_RSP, 7][..], &start.to_le_bytes(), &[prop::READ], &value, &[0xf3, 0xfe]]
                        .concat()
                }
            })
        });
        assert_eq!(characteristics, Err("the server has more than 1024 characteristics".into()));
    }

    #[test]
    fn the_server_refuses_what_it_must() {
        let (db, write, indicate) = Database::weave("x");
        let mut server = Server::new(db);
        // Reading the write-only characteristic, writing the read-only one, an unknown handle, a bad CCCD length.
        assert_eq!(
            parse_error(&server.handle(&read_req(write)).0.unwrap()),
            Some((op::READ_REQ, write, error::READ_NOT_PERMITTED))
        );
        assert_eq!(
            parse_error(&server.handle(&write_req(indicate, &[1], true)).0.unwrap()),
            Some((op::WRITE_REQ, indicate, error::WRITE_NOT_PERMITTED))
        );
        assert_eq!(
            parse_error(&server.handle(&read_req(0x40)).0.unwrap()),
            Some((op::READ_REQ, 0x40, error::INVALID_HANDLE))
        );
        assert_eq!(
            parse_error(&server.handle(&write_req(9, &[1], true)).0.unwrap()),
            Some((op::WRITE_REQ, 9, error::INVALID_LENGTH))
        );
        // A write command to a bad handle is dropped without an answer.
        assert_eq!(server.handle(&write_req(0x40, &[1], false)), (None, None));
        // Finding a service by its UUID: FEF3 at 4-9 (as 16 or 128 bits), none of 0x1801.
        let find = |uuid: &[u8]| [&[op::FIND_BY_TYPE_REQ, 1, 0, 0xff, 0xff, 0x00, 0x28][..], uuid].concat();
        assert_eq!(server.handle(&find(&[0xf3, 0xfe])).0, Some(vec![op::FIND_BY_TYPE_RSP, 4, 0, 9, 0]));
        assert_eq!(
            server.handle(&find(&Uuid::Short(0xfef3).full().to_le_bytes())).0,
            Some(vec![op::FIND_BY_TYPE_RSP, 4, 0, 9, 0])
        );
        assert_eq!(
            parse_error(&server.handle(&find(&[0x01, 0x18])).0.unwrap()),
            Some((op::FIND_BY_TYPE_REQ, 1, error::NOT_FOUND))
        );
        // An unknown request is refused, an unknown command ignored.
        assert_eq!(parse_error(&server.handle(&[0x20]).0.unwrap()), Some((0x20, 0, error::REQUEST_NOT_SUPPORTED)));
        assert_eq!(server.handle(&[0x60]), (None, None));
        // Read By Group Type for anything but primary services.
        let bad = [op::READ_BY_GROUP_REQ, 1, 0, 0xff, 0xff, 0x01, 0x28];
        assert_eq!(
            parse_error(&server.handle(&bad).0.unwrap()),
            Some((op::READ_BY_GROUP_REQ, 1, error::UNSUPPORTED_GROUP))
        );
    }

    #[test]
    fn long_values_are_read_in_pieces_at_the_default_mtu() {
        let mut db = Database::default();
        db.service(Uuid::Short(0x180a));
        let value: Vec<u8> = (0..40).collect();
        let handle = db.characteristic(Uuid::Short(0x2a29), prop::READ, &value);
        let mut server = Server::new(db);
        let first = server.handle(&read_req(handle)).0.unwrap();
        assert_eq!(&first[1..], &value[..22]);
        let mut blob = vec![op::READ_BLOB_REQ];
        blob.extend_from_slice(&handle.to_le_bytes());
        blob.extend_from_slice(&22u16.to_le_bytes());
        assert_eq!(&server.handle(&blob).0.unwrap()[1..], &value[22..]);
    }

    #[test]
    fn uuids_compare_across_forms() {
        assert!(Uuid::Short(0xfef3).is(Uuid::Long(0x0000_fef3_0000_1000_8000_0080_5f9b_34fb)));
        assert_eq!(Uuid::Long(WEAVE_WRITE).bytes()[0], 0x01);
        assert_eq!(Uuid::from_bytes(&[0xf3, 0xfe]), Some(Uuid::Short(0xfef3)));
    }

    #[test]
    fn read_by_type_stops_before_a_value_not_readable() {
        let mut db = Database::default();
        db.service(Uuid::Short(0x1234));
        let readable = db.characteristic(Uuid::Short(0x2a01), prop::READ, &[1, 2]);
        let hidden = db.characteristic(Uuid::Short(0x2a01), prop::WRITE, &[3, 4]);
        let mut server = Server::new(db);
        let rsp = server.handle(&read_by_type_req(1, 0xffff, Uuid::Short(0x2a01))).0.unwrap();
        assert_eq!(rsp, [vec![op::READ_BY_TYPE_RSP, 4], readable.to_le_bytes().to_vec(), vec![1, 2]].concat());
        let rsp = server.handle(&read_by_type_req(readable + 1, 0xffff, Uuid::Short(0x2a01))).0.unwrap();
        assert_eq!(rsp, error_rsp(op::READ_BY_TYPE_REQ, hidden, error::READ_NOT_PERMITTED));
    }

    #[test]
    fn read_by_type_gives_no_entry_past_one_of_another_length() {
        let mut db = Database::default();
        db.service(Uuid::Short(0x1234));
        let a = db.characteristic(Uuid::Short(0x2a01), prop::READ, &[1, 2]);
        let b = db.characteristic(Uuid::Short(0x2a01), prop::READ, &[3]);
        db.characteristic(Uuid::Short(0x2a01), prop::READ, &[5, 6]);
        let mut server = Server::new(db);
        let rsp = server.handle(&read_by_type_req(1, 0xffff, Uuid::Short(0x2a01))).0.unwrap();
        assert_eq!(rsp, [vec![op::READ_BY_TYPE_RSP, 4], a.to_le_bytes().to_vec(), vec![1, 2]].concat());
        let rsp = server.handle(&read_by_type_req(a + 1, 0xffff, Uuid::Short(0x2a01))).0.unwrap();
        assert_eq!(rsp, [vec![op::READ_BY_TYPE_RSP, 3], b.to_le_bytes().to_vec(), vec![3]].concat());
    }

    #[test]
    fn the_mtu_is_exchanged_once_and_indications_never_cut() {
        let (db, _, indicate) = Database::weave("Frankini");
        let mut server = Server::new(db);
        assert_eq!(server.handle(&mtu_req(100)).1, Some(Served::Mtu(100)));
        let (again, served) = server.handle(&mtu_req(23));
        assert_eq!((again, served), (Some(vec![op::MTU_RSP, 0x05, 0x02]), None));
        assert_eq!(server.mtu, 100);
        assert_eq!(server.indication(indicate, &[0; 97]).unwrap().len(), 100);
        assert!(server.indication(indicate, &[0; 98]).is_err());
    }
}
