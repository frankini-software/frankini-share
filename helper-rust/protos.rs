// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Quick Share protocol's definitions as the core reads them, for the build scripts of the core (`build.rs`) and
//! of its fuzz targets (`fuzz/build.rs`), so that both decode the same frames the same way.

/// The files the Quick Share protocol needs: Nearby Connections frames, the sharing layer on top
/// of them, UKEY2, and the secure message envelope. Their own imports (for example
/// `sharing_enums.proto`) are pulled in automatically.
pub const PROTOS: [&str; 6] = [
    "connections/implementation/proto/offline_wire_formats.proto",
    "sharing/proto/wire_format.proto",
    "ukey.proto",
    "securegcm.proto",
    "securemessage.proto",
    "device_to_device_messages.proto",
];

/// The text fields that peers fill with bytes that need not be UTF-8: they decode as bytes. The wire format of a
/// `string` and a `bytes` field is the same, so only the check prost makes on a `string` goes. Google's Nearby
/// Connections in C++ (Quick Share on Windows, Chrome OS) puts the endpoint info, binary, in the connection request's
/// `endpoint_name`, and a `string` would refuse the whole frame.
const AS_BYTES: [(&str, &str); 1] = [(".location.nearby.connections.ConnectionRequestFrame", "endpoint_name")];

/// Turns `field` of `message` (a full name, with the package) into a `bytes` field in `descriptors`.
fn as_bytes(
    descriptors: &mut prost_types::FileDescriptorSet,
    message: &str,
    field: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    for file in &mut descriptors.file {
        let package = format!(".{}.", file.package());
        let Some(name) = message.strip_prefix(&package) else { continue };
        let Some(found) = file.message_type.iter_mut().find(|m| m.name() == name) else { continue };
        let Some(found) = found.field.iter_mut().find(|f| f.name() == field) else { break };
        if found.r#type() != prost_types::field_descriptor_proto::Type::String {
            return Err(format!("{message}.{field} is no longer a string").into());
        }
        found.set_type(prost_types::field_descriptor_proto::Type::Bytes);
        return Ok(());
    }
    Err(format!("{message}.{field} is not in the definitions").into())
}

/// The definitions compiled, `include_roots` being where the imports in the `.proto` files are resolved from, with
/// the fields of [`AS_BYTES`] turned into bytes.
pub fn compile(include_roots: &[&str]) -> Result<prost_types::FileDescriptorSet, Box<dyn std::error::Error>> {
    let mut descriptors = protox::compile(PROTOS, include_roots)?;
    for (message, field) in AS_BYTES {
        as_bytes(&mut descriptors, message, field)?;
    }
    Ok(descriptors)
}
