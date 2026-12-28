// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The driver package on this computer, run by the installer as
//! `frankini-share-radio setup driver-package install|remove`.
//!
//! Install: the shipped INF and its unsigned catalog are copied to the broker's folder; an RSA key is made in memory
//! only (an unnamed CNG key: never written to disk, not exportable); a self-signed certificate with only the
//! code-signing usage and no CA rights is made with it; the catalog is signed (SHA-256); the key is freed, which
//! destroys it; the certificate is added to the machine's Root and TrustedPublisher stores, its Root entry limited to
//! code signing; the package is staged in the driver store without being installed on any device. The staged name and
//! the certificate's thumbprint are kept in `machine.json`, the thumbprint before the certificate is trusted; when
//! trusting or staging fails, the certificate is distrusted again. A previous package and certificate are kept there
//! as retired, and removed by the caller once the taken sticks are moved to the new one; a removal that fails stays
//! listed for the next install or the uninstall.
//!
//! Install with a catalog that came signed (`--signed`, by the builder's own certificate, which this computer must
//! trust already): the package is staged as it is; no key or certificate is made, and none is trusted here.
//!
//! Remove: the staged package leaves the driver store and the certificate leaves both stores.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use windows::core::{PCSTR, PCWSTR, PSTR};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    SetupCopyOEMInfW, SetupGetInfDriverStoreLocationW, SetupUninstallOEMInfW, SPOST_PATH, SP_COPY_STYLE,
    SUOI_FORCEDELETE,
};
use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::Security::Cryptography::{
    CertAddCertificateContextToStore, CertCloseStore, CertCreateSelfSignCertificate, CertDeleteCertificateFromStore,
    CertFindCertificateInStore, CertFreeCertificateContext, CertGetCertificateContextProperty, CertOpenStore,
    CertSetCertificateContextProperty, CertStrToNameW, CryptEncodeObjectEx, NCryptCreatePersistedKey,
    NCryptFinalizeKey, NCryptFreeObject, NCryptOpenStorageProvider, NCryptSetProperty, SignerFreeSignerContext,
    SignerSignEx2, CALG_SHA_256, CERT_BASIC_CONSTRAINTS2_INFO, CERT_CONTEXT, CERT_CREATE_SELFSIGN_FLAGS,
    CERT_ENHKEY_USAGE_PROP_ID, CERT_EXTENSION, CERT_EXTENSIONS, CERT_FIND_SHA1_HASH, CERT_KEY_CONTEXT,
    CERT_KEY_CONTEXT_0, CERT_KEY_CONTEXT_PROP_ID, CERT_KEY_SPEC, CERT_NCRYPT_KEY_HANDLE_PROP_ID, CERT_NCRYPT_KEY_SPEC,
    CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE, CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG, CERT_SHA1_HASH_PROP_ID,
    CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE, CERT_X500_NAME_STR,
    CRYPT_ALGORITHM_IDENTIFIER, CRYPT_ENCODE_OBJECT_FLAGS, CRYPT_INTEGER_BLOB, CTL_USAGE, HCERTSTORE,
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, MS_KEY_STORAGE_PROVIDER, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
    NCRYPT_LENGTH_PROPERTY, NCRYPT_PROV_HANDLE, NCRYPT_RSA_ALGORITHM, PKCS_7_ASN_ENCODING, SIGNER_CERT, SIGNER_CERT_0,
    SIGNER_CERT_POLICY_CHAIN_NO_ROOT, SIGNER_CERT_STORE, SIGNER_CERT_STORE_INFO, SIGNER_CONTEXT, SIGNER_FILE_INFO,
    SIGNER_NO_ATTR, SIGNER_SIGNATURE_INFO, SIGNER_SIGN_FLAGS, SIGNER_SUBJECT_FILE, SIGNER_SUBJECT_INFO,
    SIGNER_SUBJECT_INFO_0, X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, X509_ENHANCED_KEY_USAGE,
};

use crate::hardware::HwError;
use crate::protocol::ErrorCode;
use crate::system::state::{self, Machine};

pub const INF: &str = "frankini-stick.inf";
pub const CATALOG: &str = "frankini-stick.cat";
/// The certificate's subject: says what it is for and that it belongs to this computer alone.
pub const SUBJECT: &str = "CN=\"Fraŋkini Share USB sticks (this PC)\"";
const KEY_BITS: u32 = 3072;
const YEARS: u16 = 10;
const SHA256_RSA: &str = "1.2.840.113549.1.1.11";
const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const STORES: [&str; 2] = ["Root", "TrustedPublisher"];

fn failed(what: &str, e: impl std::fmt::Display) -> HwError {
    HwError::new(ErrorCode::Failed, format!("{what}: {e}"))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn ansi(text: &str) -> Vec<u8> {
    text.bytes().chain(Some(0)).collect()
}

/// A certificate's SHA-1 thumbprint as 40 hexadecimal digits.
pub fn thumbprint_text(hash: &[u8]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// The thumbprint back to bytes; `None` unless it is 40 hexadecimal digits.
pub fn thumbprint_bytes(text: &str) -> Option<[u8; 20]> {
    if text.len() != 40 {
        return None;
    }
    let mut bytes = [0u8; 20];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(bytes)
}

/// An unnamed CNG key: it lives in this process only and is destroyed when freed.
struct Key(NCRYPT_KEY_HANDLE);

impl Key {
    fn make() -> Result<Key, HwError> {
        let mut provider = NCRYPT_PROV_HANDLE::default();
        // SAFETY: the Microsoft software provider; handles freed below.
        unsafe {
            NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0)
                .map_err(|e| failed("key provider", e))?;
            let mut key = NCRYPT_KEY_HANDLE::default();
            let made = NCryptCreatePersistedKey(
                provider,
                &mut key,
                NCRYPT_RSA_ALGORITHM,
                PCWSTR::null(),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            );
            let _ = NCryptFreeObject(NCRYPT_HANDLE(provider.0));
            made.map_err(|e| failed("making the key", e))?;
            let key = Key(key);
            NCryptSetProperty(
                NCRYPT_HANDLE(key.0 .0),
                NCRYPT_LENGTH_PROPERTY,
                &KEY_BITS.to_le_bytes(),
                NCRYPT_FLAGS(0),
            )
            .map_err(|e| failed("key length", e))?;
            // The export policy stays at its default for an unnamed key: not exportable.
            NCryptFinalizeKey(key.0, NCRYPT_FLAGS(0)).map_err(|e| failed("finishing the key", e))?;
            Ok(key)
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: freeing an unnamed key destroys it; it was never persisted.
        let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(self.0 .0)) };
    }
}

struct Certificate(*mut CERT_CONTEXT);

impl Drop for Certificate {
    fn drop(&mut self) {
        // SAFETY: a context from CertCreateSelfSignCertificate or a find, freed once.
        let _ = unsafe { CertFreeCertificateContext(Some(self.0)) };
    }
}

struct Store(HCERTSTORE);

impl Store {
    fn machine(name: &str) -> Result<Store, HwError> {
        let name = wide(name);
        // SAFETY: a system store of the local machine, by name.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE),
                Some(name.as_ptr() as *const c_void),
            )
        }
        .map_err(|e| failed("certificate store", e))?;
        Ok(Store(store))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: closed once.
        let _ = unsafe { CertCloseStore(Some(self.0), 0) };
    }
}

/// DER of a structure CryptoAPI knows.
fn encode(kind: PCSTR, info: *const c_void) -> Result<Vec<u8>, HwError> {
    let encoding = CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);
    let mut size = 0u32;
    // SAFETY: a size query, then the encoding into a buffer of that size.
    unsafe {
        CryptEncodeObjectEx(encoding, kind, info, CRYPT_ENCODE_OBJECT_FLAGS(0), None, None, &mut size)
            .map_err(|e| failed("encoding", e))?;
        let mut out = vec![0u8; size as usize];
        CryptEncodeObjectEx(
            encoding,
            kind,
            info,
            CRYPT_ENCODE_OBJECT_FLAGS(0),
            None,
            Some(out.as_mut_ptr() as *mut c_void),
            &mut size,
        )
        .map_err(|e| failed("encoding", e))?;
        out.truncate(size as usize);
        Ok(out)
    }
}

fn blob(bytes: &mut [u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_mut_ptr() }
}

fn code_signing_usage() -> Result<Vec<u8>, HwError> {
    let mut oid = ansi(CODE_SIGNING);
    let mut ids = [PSTR(oid.as_mut_ptr())];
    let usage = CTL_USAGE { cUsageIdentifier: 1, rgpszUsageIdentifier: ids.as_mut_ptr() };
    encode(X509_ENHANCED_KEY_USAGE, &usage as *const _ as *const c_void)
}

fn not_a_ca() -> Result<Vec<u8>, HwError> {
    let info =
        CERT_BASIC_CONSTRAINTS2_INFO { fCA: false.into(), fPathLenConstraint: false.into(), dwPathLenConstraint: 0 };
    encode(X509_BASIC_CONSTRAINTS2, &info as *const _ as *const c_void)
}

fn subject() -> Result<Vec<u8>, HwError> {
    let name = wide(SUBJECT);
    let encoding = CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0);
    let mut size = 0u32;
    // SAFETY: a size query, then the encoding into a buffer of that size.
    unsafe {
        CertStrToNameW(encoding, PCWSTR(name.as_ptr()), CERT_X500_NAME_STR, None, None, &mut size, None)
            .map_err(|e| failed("subject", e))?;
        let mut out = vec![0u8; size as usize];
        CertStrToNameW(
            encoding,
            PCWSTR(name.as_ptr()),
            CERT_X500_NAME_STR,
            None,
            Some(out.as_mut_ptr()),
            &mut size,
            None,
        )
        .map_err(|e| failed("subject", e))?;
        out.truncate(size as usize);
        Ok(out)
    }
}

fn now_plus_years(years: u16) -> SYSTEMTIME {
    // SAFETY: fills a SYSTEMTIME.
    let mut time = unsafe { windows::Win32::System::SystemInformation::GetSystemTime() };
    time.wYear += years;
    // 29 February does not exist in most years.
    if time.wMonth == 2 && time.wDay == 29 {
        time.wDay = 28;
    }
    time
}

/// Makes the certificate with `key` and signs the catalog at `catalog` with it.
fn sign_catalog(key: &Key, catalog: &Path) -> Result<Certificate, HwError> {
    let mut name = subject()?;
    let mut usage = code_signing_usage()?;
    let mut basic = not_a_ca()?;
    let mut eku_oid = ansi("2.5.29.37");
    let mut basic_oid = ansi("2.5.29.19");
    let mut extensions = [
        CERT_EXTENSION { pszObjId: PSTR(eku_oid.as_mut_ptr()), fCritical: false.into(), Value: blob(&mut usage) },
        CERT_EXTENSION { pszObjId: PSTR(basic_oid.as_mut_ptr()), fCritical: true.into(), Value: blob(&mut basic) },
    ];
    let list = CERT_EXTENSIONS { cExtension: 2, rgExtension: extensions.as_mut_ptr() };
    let mut algorithm_oid = ansi(SHA256_RSA);
    let algorithm = CRYPT_ALGORITHM_IDENTIFIER { pszObjId: PSTR(algorithm_oid.as_mut_ptr()), ..Default::default() };
    let end = now_plus_years(YEARS);
    let name_blob = blob(&mut name);
    // SAFETY: every pointer refers to locals alive for the call; the key handle is valid.
    let certificate = unsafe {
        CertCreateSelfSignCertificate(
            Some(HCRYPTPROV_OR_NCRYPT_KEY_HANDLE(key.0 .0)),
            &name_blob,
            // No key provider information: the key has no name and no container to point to.
            CERT_CREATE_SELFSIGN_FLAGS(2),
            None,
            Some(&algorithm),
            None,
            Some(&end),
            Some(&list),
        )
    };
    if certificate.is_null() {
        return Err(failed("making the certificate", windows::core::Error::from_thread()));
    }
    let certificate = Certificate(certificate);
    // The signer finds the key through the certificate's key context: a handle in memory, never persisted
    // (CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG), and the context does not free the key (the caller does).
    let context = CERT_KEY_CONTEXT {
        cbSize: std::mem::size_of::<CERT_KEY_CONTEXT>() as u32,
        Anonymous: CERT_KEY_CONTEXT_0 { hNCryptKey: key.0 },
        dwKeySpec: CERT_NCRYPT_KEY_SPEC.0,
    };
    // SAFETY: the property copies the structure; the key outlives every use of it below.
    unsafe {
        CertSetCertificateContextProperty(
            certificate.0,
            CERT_KEY_CONTEXT_PROP_ID,
            CERT_SET_PROPERTY_INHIBIT_PERSIST_FLAG,
            Some(&context as *const _ as *const c_void),
        )
        .map_err(|e| failed("binding the key", e))?;
    }
    let path = wide(&catalog.to_string_lossy());
    let mut file = SIGNER_FILE_INFO {
        cbSize: std::mem::size_of::<SIGNER_FILE_INFO>() as u32,
        pwszFileName: PCWSTR(path.as_ptr()),
        ..Default::default()
    };
    let mut index = 0u32;
    let subject_info = SIGNER_SUBJECT_INFO {
        cbSize: std::mem::size_of::<SIGNER_SUBJECT_INFO>() as u32,
        pdwIndex: &mut index,
        dwSubjectChoice: SIGNER_SUBJECT_FILE,
        Anonymous: SIGNER_SUBJECT_INFO_0 { pSignerFileInfo: &mut file },
    };
    let mut store_info = SIGNER_CERT_STORE_INFO {
        cbSize: std::mem::size_of::<SIGNER_CERT_STORE_INFO>() as u32,
        pSigningCert: certificate.0,
        dwCertPolicy: SIGNER_CERT_POLICY_CHAIN_NO_ROOT,
        hCertStore: HCERTSTORE::default(),
    };
    let signer = SIGNER_CERT {
        cbSize: std::mem::size_of::<SIGNER_CERT>() as u32,
        dwCertChoice: SIGNER_CERT_STORE,
        Anonymous: SIGNER_CERT_0 { pCertStoreInfo: &mut store_info },
        ..Default::default()
    };
    let signature = SIGNER_SIGNATURE_INFO {
        cbSize: std::mem::size_of::<SIGNER_SIGNATURE_INFO>() as u32,
        algidHash: CALG_SHA_256,
        dwAttrChoice: SIGNER_NO_ATTR,
        ..Default::default()
    };
    let mut context: *mut SIGNER_CONTEXT = std::ptr::null_mut();
    // SAFETY: every structure is complete and alive for the call; the context is freed right after.
    let signed = unsafe {
        SignerSignEx2(
            SIGNER_SIGN_FLAGS(0),
            &subject_info,
            &signer,
            &signature,
            None,
            None,
            PCSTR::null(),
            PCWSTR::null(),
            None,
            None,
            &mut context,
            None,
            None,
        )
    };
    if !context.is_null() {
        // SAFETY: the context from SignerSignEx2.
        let _ = unsafe { SignerFreeSignerContext(context) };
    }
    // The key leaves the certificate before the certificate goes anywhere.
    // SAFETY: removing in-memory properties.
    unsafe {
        let _ = CertSetCertificateContextProperty(certificate.0, CERT_KEY_CONTEXT_PROP_ID, 0, None);
        let _ = CertSetCertificateContextProperty(certificate.0, CERT_NCRYPT_KEY_HANDLE_PROP_ID, 0, None);
    }
    signed.map_err(|e| failed("signing the catalog", e))?;
    Ok(certificate)
}

fn thumbprint(certificate: &Certificate) -> Result<[u8; 20], HwError> {
    let mut hash = [0u8; 20];
    let mut size = 20u32;
    // SAFETY: a 20-byte buffer for the SHA-1 hash.
    unsafe {
        CertGetCertificateContextProperty(
            certificate.0,
            CERT_SHA1_HASH_PROP_ID,
            Some(hash.as_mut_ptr() as *mut c_void),
            &mut size,
        )
    }
    .map_err(|e| failed("thumbprint", e))?;
    Ok(hash)
}

/// Adds the certificate to the machine's Root and TrustedPublisher stores, limited to code signing.
fn trust(certificate: &Certificate) -> Result<(), HwError> {
    let mut usage = code_signing_usage()?;
    let value = blob(&mut usage);
    // SAFETY: an extended-key-usage property on our own context, copied into the stores with it.
    unsafe {
        CertSetCertificateContextProperty(
            certificate.0,
            CERT_ENHKEY_USAGE_PROP_ID,
            0,
            Some(&value as *const _ as *const c_void),
        )
        .map_err(|e| failed("limiting the certificate", e))?;
    }
    for name in STORES {
        let store = Store::machine(name)?;
        // SAFETY: the store is open; the context is valid.
        unsafe {
            CertAddCertificateContextToStore(Some(store.0), certificate.0, CERT_STORE_ADD_REPLACE_EXISTING, None)
        }
        .map_err(|e| failed(&format!("trusting the certificate in {name}"), e))?;
    }
    Ok(())
}

/// Removes the certificate with `thumbprint` from both stores (absent is fine).
pub fn distrust(thumbprint: &str) -> Result<(), HwError> {
    let Some(mut hash) = thumbprint_bytes(thumbprint) else { return Ok(()) };
    let find = blob(&mut hash);
    for name in STORES {
        let store = Store::machine(name)?;
        let encoding = CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);
        // SAFETY: a find by hash; a found context is consumed by the delete.
        unsafe {
            let found = CertFindCertificateInStore(
                store.0,
                encoding,
                0,
                CERT_FIND_SHA1_HASH,
                Some(&find as *const _ as *const c_void),
                None,
            );
            if !found.is_null() {
                CertDeleteCertificateFromStore(found)
                    .map_err(|e| failed(&format!("removing the certificate from {name}"), e))?;
            }
        }
    }
    Ok(())
}

/// Stages the package in the driver store without installing it on any device; returns `oemNN.inf`.
fn stage(inf: &Path) -> Result<String, HwError> {
    let source = wide(&inf.to_string_lossy());
    let folder = wide(&inf.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default());
    let mut destination = vec![0u16; 260];
    let mut component = windows::core::PWSTR::null();
    // SAFETY: NUL-terminated strings; the destination buffer is MAX_PATH long.
    unsafe {
        SetupCopyOEMInfW(
            PCWSTR(source.as_ptr()),
            PCWSTR(folder.as_ptr()),
            SPOST_PATH,
            SP_COPY_STYLE(0),
            Some(&mut destination),
            None,
            Some(&mut component),
        )
    }
    .map_err(|e| failed("staging the driver package", e))?;
    let end = destination.iter().position(|&c| c == 0).unwrap_or(destination.len());
    let full = PathBuf::from(String::from_utf16_lossy(&destination[..end]));
    let name = full.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if !state::is_oem_inf(&name) {
        return Err(HwError::new(ErrorCode::Failed, "Windows staged the package under an unexpected name"));
    }
    Ok(name)
}

/// The name a staged package's INF had when it was staged (`oemNN.inf` is Windows' own); none when it is not there.
fn staged_name(oem: &str) -> Result<Option<String>, HwError> {
    if !staged_path(oem).exists() {
        return Ok(None);
    }
    let name = wide(oem);
    let mut location = vec![0u16; 1024];
    // SAFETY: a NUL-terminated name and a buffer whose length goes with it.
    unsafe { SetupGetInfDriverStoreLocationW(PCWSTR(name.as_ptr()), None, PCWSTR::null(), &mut location, None) }
        .map_err(|e| failed("looking for the driver package", e))?;
    let end = location.iter().position(|&c| c == 0).unwrap_or(location.len());
    let full = PathBuf::from(String::from_utf16_lossy(&location[..end]));
    Ok(full.file_name().map(|n| n.to_string_lossy().into_owned()))
}

/// Takes a staged package out of the driver store. One that is not there any more, taken out by someone else, is done;
/// so is one whose name Windows gave since to another product's package, which is not touched.
pub fn unstage(oem: &str) -> Result<(), HwError> {
    if !state::is_oem_inf(oem) || !staged_name(oem)?.is_some_and(|name| name.eq_ignore_ascii_case(INF)) {
        return Ok(());
    }
    let name = wide(oem);
    // SAFETY: a staged INF's name, NUL-terminated.
    let removed = unsafe { SetupUninstallOEMInfW(PCWSTR(name.as_ptr()), SUOI_FORCEDELETE, None) };
    if removed.as_bool() {
        Ok(())
    } else {
        Err(failed("removing the driver package", windows::core::Error::from_thread()))
    }
}

/// Where a staged INF is.
pub fn staged_path(oem: &str) -> PathBuf {
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    windows.join("INF").join(oem)
}

/// Signs and stages the package shipped in `shipped` (the install folder's `radio\driver`), with the service's folders
/// `chain`. Returns the new machine state and the previous one. The new certificate is named in `machine.json` before it is trusted, and distrusted
/// again when anything after fails; the previous package and certificate are kept as retired there, and the caller
/// removes them once the taken sticks are moved to the new package.
pub fn install(shipped: &Path, chain: &super::secure_dir::Chain, signed: bool) -> Result<(Machine, Machine), HwError> {
    // A folder made anew, out of every user's reach, so that the catalog signed is the one copied (secure_dir).
    let work = chain.fresh("driver").map_err(|e| failed("the driver folder", e))?;
    for file in [INF, CATALOG] {
        std::fs::copy(shipped.join(file), work.join(file)).map_err(|e| failed(file, e))?;
    }
    let path = chain.ensure().map_err(|e| failed("the service's folder", e))?.join("machine.json");
    let previous = Machine::load(&path);
    if signed {
        return stage_signed(&work, &path, previous);
    }
    let certificate = {
        let key = Key::make()?;
        sign_catalog(&key, &work.join(CATALOG))?
        // The key is destroyed here, before anything is trusted or staged.
    };
    let thumb = thumbprint_text(&thumbprint(&certificate)?);
    let mut machine = previous.clone();
    if let Some(old) = previous.certificate.as_deref().filter(|old| !old.eq_ignore_ascii_case(&thumb)) {
        Machine::retire(&mut machine.retired_certificates, old);
    }
    machine.certificate = Some(thumb.clone());
    machine.save(&path).map_err(|e| failed("machine.json", e))?;
    let staged = trust(&certificate).and_then(|()| stage(&work.join(INF)));
    let oem = match staged {
        Ok(oem) => oem,
        Err(e) => {
            // Nothing of this install stays trusted, and the file names what is in use again.
            let _ = distrust(&thumb);
            let _ = previous.save(&path);
            return Err(e);
        }
    };
    if let Some(old) = previous.staged_inf.as_deref().filter(|old| !old.eq_ignore_ascii_case(&oem)) {
        Machine::retire(&mut machine.retired_infs, old);
    }
    machine.staged_inf = Some(oem);
    machine.save(&path).map_err(|e| failed("machine.json", e))?;
    Ok((machine, previous))
}

/// The package whose catalog came signed (by its builder's certificate, which Windows must trust already): staged as
/// it is, with no certificate made or trusted here. A certificate this computer made for an earlier package is
/// retired with that package.
fn stage_signed(work: &Path, path: &Path, previous: Machine) -> Result<(Machine, Machine), HwError> {
    let oem = stage(&work.join(INF))?;
    let mut machine = previous.clone();
    if let Some(old) = machine.certificate.take() {
        Machine::retire(&mut machine.retired_certificates, &old);
    }
    if let Some(old) = previous.staged_inf.as_deref().filter(|old| !old.eq_ignore_ascii_case(&oem)) {
        Machine::retire(&mut machine.retired_infs, old);
    }
    machine.staged_inf = Some(oem);
    machine.save(path).map_err(|e| failed("machine.json", e))?;
    Ok((machine, previous))
}

/// Takes the retired packages out of the driver store and the retired certificates out of the stores; each one done
/// leaves `machine` (saved at `path`), one that fails stays for the next install or the uninstall. The first failure.
pub fn remove_retired(machine: &mut Machine, path: &Path) -> Result<(), HwError> {
    let mut first = None;
    for oem in std::mem::take(&mut machine.retired_infs) {
        if let Err(e) = unstage(&oem) {
            first.get_or_insert(e);
            machine.retired_infs.push(oem);
        }
    }
    for thumb in std::mem::take(&mut machine.retired_certificates) {
        if let Err(e) = distrust(&thumb) {
            first.get_or_insert(e);
            machine.retired_certificates.push(thumb);
        }
    }
    machine.save(path).map_err(|e| failed("machine.json", e))?;
    first.map_or(Ok(()), Err)
}

/// Removes the package and the certificate named in `machine`, and the retired ones.
pub fn remove(machine: &Machine) -> Result<(), HwError> {
    let mut first = None;
    for oem in machine.staged_inf.iter().chain(&machine.retired_infs) {
        if let Err(e) = unstage(oem) {
            first.get_or_insert(e);
        }
    }
    for thumb in machine.certificate.iter().chain(&machine.retired_certificates) {
        if let Err(e) = distrust(thumb) {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprints_round_trip() {
        let hash: Vec<u8> = (0u8..20).collect();
        let text = thumbprint_text(&hash);
        assert_eq!(text.len(), 40);
        assert_eq!(thumbprint_bytes(&text).unwrap().to_vec(), hash);
        assert!(thumbprint_bytes("zz").is_none());
        assert!(thumbprint_bytes(&"g".repeat(40)).is_none());
    }

    #[test]
    fn the_certificate_parts_encode_without_rights() {
        // Encoding is local and needs no store: the subject, the usage and the constraints are well formed.
        assert!(!subject().unwrap().is_empty());
        assert!(!code_signing_usage().unwrap().is_empty());
        assert!(!not_a_ca().unwrap().is_empty());
    }

    #[test]
    fn a_catalog_is_signed_with_a_key_that_exists_only_meanwhile() {
        // A copy of a catalog built beforehand, in the folder the build names (`FRANKINI_BENCH_DRIVER_PACKAGE`) when
        // it names one (read, never changed), signed in a temporary folder: no store, no rights.
        let Some(folder) = option_env!("FRANKINI_BENCH_DRIVER_PACKAGE") else { return };
        let Ok(original) = std::fs::read(Path::new(folder).join(CATALOG)) else { return };
        let dir = std::env::temp_dir().join(format!("radio-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join(CATALOG);
        std::fs::write(&copy, &original).unwrap();
        let certificate = {
            let key = Key::make().unwrap();
            sign_catalog(&key, &copy).unwrap()
        };
        assert_eq!(thumbprint_text(&thumbprint(&certificate).unwrap()).len(), 40);
        let signed = std::fs::read(&copy).unwrap();
        assert_ne!(signed, original);
        // The signer's certificate is inside, with its subject (as UTF-8 or as UTF-16 big endian).
        let utf8 = "USB sticks (this PC)".as_bytes().to_vec();
        let utf16: Vec<u8> = "USB sticks (this PC)".encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert!(signed.windows(utf8.len()).any(|w| w == utf8) || signed.windows(utf16.len()).any(|w| w == utf16));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A package gone from the driver store is not a failure (an update would be undone for it), and one of another
    /// product under the name kept is recognised.
    #[test]
    fn a_package_not_there_or_not_ours_is_left_alone() {
        assert!(!staged_path("oem99999.inf").exists());
        assert_eq!(staged_name("oem99999.inf").unwrap(), None);
        unstage("oem99999.inf").unwrap();
        let folder = staged_path("oem0.inf").parent().unwrap().to_path_buf();
        let staged = std::fs::read_dir(folder).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok());
        for oem in staged.filter(|name| state::is_oem_inf(name)).take(5) {
            let name = staged_name(&oem).unwrap().unwrap();
            assert!(name.to_ascii_lowercase().ends_with(".inf") && !state::is_oem_inf(&name), "{oem}: {name}");
        }
    }

    #[test]
    fn a_key_lives_in_memory_only() {
        // An unnamed key needs no rights and leaves nothing behind when freed.
        let key = Key::make().unwrap();
        drop(key);
    }
}
