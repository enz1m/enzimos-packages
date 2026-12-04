// SPDX-License-Identifier: MIT
//! Authorized NV storage for a collection key on TPMs without Unseal.
use enzimos_platform::{Error, Result, require};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const RH_OWNER: u32 = 0x4000_0001;
const RS_PW: u32 = 0x4000_0009;
const ALG_SHA256: u16 = 0x000B;
const CC_NV_UNDEFINE_SPACE: u32 = 0x0122;
const CC_NV_DEFINE_SPACE: u32 = 0x012A;
const CC_NV_WRITE: u32 = 0x0137;
const CC_NV_WRITE_LOCK: u32 = 0x0138;
const CC_NV_READ: u32 = 0x014E;
const CC_NV_READ_PUBLIC: u32 = 0x0169;
const RC_NV_UNINITIALIZED: u32 = 0x014a;

const AUTHWRITE: u32 = 1 << 2;
const WRITEALL: u32 = 1 << 12;
const WRITEDEFINE: u32 = 1 << 13;
const AUTHREAD: u32 = 1 << 18;
const NO_DA: u32 = 1 << 25;
const WRITELOCKED: u32 = 1 << 11;
const WRITTEN: u32 = 1 << 29;
/// Attributes chosen at definition: authorization-value read and write, written once.
const DEFINED: u32 = AUTHWRITE | WRITEALL | WRITEDEFINE | AUTHREAD | NO_DA;
/// Attributes of a completed index.
const COMPLETE: u32 = DEFINED | WRITELOCKED | WRITTEN;

/// First owner NV handle tried for a keyring key.
pub const FIRST_HANDLE: u32 = 0x0185_4B00;
/// Number of handles tried after [`FIRST_HANDLE`].
pub const HANDLES: u32 = 64;
/// Size of the stored key.
pub const KEY_SIZE: u16 = 32;
const RESPONSE_LIMIT: usize = 4096;

/// A TPM character device, or a simulator socket in tests.
pub struct Tpm {
    device: Transport,
}

enum Transport {
    Device(File),
    #[cfg(test)]
    Socket(std::os::unix::net::UnixStream),
}

/// A keyring key's NV index.
pub struct Index {
    /// NV handle.
    pub handle: u32,
    /// Authorization value for reading and writing the index.
    pub auth: Zeroizing<Vec<u8>>,
    /// TPM name of the completed index.
    pub name: Vec<u8>,
}

impl Tpm {
    /// Open the TPM at `path`.
    ///
    /// # Errors
    ///
    /// Fails when the device cannot be opened.
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(test)]
        if !path.starts_with("/dev") {
            let socket = std::os::unix::net::UnixStream::connect(path)?;
            return Ok(Self {
                device: Transport::Socket(socket),
            });
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags_cloexec()
            .open(path)
            .map_err(|_| Error("tpm-unavailable".into()))?;
        Ok(Self {
            device: Transport::Device(file),
        })
    }

    fn transmit(&mut self, command: &[u8]) -> Result<(u32, Zeroizing<Vec<u8>>)> {
        let mut response = Zeroizing::new(vec![0u8; RESPONSE_LIMIT]);
        let size = match &mut self.device {
            Transport::Device(file) => {
                file.write_all(command)?;
                file.read(&mut response)?
            }
            #[cfg(test)]
            Transport::Socket(socket) => {
                socket.write_all(command)?;
                let mut header = [0u8; 10];
                socket.read_exact(&mut header)?;
                let total = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
                let total = usize::try_from(total).map_err(|_| Error("tpm-response".into()))?;
                require((10..=RESPONSE_LIMIT).contains(&total), "tpm-response")?;
                response[..10].copy_from_slice(&header);
                socket.read_exact(&mut response[10..total])?;
                total
            }
        };
        require(size >= 10, "tpm-response")?;
        response.truncate(size);
        let declared = u32::from_be_bytes([response[2], response[3], response[4], response[5]]);
        require(declared as usize == size, "tpm-response")?;
        let code = u32::from_be_bytes([response[6], response[7], response[8], response[9]]);
        response.drain(..10);
        Ok((code, response))
    }

    fn call(
        &mut self,
        code: u32,
        handles: &[u32],
        auth: &[u8],
        parameters: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (rc, response) = self.authorized(code, handles, auth, parameters)?;
        require(rc == 0, "tpm-refused")?;
        let mut reader = Reader(&response);
        let size = reader.u32()? as usize;
        Ok(Zeroizing::new(reader.take(size)?.to_vec()))
    }

    fn authorized(
        &mut self,
        code: u32,
        handles: &[u32],
        auth: &[u8],
        parameters: &[u8],
    ) -> Result<(u32, Zeroizing<Vec<u8>>)> {
        let mut body = Zeroizing::new(Vec::new());
        for handle in handles {
            body.extend_from_slice(&handle.to_be_bytes());
        }
        let mut session = Zeroizing::new(Vec::new());
        session.extend_from_slice(&RS_PW.to_be_bytes());
        session.extend_from_slice(&0u16.to_be_bytes());
        session.push(0);
        tpm2b(&mut session, auth)?;
        body.extend_from_slice(&u32_len(session.len())?.to_be_bytes());
        body.extend_from_slice(&session);
        body.extend_from_slice(parameters);
        let command = Zeroizing::new(frame(ST_SESSIONS, code, &body)?);
        self.transmit(&command)
    }

    fn read_public(&mut self, handle: u32) -> Result<Option<(Public, Vec<u8>)>> {
        let command = frame(ST_NO_SESSIONS, CC_NV_READ_PUBLIC, &handle.to_be_bytes())?;
        let (rc, response) = self.transmit(&command)?;
        // TPM_RC_HANDLE for the first handle: the index is not defined.
        if rc & 0x0BF == 0x08B {
            return Ok(None);
        }
        require(rc == 0, "tpm-refused")?;
        let mut reader = Reader(&response);
        let size = usize::from(reader.u16()?);
        let area = reader.take(size)?;
        let name = reader.tpm2b()?.to_vec();
        let mut public = Reader(area);
        let parsed = Public {
            handle: public.u32()?,
            name_alg: public.u16()?,
            attributes: public.u32()?,
            policy: public.tpm2b()?.is_empty(),
            size: public.u16()?,
        };
        require(public.0.is_empty(), "tpm-response")?;
        if parsed.name_alg == ALG_SHA256 {
            require(name == public_name(area), "tpm-response")?;
        }
        Ok(Some((parsed, name)))
    }
}

#[derive(Clone, Copy)]
struct Public {
    handle: u32,
    name_alg: u16,
    attributes: u32,
    policy: bool,
    size: u16,
}

/// Choose a free keyring handle and authorization without changing the TPM.
pub fn reserve(tpm: &mut Tpm) -> Result<Index> {
    for handle in FIRST_HANDLE..FIRST_HANDLE + HANDLES {
        if tpm.read_public(handle)?.is_none() {
            let mut auth = Zeroizing::new(vec![0u8; 32]);
            openssl::rand::rand_bytes(&mut auth).map_err(|_| Error("random-unavailable".into()))?;
            return Ok(Index {
                handle,
                auth,
                name: public_name(&public_area(handle, COMPLETE)),
            });
        }
    }
    Err(Error("tpm-nv-full".into()))
}

fn public_area(handle: u32, attributes: u32) -> Vec<u8> {
    let mut public = Vec::new();
    public.extend_from_slice(&handle.to_be_bytes());
    public.extend_from_slice(&ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&attributes.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes());
    public.extend_from_slice(&KEY_SIZE.to_be_bytes());
    public
}

fn public_name(area: &[u8]) -> Vec<u8> {
    let mut name = ALG_SHA256.to_be_bytes().to_vec();
    name.extend_from_slice(&Sha256::digest(area));
    name
}

fn define(tpm: &mut Tpm, index: &Index) -> Result<()> {
    let mut parameters = Zeroizing::new(Vec::new());
    tpm2b(&mut parameters, &index.auth)?;
    tpm2b(&mut parameters, &public_area(index.handle, DEFINED))?;
    tpm.call(CC_NV_DEFINE_SPACE, &[RH_OWNER], &[], &parameters)?;
    Ok(())
}

/// Provision an index whose handle and authorization have been persisted.
pub fn provision(tpm: &mut Tpm, index: &Index, key: &[u8; 32]) -> Result<()> {
    define(tpm, index)?;
    let handle = index.handle;
    let mut data = Zeroizing::new(Vec::new());
    tpm2b(&mut data, key)?;
    data.extend_from_slice(&0u16.to_be_bytes());
    tpm.call(CC_NV_WRITE, &[handle, handle], &index.auth, &data)?;
    tpm.call(CC_NV_WRITE_LOCK, &[handle, handle], &index.auth, &[])?;
    let (public, name) = tpm
        .read_public(handle)?
        .ok_or_else(|| Error("tpm-refused".into()))?;
    require(
        complete(&public, handle) && name == index.name,
        "tpm-nv-attributes",
    )
}

/// Read the key from `index` after checking it is the index this record created.
///
/// # Errors
///
/// Fails when the index is missing, was replaced, or the TPM refuses the authorization.
pub fn read(tpm: &mut Tpm, index: &Index) -> Result<Zeroizing<Vec<u8>>> {
    let (public, name) = tpm
        .read_public(index.handle)?
        .ok_or_else(|| Error("tpm-nv-missing".into()))?;
    require(
        complete(&public, index.handle) && name == index.name,
        "tpm-nv-replaced",
    )?;
    let mut parameters = KEY_SIZE.to_be_bytes().to_vec();
    parameters.extend_from_slice(&0u16.to_be_bytes());
    let response = tpm.call(
        CC_NV_READ,
        &[index.handle, index.handle],
        &index.auth,
        &parameters,
    )?;
    let mut reader = Reader(&response);
    let key = Zeroizing::new(reader.tpm2b()?.to_vec());
    require(key.len() == usize::from(KEY_SIZE), "tpm-response")?;
    Ok(key)
}

/// Reclaim a completed or interrupted index after checking its authorization.
pub fn remove(tpm: &mut Tpm, index: &Index) -> Result<()> {
    let handle = index.handle;
    let Some((public, name)) = tpm.read_public(handle)? else {
        return Ok(());
    };
    if !matches!(public.attributes, attributes if attributes == DEFINED
        || attributes == (DEFINED | WRITTEN) || attributes == COMPLETE)
        || name != public_name(&public_area(handle, public.attributes))
        || index.name != public_name(&public_area(handle, COMPLETE))
    {
        return Ok(());
    }

    // Public names omit authValue, so a replacement at the same handle can share the name.
    let mut parameters = KEY_SIZE.to_be_bytes().to_vec();
    parameters.extend_from_slice(&0u16.to_be_bytes());
    let (code, _) = tpm.authorized(CC_NV_READ, &[handle, handle], &index.auth, &parameters)?;
    require(
        code == 0 || (code == RC_NV_UNINITIALIZED && public.attributes == DEFINED),
        "tpm-nv-authorization",
    )?;
    undefine(tpm, handle)
}

fn undefine(tpm: &mut Tpm, handle: u32) -> Result<()> {
    tpm.call(CC_NV_UNDEFINE_SPACE, &[RH_OWNER, handle], &[], &[])
        .map(drop)
}

fn complete(public: &Public, handle: u32) -> bool {
    public.handle == handle
        && public.name_alg == ALG_SHA256
        && public.attributes == COMPLETE
        && public.policy
        && public.size == KEY_SIZE
}

fn frame(tag: u16, code: u32, body: &[u8]) -> Result<Vec<u8>> {
    let mut command = Vec::with_capacity(10 + body.len());
    command.extend_from_slice(&tag.to_be_bytes());
    command.extend_from_slice(&u32_len(10 + body.len())?.to_be_bytes());
    command.extend_from_slice(&code.to_be_bytes());
    command.extend_from_slice(body);
    Ok(command)
}

fn tpm2b(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let size = u16::try_from(data.len()).map_err(|_| Error("tpm-command".into()))?;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn u32_len(size: usize) -> Result<u32> {
    u32::try_from(size).map_err(|_| Error("tpm-command".into()))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        require(size <= self.0.len(), "tpm-response")?;
        let (head, tail) = self.0.split_at(size);
        self.0 = tail;
        Ok(head)
    }
    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    fn tpm2b(&mut self) -> Result<&'a [u8]> {
        let size = usize::from(self.u16()?);
        self.take(size)
    }
}

trait CloseOnExec {
    fn custom_flags_cloexec(&mut self) -> &mut Self;
}

impl CloseOnExec for OpenOptions {
    fn custom_flags_cloexec(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_interrupted_definition_without_touching_disk_index() {
        let Some(socket) = std::env::var_os("ENZIMOS_TEST_SWTPM") else {
            return;
        };
        let mut tpm = Tpm::open(Path::new(&socket)).expect("TPM");
        let disk_handle = 0x0185_4C00;
        let disk = Index {
            handle: disk_handle,
            auth: Zeroizing::new(vec![0x54; 32]),
            name: public_name(&public_area(disk_handle, COMPLETE)),
        };
        provision(&mut tpm, &disk, &[0x35; 32]).expect("disk key");
        let interrupted = reserve(&mut tpm).expect("keyring reservation");
        define(&mut tpm, &interrupted).expect("interrupted definition");
        let wrong = Index {
            handle: interrupted.handle,
            auth: Zeroizing::new(vec![0; 32]),
            name: interrupted.name.clone(),
        };
        assert!(remove(&mut tpm, &wrong).is_err());
        assert!(tpm.read_public(interrupted.handle).unwrap().is_some());
        remove(&mut tpm, &interrupted).expect("cleanup");
        assert!(tpm.read_public(interrupted.handle).unwrap().is_none());
        assert_eq!(read(&mut tpm, &disk).unwrap().as_slice(), &[0x35; 32]);
        remove(&mut tpm, &disk).expect("fixture cleanup");
    }

    #[test]
    fn frames_a_password_session_command() {
        let command = frame(ST_SESSIONS, CC_NV_READ, &[1, 2]).expect("frame");
        assert_eq!(&command[..2], &[0x80, 0x02]);
        assert_eq!(
            u32::from_be_bytes([command[2], command[3], command[4], command[5]]),
            12
        );
        assert_eq!(&command[6..10], &CC_NV_READ.to_be_bytes());
    }

    #[test]
    fn completed_index_requires_exact_attributes() {
        let public = Public {
            handle: FIRST_HANDLE,
            name_alg: ALG_SHA256,
            attributes: COMPLETE,
            policy: true,
            size: KEY_SIZE,
        };
        assert!(complete(&public, FIRST_HANDLE));
        assert!(!complete(&public, FIRST_HANDLE + 1));
        for changed in [
            Public {
                attributes: COMPLETE & !WRITELOCKED,
                ..public
            },
            Public {
                attributes: COMPLETE | (1 << 17),
                ..public
            },
            Public {
                policy: false,
                ..public
            },
            Public { size: 64, ..public },
        ] {
            assert!(!complete(&changed, FIRST_HANDLE));
        }
    }

    #[test]
    fn reader_refuses_truncated_input() {
        let mut reader = Reader(&[0, 4, 1, 2]);
        assert!(reader.tpm2b().is_err());
    }

    const _: () = assert!(FIRST_HANDLE >= 0x0180_0000 && FIRST_HANDLE + HANDLES <= 0x01C0_0000);
}
