//! FUSE filesystem presenting the unlocked PQK Secure volume (fuser 0.19 API).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    AccessFlags, BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem,
    FopenFlags, Generation, INodeNo, LockOwner, MountOption, OpenFlags, Owner, RenameFlags,
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen,
    ReplyStatfs, ReplyWrite, ReplyXattr, Request, SessionACL, TimeOrNow, WriteFlags,
};

use crate::vault::{
    decrypt_object_file, encrypt_file_bytes, flush_map, new_object_id, now_secs, remove_object,
    write_object, EntryKind, MapEntry, OpenVault, VOLUME_NAME,
};

const TTL: Duration = Duration::from_secs(1);
const ROOT_INO: u64 = 1;

#[derive(Clone)]
struct Node {
    ino: u64,
    parent: u64,
    name: String,
    kind: EntryKind,
    rel: String,
    object: String,
    size: u64,
    mode: u32,
    mtime: u64,
}

struct OpenFile {
    ino: u64,
    data: Vec<u8>,
    dirty: bool,
}

pub struct PqkFs {
    vault: Arc<Mutex<OpenVault>>,
    nodes: Mutex<HashMap<u64, Node>>,
    children: Mutex<HashMap<(u64, String), u64>>,
    next_ino: AtomicU64,
    opens: Mutex<HashMap<u64, OpenFile>>,
    next_fh: AtomicU64,
    uid: u32,
    gid: u32,
}

impl PqkFs {
    pub fn new(vault: OpenVault) -> Self {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let fs = Self {
            vault: Arc::new(Mutex::new(vault)),
            nodes: Mutex::new(HashMap::new()),
            children: Mutex::new(HashMap::new()),
            next_ino: AtomicU64::new(2),
            opens: Mutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            uid,
            gid,
        };
        fs.bootstrap_from_map();
        fs
    }

    fn bootstrap_from_map(&self) {
        let map = self.vault.lock().unwrap().map.clone();
        let mut nodes = self.nodes.lock().unwrap();
        let mut children = self.children.lock().unwrap();
        nodes.insert(
            ROOT_INO,
            Node {
                ino: ROOT_INO,
                parent: ROOT_INO,
                name: String::new(),
                kind: EntryKind::Dir,
                rel: String::new(),
                object: String::new(),
                size: 0,
                mode: 0o755,
                mtime: now_secs(),
            },
        );

        let mut entries = map.entries.clone();
        entries.sort_by_key(|e| e.path.matches('/').count());

        for e in entries {
            let path = e.path.trim_start_matches('/').to_string();
            if path.is_empty() {
                continue;
            }
            let (parent_rel, name) = split_name(&path);
            let parent_ino = if parent_rel.is_empty() {
                ROOT_INO
            } else {
                nodes
                    .values()
                    .find(|n| n.rel == parent_rel)
                    .map(|n| n.ino)
                    .unwrap_or(ROOT_INO)
            };
            let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
            nodes.insert(
                ino,
                Node {
                    ino,
                    parent: parent_ino,
                    name: name.clone(),
                    kind: e.kind.clone(),
                    rel: path,
                    object: e.object.clone(),
                    size: e.size,
                    mode: if e.mode == 0 {
                        if e.kind == EntryKind::Dir {
                            0o755
                        } else {
                            0o644
                        }
                    } else {
                        e.mode
                    },
                    mtime: e.mtime,
                },
            );
            children.insert((parent_ino, name), ino);
        }
    }

    fn attr_for(&self, n: &Node) -> FileAttr {
        let kind = match n.kind {
            EntryKind::Dir => FileType::Directory,
            EntryKind::File => FileType::RegularFile,
        };
        let mtime = UNIX_EPOCH + Duration::from_secs(n.mtime);
        FileAttr {
            ino: INodeNo(n.ino),
            size: if n.kind == EntryKind::Dir { 0 } else { n.size },
            blocks: n.size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind,
            perm: (n.mode & 0o777) as u16,
            nlink: if n.kind == EntryKind::Dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            flags: 0,
            blksize: 4096,
        }
    }

    fn persist_map_locked(
        &self,
        vault: &mut OpenVault,
        nodes: &HashMap<u64, Node>,
    ) -> Result<(), Errno> {
        let mut entries = Vec::new();
        for n in nodes.values() {
            if n.ino == ROOT_INO {
                continue;
            }
            entries.push(MapEntry {
                path: n.rel.clone(),
                kind: n.kind.clone(),
                object: n.object.clone(),
                size: n.size,
                mode: n.mode,
                mtime: n.mtime,
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        vault.map.entries = entries;
        flush_map(vault).map_err(|e| {
            log::error!("flush map: {e:#}");
            Errno::EIO
        })
    }

    fn lookup_child(&self, parent: u64, name: &str) -> Option<Node> {
        let children = self.children.lock().unwrap();
        let ino = *children.get(&(parent, name.to_string()))?;
        self.nodes.lock().unwrap().get(&ino).cloned()
    }

    fn flush_fh(&self, ino: u64, fh: u64) -> Result<(), Errno> {
        let (data, object, rel) = {
            let opens = self.opens.lock().unwrap();
            let Some(of) = opens.get(&fh) else {
                return Ok(());
            };
            if of.ino != ino || !of.dirty {
                return Ok(());
            }
            let nodes = self.nodes.lock().unwrap();
            let Some(n) = nodes.get(&ino) else {
                return Err(Errno::ENOENT);
            };
            (of.data.clone(), n.object.clone(), n.rel.clone())
        };
        {
            let vault = self.vault.lock().unwrap();
            let ct = encrypt_file_bytes(&vault, &rel, &data).map_err(|e| {
                log::error!("encrypt on flush: {e:#}");
                Errno::EIO
            })?;
            write_object(&vault, &object, &ct).map_err(|e| {
                log::error!("write object on flush: {e:#}");
                Errno::EIO
            })?;
        }
        {
            let mut opens = self.opens.lock().unwrap();
            if let Some(of) = opens.get_mut(&fh) {
                of.dirty = false;
            }
            let mut nodes = self.nodes.lock().unwrap();
            if let Some(n) = nodes.get_mut(&ino) {
                n.size = data.len() as u64;
                n.mtime = now_secs();
            }
            let mut vault = self.vault.lock().unwrap();
            self.persist_map_locked(&mut vault, &nodes)?;
        }
        Ok(())
    }
}

impl Filesystem for PqkFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self.lookup_child(u64::from(parent), name) {
            Some(n) => reply.entry(&TTL, &self.attr_for(&n), Generation(0)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let nodes = self.nodes.lock().unwrap();
        match nodes.get(&u64::from(ino)) {
            Some(n) => reply.attr(&TTL, &self.attr_for(n)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        // Non-zero sizes keep fuse-t / NFS clients happy (zeros can stall listings).
        reply.statfs(1_048_576, 1_048_576, 1_048_576, 1_000_000, 1_000_000, 4096, 255, 4096);
    }

    fn access(&self, _req: &Request, _ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        reply.ok();
    }

    fn getxattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, _size: u32, reply: ReplyXattr) {
        // macOS expects ENOATTR (not ENOSYS) when xattrs are unsupported.
        reply.error(Errno::ENOATTR);
    }

    fn listxattr(&self, _req: &Request, _ino: INodeNo, size: u32, reply: ReplyXattr) {
        if size == 0 {
            reply.size(0);
        } else {
            reply.data(&[]);
        }
    }

    fn setxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        reply.error(Errno::ENOTSUP);
    }

    fn removexattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::ENOATTR);
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let ino = u64::from(ino);
        let mut nodes = self.nodes.lock().unwrap();
        let Some(n) = nodes.get_mut(&ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if let Some(m) = mode {
            n.mode = m;
        }
        if let Some(sz) = size {
            if let Some(handle) = fh {
                if let Some(of) = self.opens.lock().unwrap().get_mut(&handle.0) {
                    if of.data.len() < sz as usize {
                        of.data.resize(sz as usize, 0);
                    } else {
                        of.data.truncate(sz as usize);
                    }
                    of.dirty = true;
                }
            }
            n.size = sz;
        }
        if mtime.is_some() {
            n.mtime = now_secs();
        }
        let attr = self.attr_for(n);
        drop(nodes);
        let mut vault = self.vault.lock().unwrap();
        let nodes = self.nodes.lock().unwrap();
        let _ = self.persist_map_locked(&mut vault, &nodes);
        reply.attr(&TTL, &attr);
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let ino_u = u64::from(ino);
        let nodes = self.nodes.lock().unwrap();
        let Some(dir) = nodes.get(&ino_u) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if dir.kind != EntryKind::Dir {
            reply.error(Errno::ENOTDIR);
            return;
        }
        let children = self.children.lock().unwrap();
        let mut entries: Vec<(u64, FileType, String)> = vec![
            (ino_u, FileType::Directory, ".".into()),
            (dir.parent, FileType::Directory, "..".into()),
        ];
        for ((parent, name), child_ino) in children.iter() {
            if *parent != ino_u {
                continue;
            }
            if let Some(n) = nodes.get(child_ino) {
                let ft = match n.kind {
                    EntryKind::Dir => FileType::Directory,
                    EntryKind::File => FileType::RegularFile,
                };
                entries.push((*child_ino, ft, name.clone()));
            }
        }
        for (i, (child_ino, ft, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(child_ino), (i + 1) as u64, ft, name) {
                break;
            }
        }
        reply.ok();
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let parent = u64::from(parent);
        if self.lookup_child(parent, name).is_some() {
            reply.error(Errno::EEXIST);
            return;
        }
        let parent_rel = {
            let nodes = self.nodes.lock().unwrap();
            let Some(p) = nodes.get(&parent) else {
                reply.error(Errno::ENOENT);
                return;
            };
            if p.kind != EntryKind::Dir {
                reply.error(Errno::ENOTDIR);
                return;
            }
            p.rel.clone()
        };
        let rel = if parent_rel.is_empty() {
            name.to_string()
        } else {
            format!("{parent_rel}/{name}")
        };
        let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
        let node = Node {
            ino,
            parent,
            name: name.to_string(),
            kind: EntryKind::Dir,
            rel,
            object: String::new(),
            size: 0,
            mode: mode & 0o777,
            mtime: now_secs(),
        };
        {
            let mut nodes = self.nodes.lock().unwrap();
            let mut children = self.children.lock().unwrap();
            children.insert((parent, name.to_string()), ino);
            nodes.insert(ino, node.clone());
            let mut vault = self.vault.lock().unwrap();
            if let Err(e) = self.persist_map_locked(&mut vault, &nodes) {
                reply.error(e);
                return;
            }
        }
        reply.entry(&TTL, &self.attr_for(&node), Generation(0));
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _flags: i32,
        _kill_suid_gid: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let parent = u64::from(parent);
        if self.lookup_child(parent, name).is_some() {
            reply.error(Errno::EEXIST);
            return;
        }
        let parent_rel = {
            let nodes = self.nodes.lock().unwrap();
            let Some(p) = nodes.get(&parent) else {
                reply.error(Errno::ENOENT);
                return;
            };
            p.rel.clone()
        };
        let rel = if parent_rel.is_empty() {
            name.to_string()
        } else {
            format!("{parent_rel}/{name}")
        };
        let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
        let object = new_object_id();
        let node = Node {
            ino,
            parent,
            name: name.to_string(),
            kind: EntryKind::File,
            rel: rel.clone(),
            object: object.clone(),
            size: 0,
            mode: mode & 0o777,
            mtime: now_secs(),
        };
        {
            let vault = self.vault.lock().unwrap();
            match encrypt_file_bytes(&vault, &rel, b"") {
                Ok(ct) => {
                    if let Err(e) = write_object(&vault, &object, &ct) {
                        log::error!("write empty object: {e:#}");
                        reply.error(Errno::EIO);
                        return;
                    }
                }
                Err(e) => {
                    log::error!("encrypt empty: {e:#}");
                    reply.error(Errno::EIO);
                    return;
                }
            }
        }
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        {
            let mut nodes = self.nodes.lock().unwrap();
            let mut children = self.children.lock().unwrap();
            children.insert((parent, name.to_string()), ino);
            nodes.insert(ino, node.clone());
            self.opens.lock().unwrap().insert(
                fh,
                OpenFile {
                    ino,
                    data: Vec::new(),
                    dirty: false,
                },
            );
            let mut vault = self.vault.lock().unwrap();
            if let Err(e) = self.persist_map_locked(&mut vault, &nodes) {
                reply.error(e);
                return;
            }
        }
        reply.created(
            &TTL,
            &self.attr_for(&node),
            Generation(0),
            FileHandle(fh),
            FopenFlags::empty(),
        );
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let ino = u64::from(ino);
        let node = {
            let nodes = self.nodes.lock().unwrap();
            match nodes.get(&ino) {
                Some(n) if n.kind == EntryKind::File => n.clone(),
                Some(_) => {
                    reply.error(Errno::EPERM);
                    return;
                }
                None => {
                    reply.error(Errno::ENOENT);
                    return;
                }
            }
        };
        let data = {
            let vault = self.vault.lock().unwrap();
            match decrypt_object_file(&vault, &node.object) {
                Ok(d) => d,
                Err(e) => {
                    log::error!("decrypt {}: {e:#}", node.object);
                    reply.error(Errno::EIO);
                    return;
                }
            }
        };
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.opens.lock().unwrap().insert(
            fh,
            OpenFile {
                ino,
                data,
                dirty: false,
            },
        );
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let opens = self.opens.lock().unwrap();
        let Some(of) = opens.get(&fh.0) else {
            reply.error(Errno::EIO);
            return;
        };
        if of.ino != u64::from(ino) {
            reply.error(Errno::EIO);
            return;
        }
        let start = offset as usize;
        if start >= of.data.len() {
            reply.data(&[]);
            return;
        }
        let end = (start + size as usize).min(of.data.len());
        reply.data(&of.data[start..end]);
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let ino = u64::from(ino);
        let mut opens = self.opens.lock().unwrap();
        let Some(of) = opens.get_mut(&fh.0) else {
            reply.error(Errno::EIO);
            return;
        };
        if of.ino != ino {
            reply.error(Errno::EIO);
            return;
        }
        let start = offset as usize;
        let end = start + data.len();
        if of.data.len() < end {
            of.data.resize(end, 0);
        }
        of.data[start..end].copy_from_slice(data);
        of.dirty = true;
        if let Some(n) = self.nodes.lock().unwrap().get_mut(&ino) {
            n.size = of.data.len() as u64;
            n.mtime = now_secs();
        }
        reply.written(data.len() as u32);
    }

    fn flush(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        match self.flush_fh(u64::from(ino), fh.0) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.flush_fh(u64::from(ino), fh.0) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let err = self.flush_fh(u64::from(ino), fh.0);
        self.opens.lock().unwrap().remove(&fh.0);
        match err {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let parent = u64::from(parent);
        let Some(node) = self.lookup_child(parent, name) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if node.kind != EntryKind::File {
            reply.error(Errno::EPERM);
            return;
        }
        {
            let vault = self.vault.lock().unwrap();
            let _ = remove_object(&vault, &node.object);
        }
        {
            let mut nodes = self.nodes.lock().unwrap();
            let mut children = self.children.lock().unwrap();
            children.remove(&(parent, name.to_string()));
            nodes.remove(&node.ino);
            let mut vault = self.vault.lock().unwrap();
            if let Err(e) = self.persist_map_locked(&mut vault, &nodes) {
                reply.error(e);
                return;
            }
        }
        reply.ok();
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        let parent = u64::from(parent);
        let Some(node) = self.lookup_child(parent, name) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if node.kind != EntryKind::Dir {
            reply.error(Errno::ENOTDIR);
            return;
        }
        {
            let children = self.children.lock().unwrap();
            if children.keys().any(|(p, _)| *p == node.ino) {
                reply.error(Errno::ENOTEMPTY);
                return;
            }
        }
        {
            let mut nodes = self.nodes.lock().unwrap();
            let mut children = self.children.lock().unwrap();
            children.remove(&(parent, name.to_string()));
            nodes.remove(&node.ino);
            let mut vault = self.vault.lock().unwrap();
            if let Err(e) = self.persist_map_locked(&mut vault, &nodes) {
                reply.error(e);
                return;
            }
        }
        reply.ok();
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let (Some(name), Some(newname)) = (name.to_str(), newname.to_str()) else {
            reply.error(Errno::EINVAL);
            return;
        };
        let parent = u64::from(parent);
        let newparent = u64::from(newparent);
        let Some(mut node) = self.lookup_child(parent, name) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if self.lookup_child(newparent, newname).is_some() {
            reply.error(Errno::EEXIST);
            return;
        }
        let new_parent_rel = {
            let nodes = self.nodes.lock().unwrap();
            nodes
                .get(&newparent)
                .map(|n| n.rel.clone())
                .unwrap_or_default()
        };
        let new_rel = if new_parent_rel.is_empty() {
            newname.to_string()
        } else {
            format!("{new_parent_rel}/{newname}")
        };
        let old_ino = node.ino;
        node.parent = newparent;
        node.name = newname.to_string();
        node.rel = new_rel;
        node.mtime = now_secs();
        {
            let mut nodes = self.nodes.lock().unwrap();
            let mut children = self.children.lock().unwrap();
            children.remove(&(parent, name.to_string()));
            children.insert((newparent, newname.to_string()), old_ino);
            nodes.insert(old_ino, node);
            let mut vault = self.vault.lock().unwrap();
            if let Err(e) = self.persist_map_locked(&mut vault, &nodes) {
                reply.error(e);
                return;
            }
        }
        reply.ok();
    }
}

fn split_name(path: &str) -> (String, String) {
    match path.rfind('/') {
        Some(i) => (path[..i].to_string(), path[i + 1..].to_string()),
        None => (String::new(), path.to_string()),
    }
}

pub fn mount_config() -> Config {
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::RW,
        MountOption::FSName("pqk-secure".into()),
        MountOption::CUSTOM(format!("volname={VOLUME_NAME}")),
        MountOption::CUSTOM("noappledouble".into()),
        MountOption::AutoUnmount,
    ];
    // AutoUnmount + non-root needs SessionACL::All on modern helpers.
    config.acl = SessionACL::All;
    config.n_threads = Some(1);
    config
}

pub fn run_mount(vault: OpenVault, mountpoint: &Path) -> anyhow::Result<()> {
    let fs = PqkFs::new(vault);
    let config = mount_config();
    eprintln!(
        "Mounted '{}' at {} — copy files here; lock with: pqk-mount lock --mountpoint {}",
        VOLUME_NAME,
        mountpoint.display(),
        mountpoint.display()
    );
    fuser::mount(fs, mountpoint, &config)?;
    Ok(())
}

pub fn default_mountpoint() -> PathBuf {
    // Prefer a stable path; fuse-t shows volname in Finder as "PQK Secure".
    let base = PathBuf::from("/tmp/pqk-secure");
    let _ = std::fs::create_dir_all(&base);
    base
}
