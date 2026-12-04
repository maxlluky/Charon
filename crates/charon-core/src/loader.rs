//! Loads the eBPF object and attaches its programs.

use std::{
    collections::BTreeSet,
    fs::{self, File},
    path::{Path, PathBuf},
};

use aya::{
    Ebpf,
    maps::{Map, MapError},
    programs::{
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSock, CgroupSockAddr, Program,
        ProgramError, TracePoint, UProbe, cgroup_skb::CgroupSkbLinkId, uprobe::UProbeScope,
    },
};
use tracing::{info, warn};

use crate::error::{Error, chain};

pub struct Loaded {
    pub ebpf: Ebpf,
    /// Optional features that could not be enabled.
    pub warnings: Vec<String>,
    /// TLS libraries whose plaintext is captured.
    pub tls_libs: Vec<PathBuf>,
    /// The watched cgroup, for attaching the capture programs later.
    pub cgroup: File,
    /// Whether the capture programs were accepted by the kernel.
    pub capture: bool,
}

/// Attach flags for the cgroup programs.
///
/// Must be `Single` (no flags): aya attaches through `bpf_link_create`, and
/// the kernel rejects the legacy `BPF_F_ALLOW_*` flags there with `EINVAL`.
/// Link attachments always coexist with other programs on the cgroup.
const MODE: CgroupAttachMode = CgroupAttachMode::Single;

pub fn load(cgroup: &Path, tls: bool) -> Result<Loaded, Error> {
    let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/charon"));
    if object.is_empty() {
        return Err(Error::NoObject);
    }
    let mut ebpf = Ebpf::load(object).map_err(Box::new)?;
    let cgroup_file = File::open(cgroup).map_err(|source| Error::Cgroup {
        path: cgroup.to_owned(),
        source,
    })?;
    let cgroup = &cgroup_file;

    // Without these there is nothing to show.
    for name in ["connect4", "connect6", "sendmsg4", "sendmsg6"] {
        sock_addr(&mut ebpf, name, cgroup)?;
    }
    skb(&mut ebpf, "egress", CgroupSkbAttachType::Egress, cgroup)?;
    skb(&mut ebpf, "ingress", CgroupSkbAttachType::Ingress, cgroup)?;

    let mut warnings = Vec::new();
    let mut optional = |consequence: &str, result: Result<(), Error>| {
        if let Err(err) = result {
            // The journal gets everything; clients only the first line,
            // without the verifier log.
            let detail = chain(&err);
            warn!("{consequence}: {detail}");
            let summary = detail.lines().next().unwrap_or_default();
            warnings.push(format!("{consequence}: {summary}"));
        }
    };
    optional(
        "Closed connections are not detected",
        sock_release(&mut ebpf, cgroup),
    );
    optional(
        "New processes are checked only at their first connection",
        exec_tracepoint(&mut ebpf),
    );
    optional(
        "No host names from DNS answers",
        skb(
            &mut ebpf,
            "dns_ingress",
            CgroupSkbAttachType::Ingress,
            cgroup,
        ),
    );

    let mut tls_libs = Vec::new();
    if tls {
        match load_tls(&mut ebpf) {
            Ok(()) => {
                for lib in find_tls_libs() {
                    let attached = attach_tls(&mut ebpf, &lib);
                    if attached.is_ok() {
                        info!("TLS plaintext from {}", lib.path.display());
                        tls_libs.push(lib.path.clone());
                    }
                    optional(
                        &format!("No plaintext from {}", lib.path.display()),
                        attached,
                    );
                }
                if tls_libs.is_empty() {
                    optional("No TLS plaintext", Err(Error::NoTlsLibrary));
                }
            }
            Err(err) => optional("No TLS plaintext", Err(err)),
        }
    }

    // Loaded now, attached only while a capture runs.
    let capture = CAPTURE_PROGRAMS
        .iter()
        .try_for_each(|(name, _)| capture_program(&mut ebpf, name, CgroupSkb::load));
    let capture_ok = capture.is_ok();
    optional("No per-process packet capture", capture);

    Ok(Loaded {
        ebpf,
        warnings,
        tls_libs,
        cgroup: cgroup_file,
        capture: capture_ok,
    })
}

const CAPTURE_PROGRAMS: [(&str, CgroupSkbAttachType); 2] = [
    ("capture_egress", CgroupSkbAttachType::Egress),
    ("capture_ingress", CgroupSkbAttachType::Ingress),
];

/// Hooks the programs that copy packets into the cgroup's traffic.
pub struct Tap(Vec<(&'static str, CgroupSkbLinkId)>);

/// Starts copying the packets of the processes in the `CAPTURE` map.
pub fn attach_capture(ebpf: &mut Ebpf, cgroup: &File) -> Result<Tap, Error> {
    let mut tap = Tap(Vec::new());
    for (name, kind) in CAPTURE_PROGRAMS {
        let attached = capture_program(ebpf, name, |prog| prog.attach(cgroup, kind, MODE));
        match attached {
            Ok(link) => tap.0.push((name, link)),
            Err(err) => {
                detach_capture(ebpf, tap);
                return Err(err);
            }
        }
    }
    Ok(tap)
}

/// Stops copying packets; without a capture they cost nothing.
pub fn detach_capture(ebpf: &mut Ebpf, tap: Tap) {
    for (name, link) in tap.0 {
        let _ = capture_program(ebpf, name, |prog| prog.detach(link));
    }
}

fn capture_program<T>(
    ebpf: &mut Ebpf,
    name: &'static str,
    action: impl FnOnce(&mut CgroupSkb) -> Result<T, ProgramError>,
) -> Result<T, Error> {
    let program = ebpf
        .program_mut(name)
        .ok_or(Error::MissingProgram { name })?;
    <&mut CgroupSkb>::try_from(program)
        .and_then(action)
        .map_err(|source| Error::Program {
            name,
            source: Box::new(source),
        })
}

/// Takes a map out of the loaded object, as the typed map `T`.
pub fn take_map<T>(ebpf: &mut Ebpf, name: &'static str) -> Result<T, Error>
where
    T: TryFrom<Map, Error = MapError>,
{
    let map = ebpf.take_map(name).ok_or(Error::MissingMap { name })?;
    T::try_from(map).map_err(|source| Error::Map {
        name,
        source: Box::new(source),
    })
}

/// Looks up a program as the program type `T` and hands it to `setup`, which
/// loads and attaches it.
fn with_program<'a, T: 'a>(
    ebpf: &'a mut Ebpf,
    name: &'static str,
    setup: impl FnOnce(&'a mut T) -> Result<(), ProgramError>,
) -> Result<(), Error>
where
    &'a mut T: TryFrom<&'a mut Program, Error = ProgramError>,
{
    let program = ebpf
        .program_mut(name)
        .ok_or(Error::MissingProgram { name })?;
    program
        .try_into()
        .and_then(setup)
        .map_err(|source| Error::Program {
            name,
            source: Box::new(source),
        })
}

fn sock_addr(ebpf: &mut Ebpf, name: &'static str, cgroup: &File) -> Result<(), Error> {
    with_program(ebpf, name, |prog: &mut CgroupSockAddr| {
        prog.load()?;
        prog.attach(cgroup, MODE)?;
        Ok(())
    })
}

fn skb(
    ebpf: &mut Ebpf,
    name: &'static str,
    kind: CgroupSkbAttachType,
    cgroup: &File,
) -> Result<(), Error> {
    with_program(ebpf, name, |prog: &mut CgroupSkb| {
        prog.load()?;
        prog.attach(cgroup, kind, MODE)?;
        Ok(())
    })
}

fn sock_release(ebpf: &mut Ebpf, cgroup: &File) -> Result<(), Error> {
    with_program(ebpf, "sock_release", |prog: &mut CgroupSock| {
        prog.load()?;
        prog.attach(cgroup, MODE)?;
        Ok(())
    })
}

fn exec_tracepoint(ebpf: &mut Ebpf) -> Result<(), Error> {
    with_program(ebpf, "sched_process_exec", |prog: &mut TracePoint| {
        prog.load()?;
        prog.attach("sched", "sched_process_exec")?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// TLS libraries
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum TlsKind {
    OpenSsl,
    GnuTls,
    Nspr,
}

struct TlsLib {
    kind: TlsKind,
    path: PathBuf,
}

const TLS_PROGRAMS: [&str; 6] = [
    "tls_write",
    "tls_read_enter",
    "tls_read_ex_enter",
    "tls_read_exit",
    "nspr_write",
    "nspr_read_enter",
];

fn load_tls(ebpf: &mut Ebpf) -> Result<(), Error> {
    for name in TLS_PROGRAMS {
        with_program(ebpf, name, UProbe::load)?;
    }
    Ok(())
}

/// Finds the system's shared TLS libraries. Applications that bundle or
/// statically link their TLS implementation are not covered.
fn find_tls_libs() -> Vec<TlsLib> {
    const DIRS: [&str; 4] = [
        "/usr/lib",
        "/usr/lib64",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
    ];
    let mut seen = BTreeSet::new();
    let mut libs = Vec::new();
    for dir in DIRS {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let kind = if name.starts_with("libssl.so.") {
                TlsKind::OpenSsl
            } else if name.starts_with("libgnutls.so.") {
                TlsKind::GnuTls
            } else if name == "libnspr4.so" {
                TlsKind::Nspr
            } else {
                continue;
            };
            // Resolve symlinks so each library is attached once.
            let Ok(path) = fs::canonicalize(entry.path()) else {
                continue;
            };
            if seen.insert(path.clone()) {
                libs.push(TlsLib { kind, path });
            }
        }
    }
    libs.sort_by(|a, b| a.path.cmp(&b.path));
    libs
}

fn attach_tls(ebpf: &mut Ebpf, lib: &TlsLib) -> Result<(), Error> {
    let path = &lib.path;
    match lib.kind {
        TlsKind::OpenSsl => {
            uprobes(ebpf, "tls_write", &["SSL_write", "SSL_write_ex"], path)?;
            uprobes(ebpf, "tls_read_enter", &["SSL_read"], path)?;
            uprobes(ebpf, "tls_read_ex_enter", &["SSL_read_ex"], path)?;
            uprobes(ebpf, "tls_read_exit", &["SSL_read", "SSL_read_ex"], path)
        }
        TlsKind::GnuTls => {
            uprobes(ebpf, "tls_write", &["gnutls_record_send"], path)?;
            uprobes(ebpf, "tls_read_enter", &["gnutls_record_recv"], path)?;
            uprobes(ebpf, "tls_read_exit", &["gnutls_record_recv"], path)
        }
        TlsKind::Nspr => {
            uprobes(ebpf, "nspr_write", &["PR_Write", "PR_Send"], path)?;
            uprobes(ebpf, "nspr_read_enter", &["PR_Read", "PR_Recv"], path)?;
            uprobes(ebpf, "tls_read_exit", &["PR_Read", "PR_Recv"], path)
        }
    }
}

fn uprobes(
    ebpf: &mut Ebpf,
    program: &'static str,
    symbols: &[&'static str],
    lib: &Path,
) -> Result<(), Error> {
    let prog: &mut UProbe = ebpf
        .program_mut(program)
        .ok_or(Error::MissingProgram { name: program })?
        .try_into()
        .map_err(|source: ProgramError| Error::Program {
            name: program,
            source: Box::new(source),
        })?;
    for &symbol in symbols {
        prog.attach([symbol], lib, UProbeScope::AllProcesses)
            .map_err(|source| Error::Uprobe {
                symbol,
                lib: lib.to_owned(),
                source: Box::new(source),
            })?;
    }
    Ok(())
}
