//! Where a remote address is located and who operates its network, looked up
//! in local MaxMind-format databases. Nothing is sent anywhere.

use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use maxminddb::{Mmap, Reader, geoip2};

/// Searched after the configured directory.
const SYSTEM_DIRS: [&str; 2] = ["/var/lib/GeoIP", "/usr/share/GeoIP"];

/// What is known about a remote address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    /// ISO 3166 country code, such as `DE`.
    pub country: Option<String>,
    /// City and country, as far as known.
    pub place: Option<String>,
    /// Operator of the network, with its AS number.
    pub operator: Option<String>,
}

#[derive(Default)]
pub struct Geo {
    places: Option<Reader<Mmap>>,
    operators: Option<Reader<Mmap>>,
}

impl Geo {
    /// Opens the databases found in `dir` or the system's usual places: one
    /// with cities or countries, one with autonomous systems.
    pub fn open(dir: &Path) -> Self {
        let dirs = || std::iter::once(dir.to_owned()).chain(SYSTEM_DIRS.map(PathBuf::from));
        let open = |kinds: &[&str]| {
            kinds
                .iter()
                .flat_map(|kind| dirs().filter_map(|dir| find(&dir, kind)))
                .find_map(|path| {
                    // SAFETY: the mapping is only read, and databases are
                    // replaced by renaming a new file over the old one, which
                    // leaves the mapped file intact.
                    unsafe { Reader::open_mmap(path) }.ok()
                })
        };
        Self {
            places: open(&["city", "country"]),
            operators: open(&["asn"]),
        }
    }

    /// Whether any database was found.
    pub fn available(&self) -> bool {
        self.places.is_some() || self.operators.is_some()
    }

    pub fn lookup(&self, addr: IpAddr) -> Origin {
        let mut origin = Origin::default();
        if let Some(city) = decode::<geoip2::City>(self.places.as_ref(), addr) {
            let name = |names: &geoip2::Names| {
                // English where the database has it, else any name it has.
                names
                    .english
                    .or(names.german)
                    .or(names.french)
                    .or(names.spanish)
                    .or(names.brazilian_portuguese)
                    .or(names.russian)
                    .or(names.japanese)
                    .or(names.simplified_chinese)
                    .map(str::to_owned)
            };
            let country = name(&city.country.names);
            origin.place = match (name(&city.city.names), country) {
                (Some(city), Some(country)) => Some(format!("{city}, {country}")),
                (city, country) => city.or(country),
            };
            origin.country = city.country.iso_code.map(str::to_owned);
        }
        if let Some(asn) = decode::<geoip2::Asn>(self.operators.as_ref(), addr) {
            origin.operator = match (
                asn.autonomous_system_organization,
                asn.autonomous_system_number,
            ) {
                (Some(name), Some(number)) => Some(format!("{name} (AS{number})")),
                (Some(name), None) => Some(name.to_owned()),
                (None, Some(number)) => Some(format!("AS{number}")),
                (None, None) => None,
            };
        }
        origin
    }
}

fn decode<'a, T: serde::Deserialize<'a>>(
    reader: Option<&'a Reader<Mmap>>,
    addr: IpAddr,
) -> Option<T> {
    reader?.lookup(addr).ok()?.decode().ok()?
}

/// The first `.mmdb` file in `dir` whose name contains `kind`.
fn find(dir: &Path, kind: &str) -> Option<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let name = name.to_lowercase();
            name.ends_with(".mmdb") && name.contains(kind)
        })
        .collect();
    files.sort();
    files.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_databases_nothing_is_known() {
        let geo = Geo::default();
        assert!(!geo.available());
        assert_eq!(geo.lookup("192.0.2.1".parse().unwrap()), Origin::default());
    }

    #[test]
    fn finds_databases_by_kind() {
        let dir = std::env::temp_dir().join(format!("charon-geo-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for name in ["dbip-asn-lite.mmdb", "dbip-city-lite.mmdb", "notes.txt"] {
            fs::write(dir.join(name), b"").unwrap();
        }
        assert_eq!(find(&dir, "city"), Some(dir.join("dbip-city-lite.mmdb")));
        assert_eq!(find(&dir, "asn"), Some(dir.join("dbip-asn-lite.mmdb")));
        assert_eq!(find(&dir, "country"), None);
        fs::remove_dir_all(&dir).unwrap();
    }
}
