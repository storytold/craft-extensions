//! Validates a publisher's reviewed catalogue against exact release archives before signing.

use craft_ext_core::index::{Index, MAX_INDEX_BYTES};
use craft_ext_store::store::Store;
use std::env;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() -> Result<(), Box<dyn Error>> {
    let [catalogue, archives, previous_version] = env::args_os()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "usage: check-catalogue CATALOGUE_JSON RELEASE_ARCHIVES PREVIOUS_VERSION")?;
    let previous: u64 = previous_version.to_str().ok_or("previous version must be a number")?.parse()?;
    let mut bytes = Vec::new();
    File::open(catalogue)?.take(MAX_INDEX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let index = Index::parse(&bytes, now, previous)?;
    if index.version <= previous {
        return Err("the catalogue version must increase on every publication".into());
    }
    let archives = PathBuf::from(archives);
    for entry in &index.entries {
        let file = archives.join(format!("{}-{}.zip", entry.id, entry.version));
        let mut bytes = Vec::new();
        File::open(&file)
            .and_then(|archive| archive.take(entry.size + 1).read_to_end(&mut bytes))
            .map_err(|error| format!("{}: {error}", file.display()))?;
        let temp = tempfile::tempdir()?;
        Store::at(temp.path()).install_catalogue_zip(&bytes, entry).map_err(|error| format!("{}: {error}", file.display()))?;
    }
    println!("{}", index.version);
    Ok(())
}
