#![forbid(unsafe_code)]
use ruzt_fs::MemoryStore;
use ruzt_image::{create, open_read_only};
use std::{env, io, path::Path, process::ExitCode};
const USAGE: &str = "usage: ruzt-image create-v0 NEW_IMAGE SIZE_MIB | ruzt-image inspect IMAGE";

fn describe(store: &MemoryStore) {
    let files = store.committed_files().count();
    let bytes: u64 = store.committed_files().map(|(info, _)| info.bytes).sum();
    println!(
        "generation {}   files {files}   data bytes {bytes}",
        store.generation()
    );
    let mut queue = vec![store.root()];
    while let Some(folder) = queue.pop() {
        let mut cursor = ruzt_fs::ObjectId(0);
        while let Some(entry) = store
            .next_entry(folder, cursor)
            .expect("valid mounted folder")
        {
            cursor = entry.info.id;
            println!(
                "  id {}   parent {}   v{}   {:?}   {} bytes   {:?}",
                cursor.0,
                folder.object_id().0,
                entry.info.version,
                entry.info.kind,
                entry.info.bytes,
                entry.name.as_str()
            );
            if entry.info.kind == ruzt_fs::Kind::Folder {
                queue.push(
                    store
                        .lookup(folder, entry.name.as_str())
                        .expect("enumerated folder"),
                );
            }
        }
    }
}

fn inspect(path: &Path) -> io::Result<()> {
    let mut v = open_read_only(path)?;
    println!("RuztFS v0   unencrypted   live");
    describe(v.store().expect("just mounted"));
    for id in v.snapshots().collect::<Vec<_>>() {
        let store = v
            .read_snapshot(id)
            .map_err(|error| io::Error::other(format!("snapshot {id} failed: {error:?}")))?;
        print!("snapshot ");
        describe(&store);
    }
    Ok(())
}

fn run() -> io::Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    match args.as_slice() {
        [op, path, size] if op == "create-v0" => {
            create(
                path.as_ref(),
                size.to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(usage)?,
            )?;
            println!("Created an unencrypted RuztFS v0 development image.");
            Ok(())
        }
        [op, path] if op == "inspect" => inspect(path.as_ref()),
        _ => Err(usage()),
    }
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
