use anyhow::{Context, Result};
use clap::Parser;
use rayon::prelude::*;
use serde::Serialize;
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::mem::size_of;
use std::path::PathBuf;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_HANDLE_EOF, HANDLE, INVALID_HANDLE_VALUE, GENERIC_READ};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_ENUM_USN_DATA, MFT_ENUM_DATA_V0, USN_RECORD_V2, USN_RECORD_V3,
};

/// WizTree-like CLI for AI - Fast Disk Analyzer
#[derive(Parser, Debug)]
#[command(author, version, about = "High-Speed NTFS Disk Analyzer (AI-optimized JSONL output)")]
struct Args {
    #[arg(short, long, default_value = "C:")]
    target: String,

    #[arg(long)]
    min_size: Option<u64>,

    #[arg(long)]
    max_size: Option<u64>,

    #[arg(short, long)]
    output: Option<PathBuf>,

    #[arg(long, default_value = "jsonl")]
    out_type: String,
}

#[derive(Serialize)]
struct FileNode {
    path: String,
    size_kb: u64, 
    is_dir: bool,
    parent: String,
}

struct RecordInfo {
    name: String,
    parent_frn: u64,
    is_dir: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();

    let mut out: Box<dyn Write> = match &args.output {
        Some(path) => Box::new(BufWriter::new(File::create(path)?)),
        None => Box::new(std::io::stdout()),
    };

    let drive_letter = args.target.trim_end_matches('\\').trim_end_matches('/');
    let volume_path = format!("\\\\.\\{}", drive_letter);
    let volume_hstring = HSTRING::from(&volume_path);

    let handle_result = unsafe {
        CreateFileW(
            PCWSTR(volume_hstring.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    };

    let handle = match handle_result {
        Ok(h) => {
            if h.is_invalid() {
                anyhow::bail!("Failed to open volume handle for {}", volume_path);
            }
            h
        },
        Err(e) => {
            if e.code().0 == -2147024891 /* E_ACCESSDENIED */ || e.code().0 == 5 {
                anyhow::bail!("Lack of Priviledge, run it under admin priviledge");
            }
            return Err(e.into());
        }
    };

    let mut mft_enum_data = MFT_ENUM_DATA_V0 {
        StartFileReferenceNumber: 0,
        LowUsn: 0,
        HighUsn: i64::MAX,
    };

    let mut buffer: Vec<u8> = vec![0; 1024 * 1024];
    let mut records: HashMap<u64, RecordInfo> = HashMap::with_capacity(2_000_000);

    eprintln!("Phase 1: Scanning MFT via FSCTL_ENUM_USN_DATA...");

    loop {
        let mut bytes_returned = 0;
        let result = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_ENUM_USN_DATA,
                Some(&mft_enum_data as *const _ as *const c_void),
                size_of::<MFT_ENUM_DATA_V0>() as u32,
                Some(buffer.as_mut_ptr() as *mut c_void),
                buffer.len() as u32,
                Some(&mut bytes_returned),
                None,
            )
        };

        if result.is_err() {
            let err = result.unwrap_err();
            if err.code().0 == 0x80070026u32 as i32 || err.code().0 == 38 {
                break;
            }
            anyhow::bail!("DeviceIoControl failed: {}", err);
        }

        if bytes_returned < 8 { break; }

        let next_frn = unsafe { *(buffer.as_ptr() as *const u64) };
        mft_enum_data.StartFileReferenceNumber = next_frn;

        let mut p = 8;
        while p < bytes_returned as usize {
            let record_len = unsafe { *(buffer.as_ptr().add(p) as *const u32) };
            if record_len == 0 { break; }

            let major_version = unsafe { *(buffer.as_ptr().add(p + 4) as *const u16) };
            
            if major_version == 2 {
                let record = unsafe { &*(buffer.as_ptr().add(p) as *const USN_RECORD_V2) };
                
                let name_len = (record.FileNameLength / 2) as usize;
                let name_ptr = unsafe { buffer.as_ptr().add(p + record.FileNameOffset as usize) as *const u16 };
                let name_slice = unsafe { std::slice::from_raw_parts(name_ptr, name_len) };
                let name = String::from_utf16_lossy(name_slice);

                let is_dir = (record.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                
                records.insert(record.FileReferenceNumber, RecordInfo {
                    name,
                    parent_frn: record.ParentFileReferenceNumber,
                    is_dir,
                });
            } else if major_version == 3 {
                let record = unsafe { &*(buffer.as_ptr().add(p) as *const USN_RECORD_V3) };
                
                let name_len = (record.FileNameLength / 2) as usize;
                let name_ptr = unsafe { buffer.as_ptr().add(p + record.FileNameOffset as usize) as *const u16 };
                let name_slice = unsafe { std::slice::from_raw_parts(name_ptr, name_len) };
                let name = String::from_utf16_lossy(name_slice);

                let is_dir = (record.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                
                let frn = u64::from_le_bytes(record.FileReferenceNumber.Identifier[0..8].try_into().unwrap());
                let pfrn = u64::from_le_bytes(record.ParentFileReferenceNumber.Identifier[0..8].try_into().unwrap());

                records.insert(frn, RecordInfo {
                    name,
                    parent_frn: pfrn,
                    is_dir,
                });
            }
            p += record_len as usize;
        }
    }

    unsafe { CloseHandle(handle) };
    
    eprintln!("Phase 2: MFT scan complete. Found {} records. Reconstructing paths...", records.len());

    let mut nodes: Vec<FileNode> = Vec::with_capacity(records.len());

    for (_frn, info) in &records {
        let mut path_parts = Vec::new();
        path_parts.push(info.name.clone());
        
        let mut curr_parent = info.parent_frn;
        let mut depth = 0; 
        while curr_parent != 0 && depth < 100 {
            if let Some(pinfo) = records.get(&curr_parent) {
                path_parts.push(pinfo.name.clone());
                curr_parent = pinfo.parent_frn;
            } else { break; }
            depth += 1;
        }
        
        path_parts.reverse();
        
        let mut full_path = drive_letter.to_string();
        for part in &path_parts {
            full_path.push('\\');
            full_path.push_str(part);
        }

        let mut parent_path = drive_letter.to_string();
        if path_parts.len() > 1 {
            for part in &path_parts[0..path_parts.len() - 1] {
                parent_path.push('\\');
                parent_path.push_str(part);
            }
        } else {
            parent_path.push('\\');
        }

        nodes.push(FileNode {
            path: full_path,
            size_kb: 0, 
            is_dir: info.is_dir,
            parent: parent_path,
        });
    }

    eprintln!("Phase 3: Fetching precise file sizes in parallel...");
    
    nodes.par_iter_mut().for_each(|node| {
        if !node.is_dir {
            // Using symlink_metadata avoids following symlinks unexpectedly and is very fast
            if let Ok(meta) = std::fs::symlink_metadata(&node.path) {
                node.size_kb = meta.len() / 1024;
            }
        }
    });

    eprintln!("Phase 4: Outputting JSONL...");
    
    if args.out_type == "json" { writeln!(out, "[")?; }

    let mut first = true;
    for node in &nodes {
        // Apply CLI size filters
        if let Some(min) = args.min_size {
            if node.size_kb < min { continue; }
        }
        if let Some(max) = args.max_size {
            if node.size_kb > max { continue; }
        }

        if args.out_type == "jsonl" {
            writeln!(out, "{}", serde_json::to_string(&node)?)?;
        } else {
            if !first { writeln!(out, ",")?; }
            write!(out, "  {}", serde_json::to_string(&node)?)?;
            first = false;
        }
    }

    if args.out_type == "json" { writeln!(out, "\n]")?; }
    eprintln!("Done.");
    Ok(())
}
