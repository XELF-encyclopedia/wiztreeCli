# diskScannerCli

A high-speed, AI-oriented disk analyzer CLI built in Rust. It draws inspiration from tools like WizTree, utilizing Windows NTFS low-level APIs to achieve blazing fast disk scanning, outputting structured JSONL data designed specifically for AI consumption.

## Features

- **Blazing Fast Performance**: Bypasses conventional file system APIs for rapid traversal of the NTFS Master File Table (MFT).
- **AI-Optimized Output**: Defaults to `jsonl` (JSON Lines), where each file or directory is a flat JSON object containing path, size, depth, and parent information. This prevents memory overflow when parsing millions of files in LLM contexts.
- **Granular Filtering**: Filter scans by minimum/maximum size (`--min-size`, `--max-size`), maximum traversal depth (`--max-depth`), and specific file extensions (`--include-ext`, `--exclude-ext`).
- **Strict Privilege Management**: Automatically detects if it is running in an elevated (Administrator) context. If not, it safely exits with a structured JSON error to inform AI agents to request privilege escalation.

## Usage

*Note: Requires Administrator privileges to access raw volume/NTFS data.*

```bash
# Basic scan of C: drive, outputting to JSONL
diskScannerCli.exe --target C: 

# Scan with filters: Only files > 10MB, max depth 3
diskScannerCli.exe -t C: --min-size 10240 --max-depth 3

# Export output to a specific file
diskScannerCli.exe -t C: --output results.jsonl

# Output in a single JSON array (warning: high memory usage for whole drives)
diskScannerCli.exe -t C: --out-type json
```

## Build Instructions

Requires the Rust toolchain.

```bash
git clone https://github.com/XELF-encyclopedia/diskScannerCli.git
cd diskScannerCli
cargo build --release
```

## JSONL Output Format

Each line represents a `FileNode` object:

```json
{"path":"C:\\Users","size_kb":0,"is_dir":true,"depth":1,"parent":"C:\\"}
{"path":"C:\\Users\\admin\\Desktop\\huge_video.mp4","size_kb":1048576,"is_dir":false,"depth":4,"parent":"C:\\Users\\admin\\Desktop"}
```
