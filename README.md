# Day Eight: PE Imports/Libraries Lister

A Zig-based static analysis tool that parses PE import tables and lists DLL dependencies plus imported APIs.

## Features

- Parse PE32 and PE32+ binaries
- List imported DLLs and function names
- Show ordinal imports
- Summary of total DLL and API imports
- DLL-only mode for fast triage

## Build

```bash
# Standard build
zig build-exe implist.zig -O ReleaseSmall

# Optimized Windows build
zig build-exe implist.zig -target x86_64-windows-gnu -O ReleaseSmall -fstrip -femit-bin="implist.exe"
```

## Usage

```bash
# Full import listing
implist sample.exe

# DLL names only
implist sample.exe --dlls-only

# Help
implist --help
```

## Options

| Option | Description |
|--------|-------------|
| `-d`, `--dlls-only` | Show only DLL names |
| `-h`, `--help` | Show help |

## Example Output

```text
=== PE Import Analysis ===
File:      C:\Windows\System32\notepad.exe
Type:      PE32+ (x64)
Sections:  8
ImportRVA: 0x2f000

[1] KERNEL32.dll
    - GetLastError
    - CreateFileW
    - ReadFile
    (42 import(s))

[2] USER32.dll
    - MessageBoxW
    - DispatchMessageW
    (18 import(s))

Summary: 5 DLL(s), 128 import(s)
```

## Why It Matters

Import tables quickly reveal probable binary behavior:

- Network APIs suggest C2 or download behavior
- Memory/thread APIs suggest injection capability
- Crypto APIs suggest encryption/ransomware potential
- Registry/service APIs suggest persistence tactics

## Related Tools

- Day Four: PE Parser (`peparse`)
- Day Five: Entropy Calculator (`entropy`)
- Day Six: Pattern Scanner (`patternscan`)
- Day Seven: Hex Viewer (`hexview`)

## License

MIT License - See LICENSE file
