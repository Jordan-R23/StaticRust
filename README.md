# StaticRust
<<<<<<< HEAD

<a href="preview.mp4"><img src="logo.png" alt="StaticRust" width="160"></a>

[Watch the preview](preview.mp4)

Drop a Windows binary on it and read the file. Headers, sections, imports, strings, a registry path, a packer name painted on a section. The sample stays on disk. StaticRust only reads bytes.

It is a desktop window on Windows, and the same report on the command line. The program is `StaticRust.exe`. Useful when you want a first look before a disassembler, or a JSON report you can keep.

## Open it

If you already have the executable:

```text
StaticRust.exe
StaticRust.exe C:\Windows\System32\notepad.exe
```

With no path, a picker asks for an `.exe`, `.dll`, `.sys`, or `.ocx`. Cancel it and the window stays on **Open a file**. You can also drop a PE, or a JSON report from `--json`, onto the window.

The window needs its page. A build from this folder finds `ui/out` on its own. If you copy the executable somewhere else, copy `ui/out` next to it and name that folder `ui`, so `ui/index.html` sits beside `StaticRust.exe`.

## Build

Rust 1.88 or newer. The window is Windows-only. `--cli` and `--json` also run elsewhere.

```bash
cargo test
cargo install --path .
```

`cargo install` puts `StaticRust` on your PATH. The window still needs the page:

```bash
cd ui
corepack pnpm install
corepack pnpm build
```

`corepack pnpm build` writes `ui/out`. Until that folder exists, the window says the interface was not found.

## The window

The title bar is StaticRust’s own: drag it, minimize, maximize, close. The sidebar is the report. The search box finds imports, strings, and resources. **Markdown** and **HTML** save a copy of what you are looking at. **Close report** returns to the empty prompt. Recent files stay in this window.

| Page | What you get |
| --- | --- |
| Overview | File name, hashes, the section map, and a verdict taken only from Findings. |
| Headers | DOS, COFF, optional header, ASLR / DEP / CFG, data directories. |
| Sections | Addresses, sizes, entropy, permissions. Open one for the bytes. |
| Resources | Version, manifest, icons, and other leaves. A leaf can be saved. |
| Imports | Every import, including delay-load, with a mark on catalog hits. |
| Flagged APIs | Only the watched functions: DLL, name or ordinal, severity, class, IAT, file offset. |
| Exports | Name, ordinal, RVA. |
| Strings | ASCII and UTF-16LE, with offset. Search, or filter by URL, registry, file, keyword, or payload. |
| IOCs | The same strings, grouped and ready to copy. |
| Findings | Structural notes, ordered high, medium, low, info. |
| Packers | Section-name hits: UPX, Themida, VMProtect, Enigma, ASPack, MPRESS, PECompact, and a few more. |
| Signature | Whether a certificate table is present, and the signer name when the blob parses. |
| Reputation | VirusTotal and MalwareBazaar by SHA-256. Your API key stays in this window. |
| Raw JSON | The report object, schema version included. |

### Sections and a flagged API

Pick a section and you get a hex dump on the left and a decode on the right. Decode starts on assembly. Text, UTF-16, dwords, and qwords are there too. Hover a hex byte and the assembly mark follows it. Addresses can be shown as file offset, RVA, or VA. Import operands keep their hex and gain `DLL!name`.

Flagged APIs has a row you can click. Decode then offers a menu of those APIs. **Previous** and **Next** walk the places where the chosen API is referenced. If the scan finds no instruction, you land on the import slot instead.

Select text anywhere in the report, right-click, and choose **Format selection**. A small window opens. You can drag it and close it. It shows the selection as text, UTF-16, dwords, qwords, or assembly. It formats bytes you already selected. It does not write shellcode.

### Verdict, findings, and IOCs

Overview has four words, and only Findings feed them:

- no findings → **No findings**
- any high → **Malicious**
- else any medium → **Suspicious**
- otherwise → **Review**

An info finding is enough to leave **No findings**. Signed or unsigned is shown on its own and does not change that word.

Flagged APIs are the catalog: memory, injection, execution, dynamic resolve, network, registry, anti-analysis, discovery. Findings repeats those hits as `suspicious-import` and adds structure: RWX, high entropy, a packed-import hint, a packer section name, TLS callbacks, a broken entry point, checksum mismatch, overlapping sections, an executable section with no raw bytes, a virtual-size gap, a zero or future timestamp, odd alignment, a high-entropy overlay, a CLR assembly.

IOCs come from strings. They are URLs (`http`, `https`, `ftp`, `hxxp`, `hxxps`, `www.`), IPv4 addresses, domains, registry hives and paths such as `CurrentVersion\Run`, mutex names, credential and payload words, and names ending in `.exe`, `.scr`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.hta`, or `.msi`. A host inside a URL is not listed again as a domain. `beacon.example.test` stays a domain. These groups do not change the overview verdict.

Packers are section names plus a short list of markers (`UPX!`, `VMProtect`, `ASPack`, and a few more). That is not Detect It Easy, and it is not an unpacker. A high-entropy `.rsrc` is not called UPX.

### Signature and reputation

No certificate table means unsigned, and the rest of the file is still read. A table that points at garbage stays in the report with a note, and the parse continues. The signer name is taken from an embedded certificate. StaticRust does not build the chain, check the digest, or decide that the publisher is trusted.

Reputation sends the SHA-256, and your key if you saved one. It does not upload the file. Keys live in this window’s storage (`staticrust.vtKey` and the MalwareBazaar key).

## Terminal

```text
StaticRust [file]
StaticRust <file> --cli [--strings] [--iocs]
StaticRust <file> --json [--strings] [--iocs]
```

| Argument | Effect |
| --- | --- |
| *(no flag)* | Open the window. |
| `<file>` | Path of the PE, or of a PE you want on the command line. |
| `--cli` | Text report on stdout. Starts with `StaticRust`. |
| `--json` | Pretty JSON on stdout. Schema version 1. |
| `--strings` | Attach ASCII and UTF-16LE strings. The window always includes them. |
| `--iocs` | Attach the indicator groups. Implies a string scan. The string list is printed only when `--strings` is also set. |

```bash
StaticRust
StaticRust C:\Windows\System32\notepad.exe
StaticRust .\demo.dll --cli --strings --iocs
StaticRust .\demo.dll --json > report.json
```

The window accepts a file up to 256 MB and keeps the first 50,000 strings. `--cli` and `--json` keep every string. The window listens on `127.0.0.1` only, so the page can load.

Errors go to stderr and the process exits 1. `--help` and `--version` exit 0. `--cli` or `--json` without a file exits 1:

```text
error: a file is required with --cli or --json
```

A buffer that is not a PE fails before any report. Two bytes, `MZ`, produce:

```text
error: truncated PE: need at least 64 bytes, found 2
```

On a non-Windows machine the window is unavailable. Pass `--cli` or `--json`.

JSON always includes headers, sections, imports, exports, hashes (MD5, SHA-256, and imphash when the imports allow it), Rich header, entry point, TLS, resources, signature, overlay, debug (PDB path), CLR, delay-load imports, checksum, packers, and findings. `strings` and `iocs` appear only when you ask for them on the command line. The window asks for both.

## Checklist

What is in the build:

- [x] Read the file in memory. The sample is never started.
- [x] Desktop window on Windows. Text and JSON from the command line.
- [x] Overview verdict from findings, plus headers, the section map, imports, delay-load, exports, strings, and IOCs.
- [x] Flagged APIs, with a menu in Decode and Previous / Next across references.
- [x] Section hex and assembly, formats for the selection, and resource leaves you can save.
- [x] Packer names from section names and from markers such as `UPX!`, `VMProtect`, and `ASPack`.
- [x] Toolchain hints: MSVC, MinGW, .NET, Go, Rust, Delphi.
- [x] Relocation block and entry counts.
- [x] Plain strings, plus XOR strings in the first 1 MB when a run looks like text.
- [x] Capability groups from the import catalog, beside the findings.
- [x] Signer name, certificate dates, and whether that certificate is self-signed. No chain check and no Authenticode digest check.
- [x] Resource list filter, and find text or hex inside the section page on screen.
- [x] VirusTotal and MalwareBazaar by SHA-256. The file is not uploaded.
- [x] Markdown and HTML export of the report.

Still to do. These are the parts a dedicated tool still does better:

- [ ] Detect It Easy's signature database, and a real unpacker. StaticRust only matches names and a short marker list.
- [ ] capa's rule corpus, FLOSS stack strings, and a decompiler that follows calls the way Ghidra does.
- [ ] Authenticode the way sigcheck does: digest, catalog, and trust. StaticRust stops at the embedded certificate.
- [ ] YARA, ssdeep, and TLSH.
- [ ] An assistant that can talk about the report. The parallel checks above are local rules, not a model.

## What it leaves out

No YARA rules. No ssdeep or TLSH. No full disassembler: assembly is a linear window over the bytes you are viewing, and jumps are not followed. No Authenticode chain check. VirusTotal is a hash lookup, not a file upload. The library forbids `unsafe`, and nothing in it starts the sample.

## Layout

```text
StaticRust/
├── .github/workflows/ci.yml   fmt, clippy, tests
├── src/                       library, command line, Windows window
├── tests/
├── ui/                        page the window serves
├── samples/                   local PE files; ignored except this README
├── logo.png                   window and taskbar icon
├── preview.mp4                short look at the window
├── Cargo.toml
└── LICENSE
```

`samples/` is a drop folder for files you build yourself. Tests do not read it. Do not commit malware, or a binary you cannot redistribute. See [samples/README.md](samples/README.md).

## License

MIT. See [LICENSE](LICENSE).
=======
A PE inspection tool written in Rust for analyzing Windows .exe/.dll/.sys/.ocx.
>>>>>>> e5dd39f66fc07685d9a34fc00588a0eef6b2ae2fa6c33057c61a3ccba0d67aa5
