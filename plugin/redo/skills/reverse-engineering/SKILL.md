---
name: reverse-engineering
description: >-
  Reverse-engineer native PE/ELF/Mach-O binaries (with Zword, Ghidra 12.2, and Radare2),
  Apple containers/kernelcaches/dyld caches, Motorola DSP56300 firmware/ROMs, C++ RTTI/VTables,
  IDA .i64 databases, .NET assemblies, Android APKs, PyInstaller/Python bytecode,
  Go binaries, WebAssembly, and Electron ASAR archives using the containerized redo MCP server.
---

# Reverse Engineering Workflow (`redo`)

Use the `redo` MCP server whenever analyzing compiled binaries, DSP firmware, or packed archives.

## 1. Per-Project Path Handling
- Pass the relative path inside the active project (e.g. `samples/target.exe`) or full path inside the active workspace directly to the MCP tools.
- All extracted files, decompilations, DSP assembly listings, algorithm skeletons, Zword stores (`<project>/output/zword_store`), and cached Ghidra projects (`<project>/output/ghidra_cache`) are automatically written to `<project>/output/`.

## 2. Zword vs. Ghidra: When to Use Which
- **Prefer Zword (`zword_*`) FIRST** for:
  - Standard **PE / ELF / Mach-O** binaries (`x86-64`, `i386`, `AArch64/arm64e`, `ARM32/Thumb`, `RISC-V`, `PowerPC`, `MIPS`, `m68k`, 16-bit NE/DOS): millisecond–second single-function decompilation (`zword_decompile_function`) and whole-binary sweeps (`zword_decompile_all`) with low RAM and auto-loaded DWARF/PDB + C++ RTTI vtable resolution.
  - **Byte-backed provenance** (`output_mode="evidence"` / `"json"`): explicitly separates observed bytes/tables from inferred pseudocode and flags `complete` vs `partial`.
  - **One-call xrefs, callers/callees, call-site arguments (`caller_args`), backward/forward dataflow (`value_origin`/`value_uses`), string xrefs (`zword_search(mode="string")`), crypto constant search (`mode="constant"`), and instruction/byte patterns**.
  - **Binary diffing** (`zword_diff_binaries`) and **safe lifted-IR emulation** (`zword_emulate_function`, x86-64/AArch64) without host code execution.
  - **Apple formats** (IPSW, IM4P/IMG4, iBoot, SEP, kernelcaches, dyld shared caches, ObjC/Swift metadata), **Intel HEX / S-record / UF2** (Cortex-M/ARM/AArch64/m68k), **console binaries** (PS1–PS5, Vita, Wii U RPX/RPL, Xbox XBE, GBA), and **read-only IDA `.i64` inspection** (`zword_inspect`).
- **Use Ghidra (`ghidra_*`) INSTEAD OF (or after) Zword** for:
  - **Unsupported / exotic ISAs**: Motorola DSP56300 (`processor="DSP56300:BE:24:default"`), TriCore, SuperH, PIC, 8051, ColdFire, Z80, eBPF, or HEX/SREC/UF2 images targeting RISC-V/Xtensa/AVR/8051.
  - **Headerless raw `.bin`/`.rom` firmware blobs outside Zword's raw loader**: raw Big-Endian PowerPC (`PowerPC:BE:32:default`), raw MIPS, raw RISC-V, raw SPARC — use `ghidra_*` + `r2_*`.
  - **Fallback on `partial` / `unsupported` Zword functions**: unvalidated indirect jump tables (`__jump_indirect`), complex C++/Rust exception catch blocks, ELF `-fno-plt` GOT calls, or custom calling conventions.
  - **Custom Ghidra Java/Python post-scripts (`ghidra_headless_analyze`)** or custom memory loaders (you can move annotations between Zword and Ghidra via `zword_firmware_and_apple(mode="interop_import"|"interop_export")`).

## 3. Recommended Analysis Sequence
1. **Triage, Section Offsets & VA->File-Offset Resolution**:
   - Call `file_triage` and `diec_detect` to identify file format, compiler, linker, protector/packer (UPX, VMProtect, Themida), and section entropy.
   - Call `pe_elf_headers` for section VAs, RVAs, raw file offsets (`PointerToRawData` / `sh_offset`), Shannon entropy, exports, TLS callbacks, and PE resource directories. Pass `lookup_va="0x870b50, 0x8714e0"` to resolve one or more VAs/RVAs directly to their raw file offsets.
   - Call `zword_inspect` for fast inspection of PE details (`pe_detail=True`), Mach-O/Apple containers, console formats, or `.i64` IDA databases (`i64_section="functions"|"names"|"types"`).
   - Call `yara_scan` (`ruleset="all_die"`, `"peid"`, `"packer"`, or `"crypto"`) to scan for packer or cryptographic signatures.
2. **Native & C++ Binary Analysis (Zword Primary, Ghidra/r2 Secondary) + Raw Firmware + Algorithm Skeletons**:
   - Use **Zword** for fast discovery, cross-referencing, and decompilation:
     - `zword_find_functions` (search by name/substring, resolve `address="0x..."`, or list functions without a sweep).
     - `zword_search` (`mode="string"` for strings + referencing functions, `"constant"` for magic/crypto constants like `crc32`/`aes_sbox`, `"instructions"`, `"bytes"`, `"classes"`/`"class"` for C++ RTTI/vtables).
     - `zword_xrefs_and_callgraph` (`mode="callers"|"callees"|"xrefs"|"caller_args"|"value_origin"|"value_uses"`).
     - `zword_decompile_function` (`output_mode="text"|"evidence"|"emit_c"|"json"`) or `zword_decompile_all` (multi-threaded sweep decoded to a searchable `.c` file in `<project>/output/`).
     - `zword_diff_binaries` to compare two builds, or `zword_emulate_function` to evaluate pure decoders/checksums safely in Zword's lifted IR emulator.
   - Also call `cpp_rtti_and_vtables` for direct MSVC/Itanium VTable address recovery, `r2_disassemble_function` for fast raw assembly verification, and `ghidra_decompile_function` (`fast_mode=True` on >5MB binaries) whenever Zword marks a function `partial`/`unsupported` or for exotic ISAs.
   - For **raw firmware blobs**:
     - Cortex-M, ARM, AArch64, m68k/m68020, GBA, DOS `.COM`, Apple iBoot/SEP, Intel HEX/S-record/UF2: use `zword_firmware_and_apple(mode="firmware", operation="inspect"|"select", arch=..., base_address=...)`, then pass the returned `binary_id` to `zword_decompile_function` / `zword_decompile_all`.
     - Headerless raw **PowerPC (`ppc_be`)**, MIPS, RISC-V, SPARC, TriCore blobs: pass `arch="ppc", bits=32, big_endian=True` (and optional `base_addr="0x..."`) to `r2_*` / `generate_algorithm_skeleton`, and `processor="PowerPC:BE:32:default"` (and optional `base_address="0x..."`) to `ghidra_decompile_function`, `ghidra_list_functions`, or `ghidra_decompile_all`.
   - Call `generate_algorithm_skeleton` (`target_language="python"` or `"csharp"`, optional `table_vas="0x870b50:256, 0x8714e0:72"`) to extract a function's Control Flow Graph (`agfj`), pseudocode (`pdc`), immediate constants, and referenced `.rdata`/`.data` lookup tables into a runnable `.py` or `.cs` implementation skeleton in `<project>/output/`.
3. **Motorola DSP56300 Firmware & DSP Analysis**:
   - Call `dsp56300_disassemble` to decode 24-bit Motorola DSP56300 program words into readable assembly (`dsp56300-disasm`).
   - Choose `word_format`:
     - `"u24be"` (default): 3 bytes/word, big-endian (native DSP56300 ROM order).
     - `"u24le"`: 3 bytes/word, little-endian.
     - `"u32le"`: 4 bytes/word, little-endian padded.
     - `"u32be"`: 4 bytes/word, big-endian padded.
     - `"u24be_swap16"`: 16-bit byte-swapped EPROM image.
   - Use `byte_offset` and `byte_length` when DSP56300 code is embedded inside a larger host binary or firmware file, and `save_output=True` to persist the full `.asm` file in `<project>/output/` for `search_workspace_files`.
   - Call `dsp56300_assemble` (`dsp56300-asm`) to assemble `.asm` files or inline DSP56300 instructions into binary or `.lod` format.
4. **Managed / Bytecode / Archive Targets**:
   - **.NET / C#**: `dotnet_list_types`, `dotnet_decompile` (prefer `ilspycmd` for full C# projects)
   - **Android / JVM**: `jadx_extract_manifest`, `jadx_list_classes`, `jadx_decompile_class`, `apktool_decode` (prefer `jadx` for idiomatic Java)
   - **Python**: `pyinstaller_extract_and_decompile`, `pyc_decompile`
   - **Go**: `go_extract_symbols` + `zword_decompile_function`
   - **WebAssembly**: `wasm_decompile`
   - **Electron / JS**: `asar_list`, `asar_extract`, `js_deobfuscate`, `js_beautify_file`
5. **Binary Hex Inspection, Conversion & CyberChef-Style Crypto Transforms**:
   - Call `binary_hex_dump` to inspect raw binary windows by `[byte_offset, byte_length]` or `[virtual_address, byte_length]` (e.g. `virtual_address="0x870b50"`) as `canonical` hex+ASCII, `u24be` 24-bit DSP words, `u32le`/`u32be`, `spaced`, `raw`, or `c_array`, or to locate byte sequences with `search_hex_pattern` (e.g. `"F0 43 ?? 00"`).
   - Call `binary_hex_convert` (`binhexconv` / `bin2hext`) to convert binary/SysEx/ROM files or VA slices to hexadecimal text in `<project>/output/` (`direction="bin_to_hex"`) and convert hex text back into binary (`direction="hex_to_bin"`).
   - Call `crypto_and_data_transform` to decrypt, encrypt, decompress, or word-swap binary data directly from `input_hex` or `file_path` + `virtual_address`/`byte_offset`:
     - Supports `"blowfish"`, `"blowfish_custom_boxes"` (loads custom 18-entry P-box and 4x256 S-boxes directly from `pbox_va`/`pbox_offset` and `sbox_va`/`sbox_offset` with configurable `box_endian="le"|"be"` and `block_endian="le"|"be"`), `"rc4"`, `"aes"`, `"des"`, `"3des"`, `"chacha20"`, `"xor"`, `"zlib"`, `"raw_deflate"`, `"lzma"`, `"swap32"`, `"swap16"`, and `"hashes"`.
