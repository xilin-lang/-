# WireHawk

WireHawk is a local offline traffic analysis tool with both CLI and Tkinter GUI entry points.

This repository contains the source code and icon assets only. Large bundled third-party binaries, wordlists, sample captures, and generated analysis output are intentionally excluded from version control.

## Included

- `wirehawk.py`: CLI analysis entry point
- `wirehawk_gui.py`: Tkinter GUI
- `WireHawk1.0.3.spec`: PyInstaller build spec
- `wirehawk_icon.ico` / `wirehawk_icon.png`: app icons

## Requirements

- Python 3.10+
- `tshark` from Wireshark
- Optional: `hashcat`
- Optional: `rockyou.txt` or another wordlist for NTLM-related cracking features

Python packages:

```bash
pip install -r requirements.txt
```

## Quick Start

CLI:

```bash
python wirehawk.py input.pcapng -o wirehawk_output
```

GUI:

```bash
python wirehawk_gui.py
```

If `tshark`, `hashcat`, or `rockyou.txt` are not in common locations, configure them manually in the GUI or pass their paths on the CLI.

## Build

```bash
pyinstaller WireHawk1.0.3.spec
```

## Repository Notes

- Do not commit generated outputs, sample captures, bundled toolchains, or large dictionaries.
- If you want to distribute packaged executables, publish them through GitHub Releases instead of committing them into the repository.

## Intended Use

Use WireHawk only in environments and datasets you are authorized to analyze.
