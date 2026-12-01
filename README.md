# SS Tool

A Windows **Minecraft screenshare scanner** for server staff. Run it, accept the admin prompt, and a single spinning dial shows progress while it checks the **currently running** Minecraft client. When it finishes, the report is **copied to the clipboard** and the player pastes it to staff.

> ## ⚠️ This project was PARTIALLY MADE BY AI
> SS Tool is **mostly human-made**. The original tool was written entirely by a human. It was then extended with the help of an AI assistant ([Claude](https://claude.ai) by Anthropic), which was used to add and rework features (for example the progress dial, the clipboard report, the launcher detection, the memory-scan speedups, and the signatures and checks taken from the guides and scripts credited below) and to write tests and this documentation. The exact AI/human split has not been measured.
>
> **AI-assisted code can contain mistakes. Read the code before you trust it, and never treat a report as proof on its own** (see [Limitations](#limitations)).
And im not gonna be one of those devs that say "I didnt use ai!! i swear" it was mostly human i got ai to expand (and ai to read all 200 pages of red lotus) it helped me through looking through repositorys and the main script was without ai but ai kinda like finished it and extended it, also you need to be able to read like the flags because like every other tool... IT false flags 
## Features

- **Only flags what is running.** Owning a cheat client's files is not a violation; running one is. The default scan inspects the live Minecraft process(es), not every file on disk.
- **Auto SS, about a minute.** Picks the Minecraft processes using the most memory, scans their memory and modules in parallel, and checks the bypass tricks listed in the credited guides (hosts file, Prefetch integrity, stopped logging services, event logs, USN journal and Recycle Bin activity around the screenshare).
- **Injection checks.** Looks inside the running game for hooked input and render functions, threads running from memory no DLL backs, and Java options that silently load agents. Hooks that end in a real DLL (overlays, recorders) are only notes.
- **Mod jar integrity.** Flags jars edited after they were built, swapped while the game was running, or hiding an `.exe`.
- **PC-swap checks.** Local, offline signs of a proxy through a second PC: internet sharing, port redirects, traffic-redirect drivers.
- **Evidence-wiping commands.** Win+R history, and PowerShell events and history from the last hour.
- **Tokens removed.** Login tokens and cookies found next to a match are blanked before the report is made.
- **Works with any launcher.** Detects which launcher started the client (Modrinth App, Feather, Lunar, Badlion, LabyMod, CurseForge, Prism, PolyMC, MultiMC, ATLauncher, GDLauncher, TLauncher, SKLauncher, HMCL, PCL, official launcher and others) and finds each client's real game folder.
- **Mods folder listing.** Lists every file in each running client's `mods` folder, with size and modified time.
- **Report size.** The report states how big it is and how much of the 20 MB limit is left.
- **Clipboard-only output.** No server, no webhook, no PIN, no config file. The report is capped under 20 MB. Nothing is written to disk unless you pass `--save`.
- **Detection only.** It never runs, injects or downloads anything from the files it inspects.
- **Separate scan process.** Closing the dial does not stop the scan.
- **Windows only, no dependencies.** Python standard library only; the `.exe` is built with PyInstaller.

## Quick run

On the PC being checked, open **Windows PowerShell** and paste:

```powershell
irm https://raw.githubusercontent.com/imafishtrue/wells-ss-tool/main/run.ps1 | iex
```

It asks for consent, downloads `SSTool.exe` from this repository's release, runs it only if its SHA-256 matches the one in [run.ps1](run.ps1), and deletes it when the dial is closed and the scan has ended. Keep the PowerShell window open until then.

**Works on:** 64-bit Windows 10 and 11, any display language, with no Python or other install. On ARM PCs it needs Windows 11 and skips the hook check. Without administrator rights it still runs, and the report says what was not checked.

If PowerShell is blocked, download `SSTool.exe` from the [releases page](https://github.com/imafishtrue/wells-ss-tool/releases/latest) instead.

## Usage

Double-click `SSTool.exe` (or run `python ss_tool.py`) and accept the Windows admin prompt. Admin rights are needed for the memory scan of service processes, the USN journal and Prefetch. Without them the scan still runs but skips those checks and says so in the report.

When the dial says **REPORT COPIED**, paste the clipboard into your staff channel. If the clipboard can't be used, the report is saved next to the program and the dial says **SEE STAFF**.

### Command line

```
SSTool.exe scan [options]
  --mc-only         only scan the running Minecraft process
  --forensic        also report files, history and tampering on disk (slower)
  --no-memory       skip the process-memory string scan
  --max-java N      deep-scan at most N Minecraft processes (default 3, highest memory first)
  --no-admin        do not request administrator rights
  --alt NAME        search launcher/Minecraft folders for a banned username or UUID
  --verify-online   look up each mod's SHA-1 on Modrinth (sends hashes to api.modrinth.com)
  --dry-run         print the report and save it to a file (clipboard untouched)
  --save            also save the report to a file next to the program
```

The command line asks for typed consent (`YES`) before scanning. The exe has no console, so when you start it from a terminal use `Start-Process -Wait -NoNewWindow .\SSTool.exe -ArgumentList scan,--dry-run`.

## Build from source

Requires Windows and Python 3.10+.

```powershell
python -m pip install pyinstaller
.\build.ps1
```

The exe is written to `dist\SSTool.exe` (about 14 MB) and its SHA-256 is pinned in `run.ps1`, so release that exact file under the version named there. Prebuilt exes are not stored in the repository; publish them as GitHub release assets.

## Privacy

The scan reads running-process information, the memory of the Minecraft process (and, with admin rights, the DcomLaunch service), file names and jar contents in the game folder, and a few Windows artifacts (local network settings, Win+R and recent PowerShell commands, hosts file, Prefetch, services, event logs, USN journal, Recycle Bin metadata). It does **not** read browser data, passwords or the contents of personal documents. The only network request the program can make is the optional `--verify-online`; the PowerShell launcher also downloads the exe. Text that happens to be in Minecraft's memory, such as window titles, can appear next to a match. The report lists exactly what was found, and the player can read it before pasting.

## Limitations

- Detection is heuristic. **Findings are leads for a human staff member, not proof.** Review them with the player.
- A client that is closed, renamed in memory, or hidden well enough will not be seen. A clean report does not prove a clean player. A scan that could not check everything (no admin rights, Minecraft closed, PowerShell blocked) says **INCOMPLETE** instead of CLEAN and lists why.
- Signatures go stale as clients change. Report false positives and misses as issues.
- The tool is for use with the player's **knowledge and consent** only.

## Credits and sources

SS Tool's checks, signatures and workflow are built on the work of the screenshare community. The tool does **not** download or run any of the programs below. Where a script is listed, its idea and checks were re-implemented natively in Python. Please support the original authors.

**Guides**
- **Red Lotus Guide**, by ItzIceHere and contributors: the main knowledge base for the tool's structure, bypass checks, Windows artifacts and Minecraft cheat categories. <https://itzicehere.gitbook.io/redlotusguide/> (also at <https://redlotus.gitbook.io/redlotusguide/>)
- A staff screenshare guide supplied by this project's author, whose checks were built in (original author not recorded here; please open an issue or PR to add the credit).

**Community scripts and tools whose approach informed the checks** (all listed in the Red Lotus Guide's tool pages unless noted)
- [spokwn/powershells](https://github.com/spokwn/powershells) by spokwn: signatures, BAM parser, Streams (alternate data streams) and ActivitiesCache checks, and [ActivitiesCache-execution](https://github.com/spokwn/ActivitiesCache-execution).
- [bacanoicua/Screenshare](https://github.com/bacanoicua/Screenshare) (Red Lotus signatures, Prefetch integrity analyzer, hard-disk-volume converter).
- [PureIntent/ScreenShare](https://github.com/PureIntent/ScreenShare) (Red Lotus BAM).
- [praiselily/lilith-ps](https://github.com/praiselily/lilith-ps) (Services check).
- [nolww/project-mohr](https://github.com/nolww/project-mohr) (scheduled tasks checks).
- [ObsessiveBf/Task-Scheduler-Parser](https://github.com/ObsessiveBf/Task-Scheduler-Parser).
- [HadronCollision/PowershellScripts](https://github.com/HadronCollision/PowershellScripts) (Habibi Mod Analyzer).
- [ItzIceHere/RedLotus-Mod-Analyzer](https://github.com/ItzIceHere/RedLotus-Mod-Analyzer) (mod analysis approach).
- [NotRequiem/InjGen](https://github.com/NotRequiem/InjGen) by NotRequiem (injection-detection ideas, including manually mapped PE regions).
- Tools the guides rely on, referenced for what to look at: [System Informer / Process Hacker](https://systeminformer.sourceforge.io/), [Everything](https://www.voidtools.com/) by voidtools, [Eric Zimmerman's tools](https://ericzimmerman.github.io/) (PECmd, MFTECmd), [NirSoft](https://www.nirsoft.net/) (WinPrefetchView, ComputerActivityView) and Recuva.

- [star-scanner](https://github.com/star-scanner/star-scanner) (AGPL-3.0): ideas for the hook, thread, jar-integrity and recent-command checks. No code or signatures were copied; the checks were written from scratch.
- [lyn1dev/fakerdetector](https://github.com/lyn1dev/fakerdetector) and [Elomcraft/antifaker](https://github.com/Elomcraft/antifaker): ideas for the PC-swap checks.
- [TOOLS.md](TOOLS.md) lists 100 more tools for staff. They are a directory, not part of this program.

**Data and research references**
- [Modrinth API](https://docs.modrinth.com/) for the optional mod hash lookup.
- Public write-ups and mod pages on cheat detection and anti-cheat (for example [anticheat.ac](https://anticheat.ac/) and the [Reflex anti-cheat wiki](https://github.com/MeGysssTaa/ReflexIssueTracker/wiki)) used to compile string signatures. The tool is detection-only: it never runs anything it inspects.

**Built with:** Python (standard library), [PyInstaller](https://pyinstaller.org/), tkinter, and AI assistance from Claude by Anthropic (see the notice at the top).

If you are an author and your work is used here without proper credit, or you want it removed, please open an issue.

## License

[MIT](LICENSE). The credited third-party works keep their own licenses.
