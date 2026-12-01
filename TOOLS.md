# 100 more screenshare and forensics tools

A directory for staff who want a second opinion. **None of these are bundled with, downloaded by or run by SS Tool.** Each repository was checked on 2026-11-30: it exists under that exact owner, is not archived and GitHub reports source code in it. **That is not a security audit.** Read the code before running anything, especially the small community projects in the first section, and only download from the linked page: copycat accounts with near-identical names exist.

Some (debuggers, memory dumpers, kernel drivers) are for staff analysis on their own PC and should not be run on a player's PC. Descriptions are the projects' own.


## Minecraft screenshare tools (small community projects)

1. [star-scanner/star-scanner](https://github.com/star-scanner/star-scanner): Open-source, read-only Windows screenshare forensics scanner for Minecraft Java Edition — memory, DLL/injection, mod bytecode,... *(AGPL-3.0)*
2. [xaynn/grind-scanner](https://github.com/xaynn/grind-scanner): High-performance native forensic & memory anticheat scanner for Minecraft screenshares. Scans live JVM memory, NTFS USN,... *(MIT)*
3. [aaa1243/vestige](https://github.com/aaa1243/vestige): Read-only Minecraft screenshare scanner in C++ for Windows, macOS and Linux *(MIT)*
4. [lyn1dev/fakerdetector](https://github.com/lyn1dev/fakerdetector): A minecraft screensharing tool that detects the infamous o1seth/faker PC swap bypass. *(see repo)*
5. [Elomcraft/antifaker](https://github.com/Elomcraft/antifaker): Detect Faker (o1seth's MITM proxy) during Minecraft screenshares with one PowerShell command *(MIT)*
6. [spokwn/BAM-parser](https://github.com/spokwn/BAM-parser): parses the BAM forensic artefact, showing digital signatures, last executed time, converted path according to harddiskvolume... *(see repo)*
7. [spokwn/prefetch-parser](https://github.com/spokwn/prefetch-parser): parses windows prefetch files, analyzing digital signatures, and also generics, with lots of features. *(see repo)*
8. [Orbdiff/AmcacheParser](https://github.com/Orbdiff/AmcacheParser): Parses the Amcache forensic artifact and verifies digital signatures and use YARA Rules *(see repo)*

## Minecraft mod malware and jar analysis

9. [MCRcortex/nekodetector](https://github.com/MCRcortex/nekodetector): Nekoclient infection detector *(MIT)*
10. [overwolf/jar-infection-scanner](https://github.com/overwolf/jar-infection-scanner): Scan jar files for known infections *(MIT)*
11. [leibnitz27/cfr](https://github.com/leibnitz27/cfr): This is the public repository for the CFR Java decompiler *(MIT)*
12. [Vineflower/vineflower](https://github.com/Vineflower/vineflower): Modern Java decompiler aiming to be as accurate as possible, with an emphasis on output quality. Fork of the Fernflower... *(Apache-2.0)*
13. [skylot/jadx](https://github.com/skylot/jadx): Dex to Java decompiler *(Apache-2.0)*
14. [Storyyeller/Krakatau](https://github.com/Storyyeller/Krakatau): Java decompiler, assembler, and disassembler *(Apache-2.0)*
15. [mstrobel/procyon](https://github.com/mstrobel/procyon): Procyon is a suite of Java metaprogramming tools, including a rich reflection API, a LINQ-inspired expression tree API for... *(see repo)*
16. [deathmarine/Luyten](https://github.com/deathmarine/Luyten): An Open Source Java Decompiler Gui for Procyon *(see repo)*
17. [java-deobfuscator/deobfuscator](https://github.com/java-deobfuscator/deobfuscator): The real deal *(Apache-2.0)*
18. [oracle/visualvm](https://github.com/oracle/visualvm): VisualVM is an All-in-One Java Troubleshooting Tool *(see repo)*
19. [eclipse-mat/mat](https://github.com/eclipse-mat/mat): The Eclipse Memory Analyzer is a fast and feature-rich Java heap dump analyzer that helps you find memory leaks and reduce... *(EPL-2.0)*

## Process, memory and injection

20. [hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve): Scans a given process. Recognizes and dumps a variety of potentially malicious implants (replaced/injected PEs, shellcodes,... *(BSD-2-Clause)*
21. [hasherezade/hollows_hunter](https://github.com/hasherezade/hollows_hunter): Scans all running processes. Recognizes and dumps a variety of potentially malicious implants (replaced/implanted PEs,... *(BSD-2-Clause)*
22. [hasherezade/pe-bear](https://github.com/hasherezade/pe-bear): Portable Executable reversing tool with a friendly GUI *(GPL-2.0)*
23. [forrest-orr/moneta](https://github.com/forrest-orr/moneta): Moneta is a live usermode memory analysis tool for Windows with the capability to detect malware IOCs *(GPL-3.0)*
24. [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3): Volatility 3.0 development *(see repo)*
25. [ufrisk/MemProcFS](https://github.com/ufrisk/MemProcFS): MemProcFS *(AGPL-3.0)*
26. [Velocidex/WinPmem](https://github.com/Velocidex/WinPmem): The multi-platform memory acquisition tool. *(Apache-2.0)*
27. [LETHAL-FORENSICS/MemProcFS-Analyzer](https://github.com/LETHAL-FORENSICS/MemProcFS-Analyzer): MemProcFS-Analyzer - Automated Forensic Analysis of Windows Memory Dumps for DFIR *(GPL-3.0)*
28. [LETHAL-FORENSICS/Collect-MemoryDump](https://github.com/LETHAL-FORENSICS/Collect-MemoryDump): Collect-MemoryDump - Automated Creation of Windows Memory Snapshots for DFIR *(GPL-3.0)*
29. [glmcdona/Process-Dump](https://github.com/glmcdona/Process-Dump): Windows tool for dumping malware PE files from memory back to disk for analysis. *(MIT)*
30. [lucasg/Dependencies](https://github.com/lucasg/Dependencies): A rewrite of the old legacy software "depends.exe" in C# for Windows devs to troubleshoot dll load dependencies issues. *(MIT)*
31. [trailofbits/winchecksec](https://github.com/trailofbits/winchecksec): Checksec, but for Windows: static detection of security mitigations in executables *(Apache-2.0)*
32. [mandiant/capa](https://github.com/mandiant/capa): The FLARE team's open-source tool to identify capabilities in executable files. *(Apache-2.0)*
33. [mandiant/flare-floss](https://github.com/mandiant/flare-floss): FLARE Obfuscated String Solver - Automatically extract obfuscated strings from malware. *(Apache-2.0)*
34. [VirusTotal/yara](https://github.com/VirusTotal/yara): The pattern matching swiss knife *(BSD-3-Clause)*
35. [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x): A rewrite of YARA in Rust. *(BSD-3-Clause)*
36. [horsicq/XPEViewer](https://github.com/horsicq/XPEViewer): PE file viewer/editor for Windows, Linux and MacOS. *(MIT)*
37. [NationalSecurityAgency/ghidra](https://github.com/NationalSecurityAgency/ghidra): Ghidra is a software reverse engineering (SRE) framework *(Apache-2.0)*
38. [rizinorg/cutter](https://github.com/rizinorg/cutter): Free and Open Source Reverse Engineering Platform powered by rizin *(GPL-3.0)*
39. [WerWolv/ImHex](https://github.com/WerWolv/ImHex): 🔍 A Hex Editor for Reverse Engineers, Programmers and people who value their retinas when working at 3 AM. *(GPL-2.0)*

## Execution history (Prefetch, Amcache, ShimCache, SRUM)

40. [EricZimmerman/PECmd](https://github.com/EricZimmerman/PECmd): Prefetch Explorer Command Line *(MIT)*
41. [EricZimmerman/AmcacheParser](https://github.com/EricZimmerman/AmcacheParser): Parses amcache.hve files, but with a twist! *(MIT)*
42. [EricZimmerman/AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser): AppCompatCache (shimcache) parser. Supports Windows 7 (x86 and x64), Windows 8.x, and Windows 10, and Windows 11 *(MIT)*
43. [EricZimmerman/Srum](https://github.com/EricZimmerman/Srum) *(MIT)*
44. [EricZimmerman/RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser): Parses RecentFileCacheParser.bcf files *(MIT)*
45. [EricZimmerman/WxTCmd](https://github.com/EricZimmerman/WxTCmd) *(MIT)*
46. [PoorBillionaire/Windows-Prefetch-Parser](https://github.com/PoorBillionaire/Windows-Prefetch-Parser): Parse Windows Prefetch files: Supports XP - Windows 10 Prefetch files *(see repo)*
47. [Velocidex/go-prefetch](https://github.com/Velocidex/go-prefetch): A golang implementation of a prefetch parser. *(Apache-2.0)*
48. [libyal/libscca](https://github.com/libyal/libscca): Library and tools to access the Windows Prefetch File (SCCA) format. *(LGPL-3.0)*
49. [MarkBaggett/srum-dump](https://github.com/MarkBaggett/srum-dump): A forensics tool to convert the data in the Windows srum (System Resource Usage Monitor) database to an xlsx spreadsheet. *(GPL-3.0)*
50. [TeamT5/ShimcacheParser](https://github.com/TeamT5/ShimcacheParser): A simple parser(library) which extracts shimcache data from windows. *(GPL-3.0)*
51. [kacos2000/WindowsTimeline](https://github.com/kacos2000/WindowsTimeline): Windows 10 (v1803+) ActivitiesCache.db parsers (SQLite, PowerShell, .EXE) *(MPL-2.0)*
52. [kacos2000/Prefetch-Browser](https://github.com/kacos2000/Prefetch-Browser): Browse Windows Prefetch versions: 17,23,26,30v1/2,31 & some of SuperFetch .7db/.db's *(MIT)*

## File system, deleted files and USN journal

53. [EricZimmerman/MFTECmd](https://github.com/EricZimmerman/MFTECmd): Parses NTFS file system artifacts *(MIT)*
54. [EricZimmerman/RBCmd](https://github.com/EricZimmerman/RBCmd): Recycle bin artifact parser *(MIT)*
55. [EricZimmerman/LECmd](https://github.com/EricZimmerman/LECmd): Lnk Explorer Command line edition!! *(MIT)*
56. [EricZimmerman/JLECmd](https://github.com/EricZimmerman/JLECmd): Automatic and Custom Destinations jump list parser with Windows 10 support *(MIT)*
57. [EricZimmerman/bstrings](https://github.com/EricZimmerman/bstrings): A better strings utility! *(MIT)*
58. [PoorBillionaire/USN-Journal-Parser](https://github.com/PoorBillionaire/USN-Journal-Parser): Python script to parse the NTFS USN Journal *(see repo)*
59. [airbus-cert/usnrs](https://github.com/airbus-cert/usnrs): USN Journal parsing software and library *(Apache-2.0)*
60. [jschicht/Mft2Csv](https://github.com/jschicht/Mft2Csv): Extract $MFT record info and log it to a csv file. *(MIT)*
61. [jschicht/UsnJrnl2Csv](https://github.com/jschicht/UsnJrnl2Csv): Parser for $UsnJrnl on NTFS *(MIT)*
62. [rowingdude/analyzeMFT](https://github.com/rowingdude/analyzeMFT): analyzeMFT.py is designed to fully parse the MFT file from an NTFS filesystem and present the results as accurately as... *(MIT)*
63. [omerbenamram/mft](https://github.com/omerbenamram/mft): A parser for the MFT (Master File Table) format *(Apache-2.0)*
64. [thewhiteninja/ntfstool](https://github.com/thewhiteninja/ntfstool): Forensics tool for NTFS (parser, mft, bitlocker, deleted files) *(MIT)*
65. [abelcheung/rifiuti2](https://github.com/abelcheung/rifiuti2): Windows Recycle Bin analyser *(BSD-3-Clause)*
66. [libyal/libfsntfs](https://github.com/libyal/libfsntfs): Library and tools to access the Windows New Technology File System (NTFS) *(LGPL-3.0)*
67. [libyal/liblnk](https://github.com/libyal/liblnk): Library and tools to access the Windows Shortcut File (LNK) format *(LGPL-3.0)*
68. [kacos2000/MFT_Browser](https://github.com/kacos2000/MFT_Browser): $MFT directory tree reconstruction & FILE record info *(MIT)*
69. [kacos2000/Jumplist-Browser](https://github.com/kacos2000/Jumplist-Browser): Automatic/Custom Destinations & LNK (MS-SHLLINK) Browser *(GPL-2.0)*

## Registry and persistence

70. [EricZimmerman/RECmd](https://github.com/EricZimmerman/RECmd): Command line access to the Registry *(MIT)*
71. [keydet89/RegRipper3.0](https://github.com/keydet89/RegRipper3.0): RegRipper3.0 *(see repo)*
72. [keydet89/RegRipper4.0](https://github.com/keydet89/RegRipper4.0): RegRipper4.0 *(see repo)*
73. [mkorman90/regipy](https://github.com/mkorman90/regipy): Regipy is an os independent python library for parsing offline registry hives *(MIT)*
74. [williballenthin/python-registry](https://github.com/williballenthin/python-registry): Pure Python parser for Windows Registry hives. *(Apache-2.0)*
75. [libyal/libregf](https://github.com/libyal/libregf): Library and tools to access the Windows NT Registry File (REGF) format *(LGPL-3.0)*
76. [last-byte/PersistenceSniper](https://github.com/last-byte/PersistenceSniper): Powershell module that can be used by Blue Teams, Incident Responders and System Administrators to hunt persistences implanted... *(see repo)*
77. [p0w3rsh3ll/AutoRuns](https://github.com/p0w3rsh3ll/AutoRuns): 🚀AutoRuns is a PowerShell module that will help do live incident response and enumerate autoruns artifacts that may be used by... *(see repo)*

## Event logs

78. [EricZimmerman/evtx](https://github.com/EricZimmerman/evtx): C# based evtx parser with lots of extras *(MIT)*
79. [Yamato-Security/hayabusa](https://github.com/Yamato-Security/hayabusa): Hayabusa (隼) is a sigma-based threat hunting and fast forensics timeline generator for Windows event logs. *(AGPL-3.0)*
80. [Yamato-Security/takajo](https://github.com/Yamato-Security/takajo): Takajō (鷹匠) is a Hayabusa results analyzer. *(AGPL-3.0)*
81. [WithSecureOpenSource/chainsaw](https://github.com/WithSecureOpenSource/chainsaw): Rapidly Search and Hunt through Windows Forensic Artefacts *(GPL-3.0)*
82. [omerbenamram/evtx](https://github.com/omerbenamram/evtx): A Fast (and safe) parser for the Windows XML Event Log (EVTX) format *(Apache-2.0)*
83. [libyal/libevtx](https://github.com/libyal/libevtx): Library and tools to access the Windows XML Event Log (EVTX) format *(LGPL-3.0)*
84. [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma): Main Sigma Rule Repository *(see repo)*

## Collection and full investigation

85. [Velocidex/velociraptor](https://github.com/Velocidex/velociraptor): Digging Deeper.... *(see repo)*
86. [sleuthkit/sleuthkit](https://github.com/sleuthkit/sleuthkit): The Sleuth Kit® (TSK) is a library and collection of command line digital forensics tools that allow you to investigate volume... *(see repo)*
87. [sleuthkit/autopsy](https://github.com/sleuthkit/autopsy): Autopsy® is a digital forensics platform and graphical interface to The Sleuth Kit® and other digital forensics tools. It can... *(see repo)*
88. [log2timeline/plaso](https://github.com/log2timeline/plaso): Super timeline all the things *(Apache-2.0)*
89. [google/timesketch](https://github.com/google/timesketch): Collaborative forensic timeline analysis *(Apache-2.0)*
90. [google/grr](https://github.com/google/grr): GRR Rapid Response: remote live forensics for incident response *(Apache-2.0)*
91. [ForensicArtifacts/artifacts](https://github.com/ForensicArtifacts/artifacts): Digital Forensics artifact repository *(Apache-2.0)*
92. [fox-it/dissect](https://github.com/fox-it/dissect): Dissect is a digital forensics & incident response framework and toolset that allows you to quickly access and analyse... *(AGPL-3.0)*
93. [DFIR-ORC/dfir-orc](https://github.com/DFIR-ORC/dfir-orc): Forensics artefact collection tool for systems running Microsoft Windows *(LGPL-2.1)*
94. [orlikoski/CyLR](https://github.com/orlikoski/CyLR): CyLR - Live Response Collection Tool *(GPL-3.0)*
95. [davehull/Kansa](https://github.com/davehull/Kansa): A Powershell incident response framework *(Apache-2.0)*
96. [diogo-fernan/ir-rescue](https://github.com/diogo-fernan/ir-rescue): A Windows Batch script and a Unix Bash script to comprehensively collect host forensic data during incident response. *(see repo)*
97. [AndrewRathbun/DFIRArtifactMuseum](https://github.com/AndrewRathbun/DFIRArtifactMuseum): The goal of this repo is to archive artifacts from all versions of various OS's and categorizing them by type. This will help... *(MIT)*

## Scanners and rules

98. [Neo23x0/Loki](https://github.com/Neo23x0/Loki): Loki - Simple IOC and YARA Scanner *(GPL-3.0)*
99. [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base): YARA signature and IOC database for my scanners and tools *(see repo)*
100. [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav): ClamAV - Documentation is here: https://docs.clamav.net *(GPL-2.0)*
