#!/usr/bin/env python3
"""
SS Tool - Minecraft screenshare scanner (Windows, stdlib only).

Staff workflow
  Just run the .exe (or: python ss_tool.py). No setup, no PIN, no config, no internet.
  -> the scan starts at once and the report is copied to the clipboard; paste it to staff.

The tool is DETECTION ONLY. It never downloads, injects or runs anything from the
files it inspects. It reads process lists, file names, jar contents and a few
Windows artifacts. The report is copied to the clipboard, so the player can read
exactly what was collected before pasting it to staff.

Partially made by AI (Claude) but mostly human: see README.md for the notice and
the full list of credits and sources. MIT licensed.
"""
import threading
import argparse, collections, concurrent.futures, csv, ctypes, datetime, glob, hashlib, hmac, io, json, math, os, platform, shutil, sqlite3, tempfile
from ctypes import wintypes
import re, secrets, socket, subprocess, sys, time, uuid, urllib.request, zipfile

BASE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
MAX_REPORT_BYTES = 19 * 1024 * 1024    # report as UTF-8 text is always kept under 20 MB
MAX_REPORT_CHARS = 9_500_000           # ...and as clipboard text (UTF-16, 2 bytes/char) also under 20 MB
CONFIG_PATH =os.path.join(BASE, "config.json")

# ----------------------------------------------------------------------------
# Signatures
# ----------------------------------------------------------------------------
# (name fragment, label, severity)   severity: 3 = high, 2 = medium, 1 = low
CLIENT_SIGS = [
    # injection / hacked clients
    ("liquidbounce", "LiquidBounce", 3), ("wurst", "Wurst", 3), ("meteorclient", "Meteor Client", 3),
    ("meteor-client", "Meteor Client", 3), ("aristois", "Aristois", 3), ("impactclient", "Impact", 3),
    ("futureclient", "Future", 3), ("riseclient", "Rise", 3), ("sigmaclient", "Sigma", 3),
    ("vapev4", "Vape V4", 3), ("vape v4", "Vape V4", 3), ("vapelite", "Vape Lite", 3),
    ("vape_lite", "Vape Lite", 3), ("ravenb", "Raven B", 3), ("raven-b", "Raven B", 3),
    ("ravenb+", "Raven B+", 3), ("novoline", "Novoline", 3), ("astolfo", "Astolfo", 3),
    ("tenacity", "Tenacity", 3), ("exhibition", "Exhibition", 3), ("zeroday", "Zeroday", 3),
    ("rusherhack", "RusherHack", 3), ("salhack", "SalHack", 3), ("konas", "Konas", 3),
    ("phobos", "Phobos", 3), ("3arth4ck", "3arthh4ck", 3), ("3arthh4ck", "3arthh4ck", 3),
    ("gamesense", "GameSense", 3), ("osiris", "Osiris", 2), ("bleachhack", "BleachHack", 3),
    ("huzuni", "Huzuni", 3), ("weepcraft", "Weepcraft", 3), ("inertia", "Inertia", 2),
    ("dreamclient", "Dream", 3), ("slinky", "Slinky", 3), ("doomsday", "Doomsday", 3),
    ("doomsdayclient", "Doomsday", 3), ("doomsday-client", "Doomsday", 3), ("doomsday_client", "Doomsday", 3),
    ("doomsday client", "Doomsday", 3), ("doomsdayloader", "Doomsday", 3), ("doomsday loader", "Doomsday", 3),
    ("doomsday.dll", "Doomsday", 3), ("doomsday.jar", "Doomsday", 3),
    ("breeze", "Breeze", 2), ("entropy", "Entropy", 2), ("moonclient", "Moon", 2),
    ("drip", "Drip", 2), ("remix", "Remix", 2), ("flux", "Flux", 2), ("incognito", "Incognito", 2),
    ("pandaware", "Pandaware", 3), ("augustus", "Augustus", 3), ("jigsaw", "Jigsaw", 2),
    ("cheatbreaker", "CheatBreaker", 2), ("kami", "KAMI Blue", 2), ("lambda", "Lambda", 2),
    ("ghostclient", "Ghost client (generic)", 3), ("ghost client", "Ghost client (generic)", 3),
    ("hackedclient", "Hacked client (generic)", 3), ("hacked client", "Hacked client (generic)", 3),
    # autoclickers / macros
    ("autoclicker", "Autoclicker", 3), ("auto clicker", "Autoclicker", 3), ("auto-clicker", "Autoclicker", 3),
    ("fastclicker", "Autoclicker", 3), ("jitterclick", "Jitter clicker", 3), ("butterfly", "Butterfly clicker", 2),
    ("kryptonite", "Kryptonite", 3), ("ghautoclicker", "GH Autoclicker", 3), ("opautoclicker", "OP Autoclicker", 3),
    ("rightclicker", "Autoclicker", 2), ("macro recorder", "Macro tool", 2), ("tinytask", "TinyTask macro", 2),
    # injectors / memory tools
    ("extreme injector", "Extreme Injector", 3), ("extremeinjector", "Extreme Injector", 3),
    ("xenos", "Xenos injector", 3), ("dllinject", "DLL injector", 3), ("injector", "Injector", 2),
    ("kdmapper", "kdmapper", 3), ("cheatengine", "Cheat Engine", 3), ("cheat engine", "Cheat Engine", 3),
    ("processhacker", "Process Hacker", 1), ("systeminformer", "System Informer", 1),
    ("x64dbg", "x64dbg", 1), ("ollydbg", "OllyDbg", 1), ("javaagent", "Java agent loader", 2),
    ("recaf", "Recaf (jar editor)", 2), ("bytecodeviewer", "Bytecode Viewer", 1),
]

# Module / feature names found inside cheat jars  (name, severity)
JAR_FEATURES = [
    ("killaura", 3), ("aimassist", 3), ("aimbot", 3), ("triggerbot", 3), ("autoclicker", 3),
    ("scaffold", 2), ("antiknockback", 3), ("crystalaura", 3), ("autototem", 3), ("hitboxes", 2),
    ("backtrack", 2), ("blockhit", 2), ("cheststealer", 3), ("autoarmor", 2), ("nofall", 2),
    ("bowaimbot", 3), ("reachmodule", 3), ("jitterclick", 3), ("wtap", 2), ("autopot", 2),
    ("fakelag", 2), ("tickbase", 2), ("velocitymodule", 3), ("flymodule", 2), ("speedhack", 2),
    # distinctive module names used by the public mod-analysis scripts (HabibiModAnalyzer list)
    ("autoanchor", 3), ("autocrystal", 3), ("autodoublehand", 3), ("autohitcrystal", 3), ("inventorytotem", 3),
    ("legittotem", 3), ("pingspoof", 3), ("selfdestruct", 3), ("shieldbreaker", 3), ("axespam", 3),
    ("webmacro", 3), ("anchortweaks", 3), ("jumpreset", 3),
    ("esp", 0),  # too noisy by itself; ignored
]

# Distinctive client names searched inside jar contents (entry names / class bytes)
JAR_CLIENT_STRINGS = [
    ("doomsday", "Doomsday"), ("doomsdayclient", "Doomsday"),
]

# Memory/jar signature strings from the staff SS guide ("Memory Strings" section), searched case-insensitively.
# Tier A = distinctive (package paths, unique tokens): a hit is HIGH.
# Tier B = weak/generic (also found in legitimate libraries): alone it is LOW, two or more together MEDIUM, three HIGH.
GUIDE_SIGS = [
    ("Generic cheat module layout", "B", ["modules/combat", "module/combat", "modules/impl", "module/impl", "module/modules",
                                          "modules/module", "gettargetmargain", "killaura.class", "speed.class"]),
    ("Skligga", "A", ["net/skliggahack/module", "restore pre 1.18.2 loading screen behavior"]),
    ("BleachHack", "A", ["org/bleachhack/", "bleachhack_outline", "makes you not swing your hand", "ui not available on the main menu!"]),
    ("Lattia", "A", [".lattia", "com/lattia/mod/", "chickenpanckakesinwaffle", "com/lattia/mod/coolutility"]),
    ("Wurst", "A", ["net/wurstclient/util"]),
    ("WingClient", "A", ["error retrieving hwid via powershell:"]),
    ("WingClient (weak)", "B", ["selfdestruct.java", "triggerbot.java", "gradient_frame", "security.txt"]),
    ("Lumina", "A", ["me/stormcph/lumina"]),
    ("NoWeakAttack", "A", ["assets/noweakattack/", "noweakattack"]),
    ("Coffee Client", "A", ["coffee/client/helper"]),
    ("Prestige", "A", ["dev/zprestige/prestige"]),
    ("Prestige (weak)", "B", ["mixinlightmaptexturemanager.class"]),
    ("Surge Client", "A", ["032e02b4-0499-05d6-5a06-510700080009"]),
    ("Xyla", "A", ["impl/xy_la", "impl/xyla"]),
    ("St-Api", "A", ["st/mixin/keyboardmixin"]),
    ("Meteor Client", "A", ["meteordevelopment/orbit/"]),
    ("ThunderHack", "A", ["thunder/hack", "thunder/hack/cmd/command"]),
    ("NewLauncher", "B", ["newlauncher"]),
    ("Catlean", "A", ["catlean"]),
    ("Cracked Grim", "A", ["ops/ec/kekma", "abc/def/event/impl"]),
    ("Doomsday Client", "A", ["l.pngut"]),                       # hidden "l.png" entry inside a mod jar (zip extra field 'UT')
    ("Pojav Client", "A", ["ie/skobelevs/gui/screen/"]),
    ("Polar Client", "A", ["modelfix/addons/addon/render", "ldev/lvstrng/polar/argonfz;ldev/lvstrng/polar/argonfa<*>;i)v",
                           "tw91c2ugu2ltdwxhdglvbg=="]),
    ("Krypton Client", "B", ["a/b/c/z"]),
    ("Gardenia Client", "A", ["kambing/gardenia"]),
    ("Shoreline", "A", ["shoreline/client"]),
    ("Minced", "A", ["free/minced"]),
    ("Scrim Client", "A", ["dev/nixoly/scrim", "1d1o4d4hvvaiekjpvhzj6jcz7ixv0ms"]),
    ("Argon Client", "A", ["dev/lvstrng/argon"]),
    ("Owo Client", "B", ["owoconfig", "owomenu"]),               # owo-lib is a legitimate library, so weak
    ("Xenon Client", "A", ["your hwid is:"]),
    ("Kaira Client", "B", ["examplemod"]),
    ("Osmium Client", "A", ["9qfdinvqwn"]),
    ("Osmium Client (weak)", "B", ["arrayhelper.java", "7ljava/util/map<ljava/lang/integer,", "osmium"]),
    ("Antosh Client", "A", ["vts3ugxj0p4cnnqt"]),
    ("Asteria / Phosphor", "A", ["net/caffeinemc/phosphor/module/modules/combat/snowballthrowmodule.classpk",
                                 "net/caffeinemc/phosphor/api/config/configmanager",
                                 "net/caffeinemc/phosphor/api/event/events/attackentityevent"]),
    ("Known cheat signature", "A", ["aurorarecode-refmap.json", "blood.mixins.json", "nursultan", "achillesplayer", "florens", "geteventbutton",
                                    "org/samo_lego/taterzens/mixin/player/playermixin_peacefuldamage", "cheat.dll",
                                    "abc/def/utils/taskutil", "abc/def/utils/render/f/glyphpagerenderer", "template.rip.mixin",
                                    "java/blyat/stop_cracking", "online.vape.gg", "novoware", "net/arikia/dev", "hwid/checker"]),
    ("Known cheat signature (weak)", "B", ["baritone.refmap.json", "me/yalter/mousetweaks/mixins/keyboardmixin",
                                           "me/flashyreese/sodiumextra/sodiumextra", "ucoz", "net/smoothboot/client/mixin/keyboardmixin"]),
    ("JNIC obfuscator", "B", ["jnicloader.class", "dev/jnic"]),
    ("JNT obfuscator", "A", ["jnt.sell.app/"]),
    ("JNT obfuscator (weak)", "B", ["mymetaphor @"]),
    ("ImGui cheat UI", "B", ["imgui.ini", "imgui_log.txt"]),
]
GUIDE_MAP = {s: (label, tier) for label, tier, strs in GUIDE_SIGS for s in strs}

def _inherently_code(s):
    """Strings that are class/package paths or file names are code on their own; plain words need a code context."""
    return "/" in s or ";" in s or s.endswith((".class", ".json", ".java", ".dll", ".txt", ".ini", ".classpk", ".pngut"))

# Hosts-file entries that block screenshare / anti-cheat tooling sites (generic keywords, no specific product)
SS_SITE_KEYWORDS = ("anticheat", "screenshare", "echo.ac", "redlotus", "voidtools", "nirsoft", "systeminformer", "processhacker",
                    "virustotal", "hybrid-analysis", "decompiler.com")

def looks_random(stem):
    """A random-looking file stem such as 'e84egbfcs' or 'b89gpb7d3go' (the guide's 'random names' in mods/versions)."""
    s = stem.lower()
    return bool(re.fullmatch(r"[a-z0-9]{8,16}", s) and re.search(r"\d[a-z]", s) and re.search(r"[a-z]\d", s))

SUSPICIOUS_JVM_FLAGS = [
    ("-javaagent", "Java agent attached (classic injection vector)", 3),
    ("-agentpath", "Native agent attached", 3),
    ("-agentlib", "Native agent library attached", 2),
    ("-xbootclasspath/a", "Appended boot classpath (class injection)", 2),
    ("-noverify", "Bytecode verification disabled", 2),
    ("-xverify:none", "Bytecode verification disabled", 2),
    ("-djava.system.class.loader", "Custom system class loader", 2),
]

LWJGL_OK = ("lwjgl", "jna", "glfw", "openal", "jemalloc", "nanovg", "stb", "jinput", "sqlite", "zstd", "lzma")
USER_DIR_HINT = ("\\downloads\\", "\\desktop\\", "\\appdata\\local\\temp\\", "\\documents\\", "\\onedrive\\", "\\public\\")

# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
def hidden_kwargs():
    """Subprocess options that guarantee no console window ever appears (flag + SW_HIDE start-up info)."""
    kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0          # SW_HIDE
        kw["startupinfo"] = si
    except AttributeError:
        pass
    return kw

def ps(cmd, timeout=60):
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
                            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + cmd],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                           stdin=subprocess.DEVNULL, **hidden_kwargs())
        return r.stdout.strip()
    except Exception:
        return ""

def ps_json(cmd, timeout=60):
    out = ps(cmd, timeout)
    if not out:
        return []
    try:
        data = json.loads(out)
        return data if isinstance(data, list) else [data]
    except Exception:
        return []

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

# Ordinary words that are also (rare) client names. Matching them in file/process/window names would flag legitimate
# mods and programs (f.lux, drippyloadingscreen, a dependency "injector"...), so they are not used for name matching.
WEAK_LABELS = {"Flux", "Drip", "Remix", "Breeze", "Lambda", "KAMI Blue", "Entropy", "Inertia", "Incognito", "Osiris", "Jigsaw",
               "Moon", "Injector", "Butterfly clicker"}

def match_sigs(text):
    t = text.lower()
    hits = []
    for frag, label, sev in CLIENT_SIGS:
        if label in WEAK_LABELS:
            continue
        if frag in t:
            hits.append((label, sev))
    return hits

class Report:
    def __init__(self):
        self.findings = []   # dict(sev, cat, msg)
        self.info = []
        self.sections = []   # (title, [lines]) printed as their own report sections
        self.timeline = []   # (epoch, source, detail) -> merged "master timeline" in the report

    def tl(self, ts, src, msg):
        if ts and ts > 0:
            self.timeline.append((ts, src, msg))

    def add(self, sev, cat, msg):
        key = (cat, msg)
        if any((f["cat"], f["msg"]) == key for f in self.findings):
            return
        self.findings.append({"sev": sev, "cat": cat, "msg": msg})

    def score(self):
        return sum({3: 10, 2: 4, 1: 1}.get(f["sev"], 0) for f in self.findings)

    def verdict(self):
        if any(f["sev"] == 3 for f in self.findings):
            return "DETECTED", 0xE74C3C
        if any(f["sev"] == 2 for f in self.findings):
            return "SUSPICIOUS", 0xE67E22
        if self.findings:
            return "REVIEW", 0xF1C40F
        return "CLEAN", 0x2ECC71

_T0 = time.time()
STATUS = None          # set in the detached scan process; the GUI reads the file it writes
STATUS_PATH = os.path.join(tempfile.gettempdir(), "sstool_status.json")

class Status:
    """Progress channel between the scan process and the GUI. The scan writes a small JSON file; the GUI only reads it.
    Because they are separate processes, closing the GUI cannot stop the scan."""
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.seq = 0
        self.d = {"state": "starting", "pct": 0, "stage": "Starting...", "log": [], "done": 0, "total": 0, "pid": os.getpid(),
                  "started": time.time(), "hb": time.time(), "counts": {}, "verdict": "", "report": "", "sent": "", "copied": False, "error": "",
                  "findings": 0, "admin": is_admin()}
        self._write()
        threading.Thread(target=self._heartbeat, daemon=True).start()

    def _write(self):
        try:
            self.d["hb"] = time.time()
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.d, f)
            os.replace(tmp, self.path)
        except Exception:
            pass

    def _heartbeat(self):
        while self.d.get("state") in ("starting", "running"):
            time.sleep(1.5)
            with self.lock:
                self._write()

    def update(self, **kw):
        with self.lock:
            self.d.update(kw)
            self._write()

    def add_log(self, line):
        with self.lock:
            self.seq += 1
            self.d["log"] = (self.d["log"] + [[self.seq, line]])[-60:]
            if line and not line.startswith("\n"):
                self.d["stage"] = re.sub(r"^\[\s*\d+s\]\s*", "", line)[:90]
            self._write()

    def tick(self, weight=1):
        with self.lock:
            self.d["done"] += weight
            tot = max(1, self.d["total"])
            self.d["pct"] = min(99, int(self.d["done"] * 100 / tot))
            self._write()

def log(msg):
    line = f"[{int(time.time() - _T0):>4}s] {msg}" if msg and not msg.startswith("\n") and "====" not in msg else msg
    print(line, flush=True)       # a windowed exe has no stdout; print is then a no-op
    if STATUS is not None:
        STATUS.add_log(line)

# ----------------------------------------------------------------------------
# scanners
# ----------------------------------------------------------------------------
MC_MARKERS = ("net.minecraft", "minecraft", "--gamedir", "--assetsdir", "net.fabricmc", "cpw.mods",
              "net.minecraftforge", "lunarclient", "lunar client", "badlion", "labymod", "prismlauncher",
              "multimc", "tlauncher", "modlauncher", "quilt", "modrinthapp", "modrinth app", "theseus", "feather",
              "curseforge", "atlauncher", "gdlauncher", "sklauncher", "hmcl", "polymc", "ultimmc", "technic",
              "ftb", "labymod", "salwyrr", "pcl2", "bakaxl", "legacylauncher", "cosmicclient", "overwolf")

# (name, substrings looked for in the java command line, java path and every parent process). Most specific first.
LAUNCHERS = [
    ("Modrinth App", ("modrinthapp", "modrinth app", "theseus", "com.modrinth")),
    ("Feather Client", ("feather",)),
    ("Lunar Client", ("lunarclient", "lunar client", ".lunarclient")),
    ("Badlion Client", ("badlion",)),
    ("LabyMod", ("labymod",)),
    ("CurseForge", ("curseforge", "overwolf")),
    ("Prism Launcher", ("prismlauncher", "prism launcher")),
    ("PolyMC", ("polymc",)),
    ("UltimMC", ("ultimmc",)),
    ("MultiMC", ("multimc",)),
    ("ATLauncher", ("atlauncher",)),
    ("GDLauncher", ("gdlauncher",)),
    ("TLauncher", ("tlauncher",)),
    ("SKLauncher", ("sklauncher",)),
    ("HMCL", ("hmcl",)),
    ("PCL / PCL2", ("pcl2", "plain craft launcher")),
    ("BakaXL", ("bakaxl",)),
    ("Technic Launcher", ("technic",)),
    ("FTB App", ("ftb",)),
    ("Salwyrr Launcher", ("salwyrr",)),
    ("Cosmic Client", ("cosmicclient",)),
    ("Legacy Launcher", ("legacylauncher",)),
    ("Minecraft Launcher (official)", ("minecraftlauncher", "minecraft launcher", "4297127d64ec6", "\\.minecraft\\runtime")),
]

def _has_key(text, key):
    """Substring match that does not start inside a longer word ("tlauncher" must not match "minecraftlauncher")."""
    return re.search(r"(?<![a-z0-9])" + re.escape(key), text) is not None

def detect_launcher(p, table):
    """Which launcher started this client: looks at the java command line/path and at the chain of parent processes."""
    chain, pid, seen = [], p.get("ProcessId"), set()
    for _ in range(6):
        row = table.get(pid)
        if not row or row[0] in seen:
            break
        seen.add(row[0])
        parent = table.get(row[0])
        if parent is None:
            break
        chain.append(parent)
        pid = row[0]
    hay = " ".join([(p.get("CommandLine") or ""), (p.get("ExecutablePath") or "")] +
                   [f"{c[1]} {c[2]}" for c in chain]).lower()
    # the parent chain first (that is what really started it), then the command line
    parent_hay = " ".join(f"{c[1]} {c[2]}" for c in chain).lower()
    for name, keys in LAUNCHERS:
        if any(_has_key(parent_hay, k) for k in keys):
            return name, [c[1] for c in chain]
    for name, keys in LAUNCHERS:
        if any(_has_key(hay, k) for k in keys):
            return name, [c[1] for c in chain]
    return ("Unknown / standalone", [c[1] for c in chain])

def scan_processes(rep):
    """Find the currently running Minecraft JVM(s). Nothing outside these processes is scanned."""
    log("Looking for the running Minecraft process...")
    procs = ps_json("Get-CimInstance Win32_Process -Filter \"Name='javaw.exe' OR Name='java.exe'\" | "
                    "Select-Object Name,ProcessId,ExecutablePath,CommandLine,WorkingSetSize | ConvertTo-Json -Compress", 90)
    java = [p for p in procs if any(m in (p.get("CommandLine") or "").lower() for m in MC_MARKERS)]
    if java:
        rows = ps_json("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath | ConvertTo-Json -Compress", 60)
        table = {r.get("ProcessId"): (r.get("ParentProcessId"), r.get("Name") or "", r.get("ExecutablePath") or "") for r in rows if isinstance(r, dict)}
        for p in java:
            try:
                p["Launcher"], p["Chain"] = detect_launcher(p, table)
            except Exception:
                p["Launcher"], p["Chain"] = "Unknown / standalone", []
    return java

def pick_deep(java, n):
    """With many Minecraft processes open, deep-scan (modules, jars, memory) only the n using the MOST MEMORY.
    The rest still get the cheap command-line checks."""
    if len(java) <= n:
        return list(java)
    def mem(p):
        try:
            return int(p.get("WorkingSetSize") or 0)
        except (TypeError, ValueError):
            return 0
    return sorted(java, key=mem, reverse=True)[:n]

def scan_mc_files(rep, java):
    """Scan only jars the running Minecraft process uses: classpath jars, -javaagent jars and the mods
    folder of its --gameDir."""
    log("Jars used by the running Minecraft process (classpath, its version jar, its mods folder)...")
    for p in java:
        cmd = p.get("CommandLine") or ""
        jars = set()
        for m in re.finditer(r'([A-Za-z]:\\[^";]+?\.jar)', cmd, re.I):
            jars.add(m.group(1))
        game_dir = game_dir_of(p)
        if game_dir and os.path.isdir(game_dir):
            ver = re.search(r'--version\s+"?([^"\s]+)"?', cmd, re.I)
            if ver:   # only the version the running game uses, not every version on disk
                vj = os.path.join(game_dir, "versions", ver.group(1), ver.group(1) + ".jar")
                if os.path.isfile(vj):
                    jars.add(vj)
            for dp, _, fns in os.walk(os.path.join(game_dir, "mods")):
                for fn in fns:
                    if fn.lower().endswith(".jar"):
                        jars.add(os.path.join(dp, fn))
            # versions folder (staff guide): random-looking version names such as e84egbfcs
            try:
                for vn in os.listdir(os.path.join(game_dir, "versions")):
                    if looks_random(vn):
                        rep.add(2, "Versions folder", f"Random-looking version folder name: {os.path.join(game_dir, 'versions', vn)}")
            except OSError:
                pass
        for j in list(jars)[:600]:
            if not os.path.isfile(j):
                continue
            for label, sev in match_sigs(os.path.basename(j)):
                rep.add(sev, "Loaded jar", f"{label}: {j}")
            in_mods = "\\mods" in j.lower()
            if in_mods:
                bn = os.path.basename(j)
                stem = os.path.splitext(bn)[0]
                if looks_random(stem):                                   # e.g. e84egbfcs.jar (staff guide)
                    rep.add(2, "Mods folder", f"Random-looking mod file name: {j}")
                if re.search(r"\(\d+\)\.jar$", bn, re.I):               # duplicate copy such as "mod (1).jar"
                    rep.add(1, "Mods folder", f"Duplicate-copy mod name ending in (1): {j}")
                if bn.lower().startswith("lithium"):                     # staff guide: standard Lithium is ~778 KB (old check)
                    try:
                        kb = os.path.getsize(j) / 1024
                        if not (600 <= kb <= 1100):
                            rep.add(1, "Mods folder", f"Lithium jar is {kb:.0f} KB (standard is around 778 KB; old check): {j}")
                    except OSError:
                        pass
            analyze_jar(j, rep, in_mods)

def scan_mc_windows(rep, java):
    log("Minecraft window titles...")
    for p in java:
        out = ps(f"(Get-Process -Id {p.get('ProcessId')} -ErrorAction SilentlyContinue).MainWindowTitle")
        for label, sev in match_sigs(out):
            rep.add(sev, "Window", f"{label}: {out}")

def scan_java_all(rep, java_all, deep):
    """Command-line checks for every Minecraft JVM; loaded-module/signature checks (slow) for the deep set, in parallel."""
    log(f"Minecraft JVMs: {len(java_all)} found, deep-scanning {len(deep)} (flags + loaded modules)...")
    if not java_all:
        rep.info.append("No Minecraft java/javaw process was running at scan time (client closed?).")
        return
    if len(java_all) > len(deep):
        rep.info.append(f"{len(java_all)} Minecraft processes are running; {len(deep)} were deep-scanned "
                        f"(highest memory usage first). The others got command-line checks only. Use --max-java N to change.")
    deep_ids = {id(p) for p in deep}
    for p in java_all:
        if id(p) not in deep_ids:
            scan_java(rep, [p], modules=False)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(deep))) as ex:
        list(ex.map(lambda p: scan_java(rep, [p], modules=True), deep))

def scan_java(rep, java, modules=True):
    for p in java:
        pid = p.get("ProcessId")
        cmd = (p.get("CommandLine") or "")
        low = cmd.lower()
        for flag, why, sev in SUSPICIOUS_JVM_FLAGS:
            if flag in low:
                m = re.search(re.escape(flag) + r"[^ ]*(?: [^- ][^ ]*)?", cmd, re.I)
                rep.add(sev, "JVM flags", f"PID {pid}: {why} -> {m.group(0) if m else flag}")
        # classpath / jar names on cmdline
        for label, sev in match_sigs(cmd):
            rep.add(sev, "JVM cmdline", f"PID {pid}: '{label}' referenced on command line")
        if not modules:
            continue
        # loaded modules, check signatures of non-system DLLs
        mods = ps_json(
            f"try {{ (Get-Process -Id {pid} -ErrorAction Stop).Modules | ForEach-Object {{ $_.FileName }} | ConvertTo-Json -Compress }} catch {{}}", 60)
        dlls = [m for m in mods if isinstance(m, str) and m.lower().endswith((".dll", ".so", ".asi"))]
        for d in dlls:
            b = os.path.basename(d).lower()
            if b == "instrument.dll":
                rep.add(3, "Java agent", f"PID {pid}: instrument.dll loaded in the JVM -> a Java agent was launched or attached at runtime")
            elif b in ("jdwp.dll", "dt_socket.dll"):
                rep.add(2, "Java agent", f"PID {pid}: {b} loaded -> debugger/JDWP enabled in the JVM")
        java_home = os.path.dirname(os.path.dirname(p.get("ExecutablePath") or "")).lower()
        suspects = []
        for d in dlls:
            dl = d.lower()
            if dl.startswith("c:\\windows\\"):
                continue
            base = os.path.basename(dl)
            if base.startswith(LWJGL_OK) or "4j.dll" in base or "\\lwjgl" in dl or "\\jna" in dl:
                continue
            if java_home and dl.startswith(java_home):
                continue
            suspects.append(d)
        if suspects:
            quoted = ",".join("'" + s.replace("'", "''") + "'" for s in suspects[:80])
            sigs = ps_json(
                f"@({quoted}) | ForEach-Object {{ $s = Get-AuthenticodeSignature -LiteralPath $_; "
                f"[pscustomobject]@{{Path=$_; Status=[string]$s.Status}} }} | ConvertTo-Json -Compress", 120)
            for s in sigs:
                path, status = s.get("Path", ""), s.get("Status", "")
                pl = path.lower()
                in_user = any(h in pl for h in USER_DIR_HINT)
                for label, sev in match_sigs(os.path.basename(path)):
                    rep.add(sev, "Injected DLL", f"PID {pid}: {label} module loaded: {path}")
                if status != "Valid":
                    sev = 3 if in_user else 2
                    rep.add(sev, "Injected DLL", f"PID {pid}: unsigned/untrusted module in Minecraft JVM ({status}): {path}")

def candidate_roots():
    home = os.path.expanduser("~")
    roaming = os.environ.get("APPDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    roots = [os.path.join(home, d) for d in ("Downloads", "Desktop", "Documents")]
    roots += [os.path.join(roaming, ".minecraft"), os.path.join(roaming, ".lunarclient"),
              os.path.join(roaming, ".tlauncher"), os.path.join(roaming, "PrismLauncher"),
              os.path.join(roaming, "MultiMC"), os.path.join(roaming, "ATLauncher"),
              os.path.join(roaming, "gdlauncher_next"), os.path.join(roaming, "badlion"),
              os.path.join(roaming, "Badlion Client"), os.path.join(home, "curseforge"),
              os.path.join(local, "Temp"), os.path.join(roaming, "Microsoft", "Windows", "Recent"),
              os.path.join(home, "OneDrive", "Desktop"), os.path.join(home, "OneDrive", "Downloads")]
    return [r for r in roots if r and os.path.isdir(r)]

_JAR_DONE = set()
_JAR_MATCHER = None

def _jar_matcher():
    """One prefix-tree regex over the strings searched inside jar class/json files (distinctive, code-like signatures only)."""
    global _JAR_MATCHER
    if _JAR_MATCHER is None:
        labels = {fr: lb for fr, lb in JAR_CLIENT_STRINGS}
        for lbl, tier, strs in GUIDE_SIGS:
            if tier == "A":
                for sg in strs:
                    if _inherently_code(sg) or sg == "l.pngut":
                        labels[sg] = lbl
        _JAR_MATCHER = (re.compile(_trie_regex([w.encode() for w in labels])), labels)
    return _JAR_MATCHER

def analyze_jar(path, rep, in_mods):
    key = (path.lower(), in_mods)
    if key in _JAR_DONE:          # many processes share the same jars: analyse each jar once
        return
    _JAR_DONE.add(key)
    try:
        z = zipfile.ZipFile(path)
    except Exception:
        return
    with z:
        names = z.namelist()
        # manifest agent attributes = real injection capability
        if "META-INF/MANIFEST.MF" in names:
            try:
                mf = z.read("META-INF/MANIFEST.MF").decode("utf-8", "ignore")
                for key in ("Premain-Class", "Agent-Class", "Launcher-Agent-Class"):
                    m = re.search(rf"^{key}:\s*(\S+)", mf, re.M)
                    if m:
                        rep.add(3, "Jar agent", f"{path}: declares {key} = {m.group(1)} (java agent / injection jar)")
            except Exception:
                pass
        # metadata files
        for meta in ("fabric.mod.json", "mcmod.info", "META-INF/mods.toml", "plugin.yml", "quilt.mod.json"):
            if meta in names:
                try:
                    txt = z.read(meta).decode("utf-8", "ignore")[:20000]
                    for label, sev in match_sigs(txt):
                        rep.add(sev, "Jar metadata", f"{path}: metadata mentions {label}")
                except Exception:
                    pass
        # class/feature names
        lowered = [n.lower() for n in names]
        found = {}
        for n in lowered:
            if not n.endswith(".class"):
                continue
            for feat, sev in JAR_FEATURES:
                if sev and feat in n:
                    found[feat] = sev
        # byte scan of a bounded number of small classes
        if len(found) < 2:
            scanned = 0
            for n, info in zip(names, z.infolist()):
                if not n.endswith(".class") or info.file_size > 400_000:
                    continue
                scanned += 1
                if scanned > 250:
                    break
                try:
                    data = z.read(n).lower()
                except Exception:
                    continue
                for feat, sev in JAR_FEATURES:
                    if sev and feat.encode() in data:
                        found[feat] = sev
        # one weak module name (blockhit, hitboxes, scaffold...) shows up in many legit mods, so require more
        strong = [k for k, v in found.items() if v >= 3]
        if len(strong) >= 2 or len(found) >= 4:
            sev = 3
        elif strong or len(found) >= 3:
            sev = 2
        else:
            sev = 0
        if sev:
            rep.add(sev, "Cheat jar", f"{path}: contains cheat modules -> {', '.join(sorted(found))}")
        # client name inside the jar (entry paths + manifest + a bounded byte scan).
        # Only for distinctive names, so short generic words don't cause false positives.
        for n in names:
            for frag, label in JAR_CLIENT_STRINGS:
                if frag in n.lower():
                    rep.add(3, "Cheat jar", f"{path}: entry '{n}' references {label}")
        lowered_names = [n.lower() for n in names]
        # Doomsday hides a top-level "l.png" entry inside a mod jar (staff guide)
        if "l.png" in lowered_names:
            rep.add(3, "Cheat jar", f"{path}: top-level 'l.png' entry (Doomsday signature from the staff guide)")
        # staff-guide signatures (tier A) in entry paths
        for lbl, tier, strs in GUIDE_SIGS:
            if tier == "A":
                for sg in strs:
                    if sg != "l.pngut" and any(sg in n for n in lowered_names):
                        rep.add(3, "Cheat jar", f"{path}: entry path contains '{sg}' ({lbl}, staff-guide signature)")
        if not any(f["cat"] == "Cheat jar" and f["msg"].startswith(path + ": entry") for f in rep.findings):
            rx, labels = _jar_matcher()
            scanned = 0
            for n, info in zip(names, z.infolist()):
                if not n.endswith((".class", ".json", ".txt", ".properties", ".MF")) or info.file_size > 400_000:
                    continue
                scanned += 1
                if scanned > 250:
                    break
                try:
                    data = z.read(n).lower()
                except Exception:
                    continue
                m = rx.search(data)
                if m:
                    key = m.group(0).decode("latin-1")
                    rep.add(3, "Cheat jar", f"{path}: '{n}' contains the string '{key}' ({labels.get(key, '?')})")
                    break
        # name-based
        for label, s in match_sigs(os.path.basename(path)):
            rep.add(s, "Cheat jar", f"{path}: filename matches {label}")
        # obfuscation hint (many 1-2 char class names)
        short = sum(1 for n in names if re.fullmatch(r"(?:[a-z0-9]{1,2}/)*[a-zA-Z]{1,2}\.class", n))
        if in_mods and len(names) > 40 and short / max(1, len(names)) > 0.6:
            rep.add(1, "Obfuscated jar", f"{path}: heavily obfuscated class names ({short}/{len(names)})")

def scan_files(rep, days=45, budget_s=45):
    log("Files, mods and jars (names + contents)...")
    cutoff = time.time() - days * 86400
    deadline = time.time() + budget_s
    for root in candidate_roots():
        seen_jars = 0  # cap is per root so one huge folder can't starve the others
        base_depth = root.rstrip("\\").count("\\")
        for dirpath, dirnames, filenames in os.walk(root):
            if time.time() > deadline:
                break
            depth = dirpath.count("\\") - base_depth
            if depth > 6:
                dirnames[:] = []
            skip = ("node_modules", ".git", "assets", "libraries", "runtime", "logs")
            dirnames[:] = [d for d in dirnames if d.lower() not in skip]
            for d in dirnames:
                for label, sev in match_sigs(d):
                    rep.add(max(1, sev - 1), "Folder name", f"{label}: {os.path.join(dirpath, d)}")
            in_mods = "\\mods" in dirpath.lower() or "\\versions" in dirpath.lower()
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                low = fn.lower()
                ext = os.path.splitext(low)[1]
                for label, sev in match_sigs(fn):
                    if ext in (".jar", ".exe", ".dll", ".lnk", ".json", ".zip", ".rar", ".7z", ".bat", ".ahk", ".cfg"):
                        rep.add(sev, "File name", f"{label}: {full}")
                if ext == ".jar":
                    try:
                        mt = os.path.getmtime(full)
                    except OSError:
                        continue
                    if in_mods or mt >= cutoff:
                        if seen_jars < 200:
                            seen_jars += 1
                            analyze_jar(full, rep, in_mods)

def scan_artifacts(rep):
    log("Execution history (BAM, MuiCache, UserAssist, Prefetch)...")
    texts = []
    out = ps(
        "$k='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings'; "
        "if(Test-Path $k){Get-ChildItem $k | ForEach-Object { (Get-Item $_.PSPath).Property } | Where-Object {$_ -like '*\\*'}}")
    texts += [("BAM", l) for l in out.splitlines()]
    out = ps("$k='HKCU:\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache'; "
             "if(Test-Path $k){(Get-Item $k).Property | Where-Object {$_ -like '*\\*'}}")
    texts += [("MuiCache", l) for l in out.splitlines()]
    out = ps(
        "$k='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist'; "
        "Get-ChildItem $k -Recurse -ErrorAction SilentlyContinue | ForEach-Object { (Get-Item $_.PSPath).Property }")
    for l in out.splitlines():  # ROT13 encoded
        try:
            import codecs
            texts.append(("UserAssist", codecs.decode(l, "rot13")))
        except Exception:
            pass
    pf = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Prefetch")
    if os.path.isdir(pf):
        try:
            texts += [("Prefetch", f) for f in os.listdir(pf)]
        except OSError:
            pass
    else:
        rep.info.append("Prefetch not readable (run as administrator for a deeper check).")
    for src, line in texts:
        for label, sev in match_sigs(line):
            rep.add(sev, f"History/{src}", f"{label}: {line[:200]}")

def scan_bypass(rep):
    log("Tamper / bypass checks...")
    # Defender exclusions: common way to hide a cheat
    ex = ps("try { $p=Get-MpPreference; ($p.ExclusionPath + $p.ExclusionProcess) -join \"`n\" } catch {}")
    for line in [l for l in ex.splitlines() if l.strip()]:
        rep.add(2, "Tamper", f"Windows Defender exclusion present: {line.strip()}")
    # Event log cleared
    cleared = ps("try { Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102} -MaxEvents 1 -ErrorAction Stop | "
                 "ForEach-Object { $_.TimeCreated.ToString('s') } } catch {}")
    if cleared:
        rep.add(2, "Tamper", f"Security event log was cleared (last at {cleared})")
    cleared = ps("try { Get-WinEvent -FilterHashtable @{LogName='System';Id=104} -MaxEvents 1 -ErrorAction Stop | "
                 "ForEach-Object { $_.TimeCreated.ToString('s') } } catch {}")
    if cleared:
        rep.add(2, "Tamper", f"System event log was cleared (last at {cleared})")
    # Prefetch / SysMain disabled
    sm = ps("try { (Get-Service SysMain).StartType } catch {}")
    if sm.strip().lower() == "disabled":
        rep.add(1, "Tamper", "SysMain (Prefetch) service is disabled; execution traces may be missing")
    pe = ps("try { (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters').EnablePrefetcher } catch {}")
    if pe.strip() == "0":
        rep.add(1, "Tamper", "Prefetch disabled in registry")
    # Recycle bin recently emptied
    rb = ps("try { $s=(New-Object -ComObject Shell.Application).NameSpace(0xA); @($s.Items()).Count } catch {}")
    if rb.strip() == "0":
        rep.info.append("Recycle Bin is empty (check whether it was just emptied).")
    # Recent clock change
    skew = ps("try { (Get-WinEvent -FilterHashtable @{LogName='Security';Id=4616} -MaxEvents 1 -ErrorAction Stop).TimeCreated.ToString('s') } catch {}")
    if skew:
        rep.add(1, "Tamper", f"System time was changed (event 4616 at {skew})")
    # Test signing / debug mode (needed to load unsigned drivers)
    bcd = ps("try { bcdedit /enum '{current}' } catch {}").lower()
    if "testsigning" in bcd and "yes" in bcd.split("testsigning", 1)[1][:30]:
        rep.add(2, "Tamper", "Windows test-signing is ON (allows unsigned kernel drivers)")
    # virtual machine
    model = ps("(Get-CimInstance Win32_ComputerSystem).Model").lower()
    if any(v in model for v in ("virtual", "vmware", "kvm", "qemu", "virtualbox")):
        rep.add(1, "Environment", f"Running inside a virtual machine ({model.strip()})")
    # uptime
    up = ps("[int]((Get-Date)-(Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalMinutes")
    if up.isdigit() and int(up) < 20:
        rep.add(1, "Environment", f"PC was rebooted only {up} minutes ago")

def scan_network_and_drivers(rep):
    log("Drivers & services of interest...")
    drv = ps("Get-CimInstance Win32_SystemDriver | Where-Object {$_.State -eq 'Running'} | ForEach-Object { $_.Name + '|' + $_.PathName }")
    for line in drv.splitlines():
        low = line.lower()
        if any(h in low for h in USER_DIR_HINT):
            rep.add(3, "Driver", f"Kernel driver loaded from a user folder: {line}")
        for label, sev in match_sigs(line):
            rep.add(sev, "Driver", f"{label}: {line}")

def scan_windows(rep):
    log("Open window titles...")
    out = ps("Get-Process | Where-Object {$_.MainWindowTitle} | ForEach-Object { $_.ProcessName + '|' + $_.MainWindowTitle }")
    for line in out.splitlines():
        for label, sev in match_sigs(line):
            rep.add(sev, "Window", f"{label}: {line}")

# ----------------------------------------------------------------------------
# reporting
# ----------------------------------------------------------------------------
# ----------------------------------------------------------------------------
# Red Lotus guide checks (full mode)
# ----------------------------------------------------------------------------
VM_PROCS = ("vmtoolsd.exe", "vboxservice.exe", "vboxtray.exe", "vmwaretray.exe", "vmwareuser.exe", "vmacthlp.exe")
MACRO_PROCS = {"lghub.exe": "Logitech G HUB", "lcore.exe": "Logitech Gaming Software", "razer synapse 3.exe": "Razer Synapse",
               "razersynapse.exe": "Razer Synapse", "bloody7.exe": "Bloody mouse software", "xmouse.exe": "X-Mouse Button Control",
               "xmousebuttoncontrol.exe": "X-Mouse Button Control", "steelseriesgg.exe": "SteelSeries GG",
               "corsairhid.exe": "Corsair iCUE", "icue.exe": "Corsair iCUE", "ahk.exe": "AutoHotkey", "autohotkey.exe": "AutoHotkey",
               "autohotkey64.exe": "AutoHotkey", "autohotkeyu64.exe": "AutoHotkey"}
STRONG_SIGS = [(f, l, s) for f, l, s in CLIENT_SIGS if s == 3 and len(f) >= 7]
EXEC_EXT_OK = (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi", ".mui", ".node", ".pyd")

def clean(s):
    return re.sub(r"[^\x20-\x7e]+", " ", s)

def scan_all_processes(rep):
    log("Scanning all running processes (signatures, VM guest tools, macro software)...")
    procs = ps_json("Get-CimInstance Win32_Process | Select-Object Name,ProcessId,ExecutablePath,CommandLine | ConvertTo-Json -Compress", 90)
    names = set()
    for p in procs:
        name = (p.get("Name") or ""); exe = (p.get("ExecutablePath") or ""); low = exe.lower()
        names.add(name.lower())
        if name.lower() in ("system", "registry", "idle"):
            continue
        for label, sev in match_sigs(name + " " + exe):
            rep.add(sev, "Process", f"{label}: {name} (PID {p.get('ProcessId')}) {exe}")
        if low.endswith(".exe") and "\\appdata\\local\\temp\\" in low:
            rep.add(1, "Process", f"Executable running from Temp: {exe}")
    for vm in VM_PROCS:
        if vm in names:
            rep.add(2, "Virtual machine", f"VM guest tools process running ({vm}): this PC is a virtual machine")
    for proc, label in MACRO_PROCS.items():
        if proc in names:
            rep.add(1, "Macro software", f"{label} is running ({proc}): review its profiles for macros / debounce settings")

def scan_event_logs(rep):
    log("Event logs (Red Lotus key IDs 4616, 1102, 104, 3079, 7036)...")
    def events(logname, ids, n=40):
        cmd = ("try { Get-WinEvent -FilterHashtable @{LogName='%s';Id=%s} -MaxEvents %d -ErrorAction Stop | ForEach-Object { "
               "[pscustomobject]@{T=$_.TimeCreated.ToString('s'); P=$_.ProviderName; M=$_.Message} } | ConvertTo-Json -Compress } catch {}") % (logname, ids, n)
        return ps_json(cmd, 90)
    for e in events("Security", "4616", 15):
        proc = re.search(r"Process Name:\s*(.+)", e.get("M", ""))
        pn = proc.group(1).strip() if proc else "?"
        low = pn.lower()
        if not low.endswith(("svchost.exe", "services.exe", "w32tm.exe", "systemsettings.exe")):
            rep.add(2, "Event log", f"4616 system time changed at {e['T']} by {pn} (manual time change?)")
    for e in events("Application", "3079", 5):
        rep.add(3, "Event log", f"3079 USN journal deleted at {e['T']} ({e.get('P','')}): artifact clearing")
    for e in events("System", "7036", 200):
        m = e.get("M", "")
        if "event log" in m.lower() and "stopped" in m.lower():
            rep.add(3, "Event log", f"7036 Windows Event Log service stopped at {e['T']}")
    if is_admin():
        usn = ps("try { fsutil usn queryjournal C: } catch {}")
        if usn and "usn journal id" not in usn.lower() and "journal id" not in usn.lower():
            rep.add(2, "Event log", "USN journal on C: is not active/readable (deleted or disabled)")
    else:
        rep.info.append("Security-log and USN checks need administrator rights; some event checks may be incomplete.")

def scan_registry(rep):
    log("Registry (PCA, OpenSavePidlMRU, Run keys, Autorun, USBSTOR)...")
    out = ps("$k='HKCU:\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store'; "
             "if(Test-Path $k){(Get-Item $k).Property}")
    for line in out.splitlines():
        for label, sev in match_sigs(line):
            rep.add(sev, "History/PCA", f"{label}: {line[:200]}")
    out = ps("$b='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU'; "
             "if(Test-Path $b){Get-ChildItem $b | ForEach-Object { $k=$_; (Get-Item $k.PSPath).Property | "
             "Where-Object {$_ -ne 'MRUListEx'} | ForEach-Object { $v=(Get-ItemProperty $k.PSPath).$_; "
             "if($v -is [byte[]]){[Text.Encoding]::Unicode.GetString($v)} } }}")
    for line in out.splitlines():
        line = clean(line)
        for label, sev in match_sigs(line):
            rep.add(sev, "History/OpenSaveMRU", f"{label}: {line[:200]}")
    for hive in ("HKLM", "HKCU"):
        for sub in ("Run", "RunOnce"):
            out = ps(f"$k='{hive}:\\Software\\Microsoft\\Windows\\CurrentVersion\\{sub}'; if(Test-Path $k){{(Get-ItemProperty $k).PSObject.Properties | "
                     "Where-Object {$_.Name -notlike 'PS*'} | ForEach-Object { $_.Name + ' = ' + $_.Value }}")
            for line in out.splitlines():
                for label, sev in match_sigs(line):
                    rep.add(sev, "Persistence", f"{label}: {hive} {sub}: {line[:200]}")
    for hive in ("HKLM", "HKCU"):
        out = ps(f"try {{ (Get-ItemProperty '{hive}:\\Software\\Microsoft\\Command Processor' -ErrorAction Stop).AutoRun }} catch {{}}")
        if out.strip():
            rep.add(2, "Tamper", f"Command Processor AutoRun set ({hive}): {out.strip()[:200]} (runs on every cmd.exe start)")
    out = ps("$k='HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR'; if(Test-Path $k){(Get-ChildItem $k).PSChildName}")
    usb = [l for l in out.splitlines() if l.strip()]
    if usb:
        rep.info.append("USB storage devices seen: " + "; ".join(usb[:8]))
    recent = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Recent")
    try:
        if os.path.isdir(recent) and len(os.listdir(recent)) == 0:
            rep.add(1, "Tamper", "shell:recent is empty (Recent items may have been cleared)")
    except OSError:
        pass

def game_dir_of(p):
    """Game folder of one running client: --gameDir (Prism, Modrinth, Feather, Lunar, CurseForge, official...), else the
    folder that holds the \\versions\\ or \\libraries\\ jars on its classpath, else the default .minecraft."""
    cmd = p.get("CommandLine") or ""
    gd = re.search(r'--gameDir[ =]\s*"?([^"]+?)"?(?:\s+--|\s*$)', cmd, re.I)
    if gd and os.path.isdir(gd.group(1).strip()):
        return gd.group(1).strip()
    for pat in (r'-D(?:fabric|fml|minecraft)\.gameDir=("[^"]+"|\S+)', r'-Duser\.dir=("[^"]+"|\S+)'):
        m = re.search(pat, cmd, re.I)
        if m and os.path.isdir(m.group(1).strip('"')):
            return m.group(1).strip('"')
    m = re.search(r'([A-Za-z]:\\[^";]*?)\\(?:versions|libraries)\\', cmd, re.I)
    if m and os.path.isdir(os.path.join(m.group(1), "mods")):
        return m.group(1)
    return os.path.join(os.environ.get("APPDATA", ""), ".minecraft")

def minecraft_dirs(java, include_default=False):
    """Game folders of the RUNNING instances (from --gameDir). The default .minecraft is only added for
    instances that don't say, or when include_default is set (forensic mode)."""
    roaming = os.environ.get("APPDATA", "")
    dirs = set()
    for p in java:
        dirs.add(game_dir_of(p))
    if include_default:
        dirs.add(os.path.join(roaming, ".minecraft"))
    return [d for d in dirs if d and os.path.isdir(d)]

def _human(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024

def scan_storage_and_mods(rep, java):
    """Free disk space on every fixed drive, and every file in the mods folder of the running instance(s)."""
    log("Disk space and mods folder...")
    lines = []
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for i in range(26):
            if not mask & (1 << i):
                continue
            root = f"{chr(65 + i)}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) != 3:          # fixed disks only
                continue
            try:
                u = shutil.disk_usage(root)
            except OSError:
                continue
            lines.append(f"{root}  {_human(u.free)} free of {_human(u.total)}  ({u.free * 100 // max(u.total, 1)}% free)")
    except Exception as e:
        lines.append(f"Could not read disk space: {e}")
    rep.sections.append(("STORAGE", lines or ["No fixed drives found."]))
    if java:
        rows = []
        for p in java:
            cmd = p.get("CommandLine") or ""
            ver = re.search(r'--version\s+"?([^"\s]+)"?', cmd, re.I)
            try:
                mem = f"{int(p.get('WorkingSetSize') or 0) // (1024 * 1024)} MB"
            except (TypeError, ValueError):
                mem = "?"
            rows.append(f"PID {p.get('ProcessId')}  {p.get('Launcher', '?')}  version {ver.group(1) if ver else '?'}  {mem}  folder {game_dir_of(p)}"
                        + (f"  (started by {' < '.join(p['Chain'][:3])})" if p.get("Chain") else ""))
        rep.sections.append(("RUNNING CLIENTS / LAUNCHER", rows))
    dirs = minecraft_dirs(java) or minecraft_dirs(java, include_default=True)
    if not dirs:
        rep.sections.append(("MODS FOLDER", ["No Minecraft game folder found."]))
        return
    for d in dirs:
        mods = os.path.join(d, "mods")
        out = []
        if not os.path.isdir(mods):
            out.append("(no mods folder)")
        else:
            files = []
            for dp, _, fns in os.walk(mods):
                for fn in fns:
                    full = os.path.join(dp, fn)
                    try:
                        st = os.stat(full)
                    except OSError:
                        continue
                    files.append((os.path.relpath(full, mods), st.st_size, st.st_mtime))
            files.sort(key=lambda x: x[0].lower())
            total = sum(f[1] for f in files)
            out.append(f"{len(files)} files, {_human(total)} total")
            for name, size, mt in files:
                out.append(f"{datetime.datetime.fromtimestamp(mt):%Y-%m-%d %H:%M}  {_human(size):>9}  {name}")
        rep.sections.append((f"MODS FOLDER: {mods}", out))

def scan_minecraft_folder(rep, java):
    log(".minecraft folder (mods, versions, libraries, logs, resource/shader packs)...")
    now = time.time()
    for d in minecraft_dirs(java):
        mods = os.path.join(d, "mods")
        if os.path.isdir(mods):
            for fn in os.listdir(mods):
                full = os.path.join(mods, fn)
                if os.path.isfile(full) and not fn.lower().endswith((".jar", ".disabled", ".txt", ".json", ".toml", ".cfg")):
                    rep.add(2, "Minecraft folder", f"Unexpected file type in mods: {full}")
                if fn.lower().endswith(".jar") and now - os.path.getmtime(full) < 7200:
                    rep.info.append(f"Mod jar modified in the last 2 hours: {full}")
        for sub in ("versions", "libraries"):
            seen = 0
            for dp, _, fns in os.walk(os.path.join(d, sub)):
                for fn in fns:
                    if fn.lower().endswith(".jar"):
                        full = os.path.join(dp, fn)
                        try:
                            recent = now - os.path.getmtime(full) < 45 * 86400
                        except OSError:
                            continue
                        if sub == "versions" or recent:
                            seen += 1
                            if seen <= 250:
                                analyze_jar(full, rep, False)
                    elif fn.lower().endswith(".json") and sub == "versions":
                        for label, sev in match_sigs(fn):
                            rep.add(sev, "Minecraft folder", f"{label}: version profile {os.path.join(dp, fn)}")
        for sub in ("resourcepacks", "shaderpacks"):
            pdir = os.path.join(d, sub)
            if os.path.isdir(pdir):
                for fn in os.listdir(pdir):
                    full = os.path.join(pdir, fn)
                    if os.path.isfile(full) and not fn.lower().endswith((".zip", ".txt", ".png", ".json", ".properties")):
                        rep.add(2, "Minecraft folder", f"Unexpected file in {sub}: {full}")
        # logs: only strong client names / distinctive strings, to avoid noise
        lg = os.path.join(d, "logs", "latest.log")
        if os.path.isfile(lg):
            try:
                with open(lg, "rb") as f:
                    txt = f.read(5_000_000).decode("utf-8", "ignore").lower()
                for frag, label, sev in STRONG_SIGS:
                    if frag in txt:
                        rep.add(sev, "Minecraft log", f"latest.log mentions {label} ({lg})")
                for frag, label in JAR_CLIENT_STRINGS:
                    if frag in txt:
                        rep.add(3, "Minecraft log", f"latest.log mentions {label} ({lg})")
            except OSError:
                pass
        else:
            rep.info.append(f"No latest.log in {d} (log may have been deleted).")

def scan_disguised_files(rep, budget_s=90):
    log("Disguised executables and alternate data streams...")
    home = os.path.expanduser("~")
    roots = [os.path.join(home, x) for x in ("Downloads", "Desktop", "Documents")] + [os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp")]
    deadline = time.time() + budget_s
    count = 0
    for root in [r for r in roots if os.path.isdir(r)]:
        base = root.rstrip("\\").count("\\")
        for dp, dns, fns in os.walk(root):
            if time.time() > deadline or count > 6000:
                break
            if dp.count("\\") - base > 3:
                dns[:] = []
            for fn in fns:
                ext = os.path.splitext(fn.lower())[1]
                if ext in EXEC_EXT_OK or ext in (".jar", ".zip", ".7z", ".rar", ".lnk", ".log", ".txt", ".json", ".tmp"):
                    continue
                full = os.path.join(dp, fn)
                try:
                    if os.path.getsize(full) < 20_000:
                        continue
                    count += 1
                    with open(full, "rb") as f:
                        if f.read(2) == b"MZ":
                            rep.add(2, "Disguised file", f"Executable with a '{ext or 'no'}' extension: {full}")
                except OSError:
                    pass
    out = ps("$r=@('%s\\Downloads','%s\\Desktop','%s\\AppData\\Roaming\\.minecraft\\mods'); "
             "foreach($d in $r){ if(Test-Path $d){ Get-ChildItem $d -Recurse -File -Depth 2 -ErrorAction SilentlyContinue | "
             "ForEach-Object { Get-Item -LiteralPath $_.FullName -Stream * -ErrorAction SilentlyContinue | "
             "Where-Object { $_.Stream -notin ':$DATA' -and $_.Stream -notlike '*Zone.Identifier' } | ForEach-Object { $_.FileName + ':' + $_.Stream } } } }" % (home, home, home), 120)
    for line in out.splitlines()[:30]:
        if line.strip():
            rep.add(2, "Alternate data stream", f"Hidden stream on file: {line.strip()}")

# ----------------------------------------------------------------------------
# Red Lotus guide: full coverage ("auto SS")
# ----------------------------------------------------------------------------
FT_EPOCH = 116444736000000000
_DOS = None

def nt_to_dos(p):
    """\\Device\\HarddiskVolume3\\x -> C:\\x"""
    global _DOS
    if _DOS is None:
        _DOS = {}
        for L in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            buf = ctypes.create_unicode_buffer(1024)
            if ctypes.windll.kernel32.QueryDosDeviceW(f"{L}:", buf, 1024):
                _DOS[buf.value.lower()] = f"{L}:"
    pl = p.lower()
    for k, v in _DOS.items():
        if pl.startswith(k + "\\"):
            return v + p[len(k):]
    return p

def ft_when(ft):
    try:
        return datetime.datetime.fromtimestamp((ft - FT_EPOCH) / 1e7).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        return "?"

def ps_epoch(expr):
    out = ps("([DateTimeOffset](%s)).ToUnixTimeSeconds()" % expr)
    return int(out) if out.strip().lstrip("-").isdigit() else 0

def instance_window(java):
    """(javaw start, boot time) as epoch seconds. Artifacts newer than these belong to 'this session'."""
    starts = [ps_epoch("(Get-Process -Id %s -ErrorAction Stop).StartTime" % p.get("ProcessId")) for p in java]
    starts = [s for s in starts if s]
    boot = ps_epoch("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime")
    # oldest interactive (type 2) / remote-interactive (type 10) logon = start of the "boot instance"
    logon = ps_epoch("(Get-CimInstance Win32_LogonSession | Where-Object {$_.LogonType -in 2,10} | Sort-Object StartTime | Select-Object -First 1).StartTime")
    return (min(starts) if starts else 0), (logon or boot)

def regval(key, name):
    return ps("try { (Get-ItemProperty -LiteralPath '%s' -ErrorAction Stop).'%s' } catch {}" % (key, name)).strip()

def pe_packed(path):
    try:
        with open(path, "rb") as f:
            head = f.read(4096).lower()
            f.seek(0)
            data = f.read(8 * 1024 * 1024)
    except OSError:
        return None
    for nm in (b".themida", b"vmp0", b"vmp1", b"upx0", b".enigma", b".aspack", b".mpress"):
        if nm in head:
            return "packer section " + nm.decode()
    if len(data) > 20000:
        n = len(data)
        ent = -sum(c / n * math.log2(c / n) for c in collections.Counter(data).values())
        if ent > 7.2:
            return f"high entropy {ent:.2f}"
    return None

def scan_services(rep):
    log("Logging / artifact services (SysMain, PcaSvc, EventLog, DPS, thread suspension)...")
    for svc, why in (("SysMain", "Prefetch"), ("PcaSvc", "Program Compatibility Assistant"), ("EventLog", "event logging"),
                     ("DPS", "Diagnostic Policy Service"), ("Schedule", "Task Scheduler"), ("DiagTrack", "Activities Cache feed"),
                     ("bam", "Background Activity Moderator"), ("Appinfo", "Application Information"), ("CDPSvc", "Connected Devices Platform"),
                     ("DcomLaunch", "DCOM launcher"), ("PlugPlay", "Plug and Play"), ("WSearch", "Windows Search"), ("Dusmsvc", "Data Usage")):
        st = ps("try { (Get-Service %s -ErrorAction Stop).Status } catch {}" % svc).strip()
        if st and st.lower() != "running":
            rep.add(2 if svc != "DiagTrack" else 1, "Services", f"{svc} ({why}) is {st}: artifacts it produces will be missing")
    if ps("try { (Get-Service WinRM -ErrorAction Stop).Status } catch {}").strip().lower() == "running":
        rep.add(1, "Services", "WinRM (PowerShell remoting) is running")
    # logging-related policies (a value of 0 = disabled; missing = default/enabled)
    for key, name, why in ((r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", "PowerShell script-block logging disabled"),
                           (r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\System", "EnableActivityFeed", "Activity feed (Activities Cache) disabled by policy")):
        if regval(key, name) == "0":
            rep.add(2, "Tamper", f"{why} ({name} = 0)")
    # last-seen event markers (System log)
    def last_event(logname, ids):
        e = ps_json("try { Get-WinEvent -FilterHashtable @{LogName='%s';Id=%s} -MaxEvents 1 -ErrorAction Stop | ForEach-Object { [pscustomobject]@{T=$_.TimeCreated.ToString('s'); E=([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds()} } | ConvertTo-Json -Compress } catch {}" % (logname, ids), 40)
        return e[0] if e else None
    for logname, ids, label, sev in (("System", "10006", "Recycle Bin cleared (event 10006)", 1), ("System", "1074", "last shutdown/restart (event 1074)", 0),
                                      ("System", "6005", "EventLog service started (event 6005)", 0)):
        e = last_event(logname, ids)
        if e:
            rep.tl(e.get("E"), "Event", label)
            if sev:
                rep.add(sev, "Event log", f"{label} at {e['T']}")
    out = ps(r"""foreach($n in 'EventLog','SysMain','PcaSvc','DPS'){ $s=Get-CimInstance Win32_Service -Filter "Name='$n'"; if($s -and $s.ProcessId){ $c=@((Get-Process -Id $s.ProcessId -ErrorAction SilentlyContinue).Threads | Where-Object {$_.WaitReason -eq 'Suspended'}).Count; "$n|$c" } }""", 90)
    for line in out.splitlines():
        if "|" in line:
            n, c = line.split("|", 1)
            if c.strip().isdigit() and int(c) > 0:
                rep.add(2, "Services", f"{n}: {c.strip()} suspended thread(s) in its host process (service thread suspension bypass lead)")

def scan_prefetch_integrity(rep, inst=(0, 0), pf_dir=None):
    log("Prefetch integrity (non-.exe entries, MAM header, duplicates, read-only/hidden, ACL, cleared)...")
    inst_ws = inst[0] or inst[1]
    pf = pf_dir or os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Prefetch")
    try:
        files = [f for f in os.listdir(pf) if f.lower().endswith(".pf")]
    except OSError:
        rep.info.append("Prefetch folder not readable (administrator needed).")
        return
    sysmain = ps("try { (Get-Service SysMain).Status } catch {}").strip().lower()
    pe = regval(r"HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnablePrefetcher")
    if pe == "0":
        rep.add(2, "Prefetch", "EnablePrefetcher = 0 (Prefetch disabled)")
    if len(files) < 8 and sysmain == "running" and pe != "0":
        rep.add(3, "Prefetch", f"Prefetch folder nearly empty ({len(files)} entries) while SysMain is running: likely cleared")
    hashes = collections.defaultdict(list)
    for f in files:
        base = f.rsplit("-", 1)[0]
        ext = base.rsplit(".", 1)[-1].upper() if "." in base else ""
        # Windows cuts the executable name at 29 characters, so a long name loses its ".EXE"; only short names are judged
        if len(base) < 29 and ext not in ("EXE", "COM", "SCR"):
            if ext == "TMP" and base.upper().startswith(("_UNINS", "IS-", "~", "NSX", "NSA", "SETUP")):
                pass                                                   # installer / uninstaller helpers
            else:
                rep.add(2 if ext == "TMP" else 3, "Prefetch", f"Prefetch entry for a non-.exe file (disguised executable, e.g. CHEAT.TMP): {f}")
        full = os.path.join(pf, f)
        try:
            with open(full, "rb") as fh:
                blob = fh.read()
            if blob[:3] != b"MAM" and blob[4:8] != b"SCCA":           # compressed (MAM) or plain (SCCA) Prefetch
                if not any(blob[:4096]):                                 # all zero bytes: typical crash/power-loss corruption
                    rep.add(1, "Prefetch", f"{f} is zero-filled (corrupted, usually after a crash; could also be wiped)")
                else:
                    rep.add(3, "Prefetch", f"{f} is not a valid Prefetch file (no MAM/SCCA header): created/edited by hand?")
            hashes[hashlib.sha256(blob).hexdigest()].append(f)
            st = os.stat(full)
            if (match_sigs(f) and time.time() - st.st_mtime < 14 * 86400) or \
                    (inst_ws and st.st_mtime >= inst_ws and any(h in f.lower() for h in ("javaw", "java.exe", "rundll32", "regsvr32"))):
                rep.tl(st.st_mtime, "Prefetch", f"last run: {f}")
        except OSError:
            pass
        try:
            at = os.stat(full).st_file_attributes
        except OSError:
            continue
        if at & 0x1:
            rep.add(3, "Prefetch", f"Read-only attribute on {f} (freezes run count / last-run time)")
        if at & 0x2:
            rep.add(2, "Prefetch", f"Hidden attribute on {f}")
    for h, names in hashes.items():
        if len(names) > 1:
            rep.add(3, "Prefetch", f"Identical Prefetch files (overwritten with type/echo?): {', '.join(names[:4])}")
    deny = ps(r"""try { (Get-Acl 'C:\Windows\Prefetch').Access | Where-Object {$_.AccessControlType -eq 'Deny'} | ForEach-Object { $_.IdentityReference.ToString() + ' ' + $_.FileSystemRights } } catch {}""")
    for line in [l for l in deny.splitlines() if l.strip()]:
        rep.add(3, "Prefetch", f"Explicit DENY ACL on the Prefetch folder: {line.strip()}")

def scan_bam_detail(rep, inst):
    log("BAM detail (deleted / disguised / removable executions, signatures, packers)...")
    out = ps(r"""$k='HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'; if(Test-Path $k){ Get-ChildItem $k | ForEach-Object { $p=$_.PSPath; (Get-Item $p).Property | Where-Object {$_ -like '\Device\*'} | ForEach-Object { $b=(Get-ItemProperty $p).$_; if($b -is [byte[]] -and $b.Length -ge 8){ $_ + '|' + [BitConverter]::ToInt64($b,0) } } } }""", 120)
    ws = inst[0] or inst[1]
    cand, total = [], 0
    for line in out.splitlines():
        if "|" not in line:
            continue
        raw, ft = line.rsplit("|", 1)
        try:
            ft = int(ft); ts = (ft - FT_EPOCH) / 1e7
        except ValueError:
            continue
        total += 1
        path = nt_to_dos(raw); low = path.lower()
        in_win = bool(ws) and ts >= ws
        tag = " [this session]" if in_win else ""
        when = ft_when(ft)
        if in_win and any(h in low for h in USER_DIR_HINT):
            rep.tl(ts, "BAM", f"executed {path}")
        for label, sev in match_sigs(path):
            rep.add(3 if in_win else sev, "BAM", f"{label}: {path} (last run {when}){tag}")
        ext = os.path.splitext(low)[1]
        if ext not in (".exe", ".com", ""):
            rep.add(3, "BAM", f"Executed file with a '{ext}' extension (disguised executable): {path} ({when})")
        if len(path) > 2 and path[1] == ":" and ctypes.windll.kernel32.GetDriveTypeW(path[:3]) == 2:
            rep.add(2, "BAM", f"Executed from a removable drive: {path} ({when})")
        exists = os.path.exists(path)
        if not exists and any(h in low for h in USER_DIR_HINT):
            rep.add(2 if in_win else 1, "BAM", f"Executable ran but no longer exists: {path} ({when}){tag}")
        if exists and any(h in low for h in USER_DIR_HINT) and ext == ".exe":
            cand.append((path, in_win))
    rep.info.append(f"BAM entries parsed: {total}")
    cand = cand[:150]
    if cand:
        quoted = ",".join("'" + c[0].replace("'", "''") + "'" for c in cand)
        sigs = ps_json("@(%s) | ForEach-Object { $s=Get-AuthenticodeSignature -LiteralPath $_; [pscustomobject]@{Path=$_;Status=[string]$s.Status;Subject=[string]$s.SignerCertificate.Subject} } | ConvertTo-Json -Compress" % quoted, 240)
        win = dict(cand)
        for s in sigs:
            st, path = s.get("Status", ""), s.get("Path", "")
            iw = win.get(path, False)
            subj = (s.get("Subject") or "").lower()
            # certificates known to sign cheat clients (valid signature, hostile signer)
            if "manthe industries" in subj:
                rep.add(3, "Signature", f"Signed by Manthe Industries, LLC (Vape client publisher): {path}")
            elif "slinkware" in subj:
                rep.add(3, "Signature", f"Signed by Slinkware (Slinky client publisher): {path}")
            if st == "HashMismatch":
                rep.add(3, "Signature", f"Tampered/fake signature (HashMismatch): {path}")
            elif st != "Valid":
                pk = pe_packed(path)
                if pk:
                    rep.add(2, "Packed exe", f"Unsigned executable run from a user folder, {pk}: {path}")
                elif iw:
                    rep.add(1, "Signature", f"Unsigned executable run this session: {path}")

def scan_policies(rep):
    log("Policy / persistence tampering (DisablePCA, DisableCMD, COM hijack, IFEO, AppInit)...")
    pol = [(r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisablePCA", "PCA disabled by policy"),
           (r"HKCU:\Software\Policies\Microsoft\Windows\AppCompat", "DisablePCA", "PCA disabled by user policy"),
           (r"HKCU:\Software\Policies\Microsoft\Windows\System", "DisableCMD", "Command prompt disabled by policy"),
           (r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDrives", "Drives hidden by policy"),
           (r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRun", "Run dialog disabled"),
           (r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", "Registry editing tools blocked"),
           (r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", "AppInit_DLLs set (DLL injected into every GUI process)")]
    for key, name, why in pol:
        v = regval(key, name)
        if v and v != "0":
            rep.add(2, "Tamper", f"{why} ({name} = {v[:120]})")
    out = ps(r"""Get-ChildItem 'HKCU:\Software\Classes\CLSID' -ErrorAction SilentlyContinue | ForEach-Object { $p=Join-Path $_.PSPath 'InprocServer32'; if(Test-Path $p){ $_.PSChildName + '|' + (Get-ItemProperty $p).'(default)' } }""", 90)
    for line in out.splitlines():
        if "|" in line:
            clsid, dll = line.split("|", 1)
            if any(h in dll.lower() for h in USER_DIR_HINT) or match_sigs(dll):
                rep.add(3, "COM hijack", f"HKCU CLSID {clsid} InprocServer32 -> {dll.strip()}")
    out = ps(r"""Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object { $d=(Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger; if($d){ $_.PSChildName + '|' + $d } }""", 60)
    for line in [l for l in out.splitlines() if "|" in l]:
        rep.add(2, "Tamper", f"Image File Execution Options debugger hijack: {line.strip()}")

def scan_tasks(rep):
    log("Scheduled tasks (XML, ghost tasks, events)...")
    root = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Tasks")
    files = set()
    bad = ("\\prefetch", "wevtutil", "deletejournal", "reg delete", "reg.exe delete", "-encodedcommand", " -enc ", "iex ", "vssadmin delete")
    for dp, _, fns in os.walk(root):
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root)
            files.add(rel.lower())
            try:
                raw = open(full, "rb").read(200000)
            except OSError:
                continue
            txt = raw.decode("utf-16", "ignore") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "ignore")
            cmd = " ".join(re.findall(r"<Command>(.*?)</Command>", txt, re.S) + re.findall(r"<Arguments>(.*?)</Arguments>", txt, re.S)).lower()
            if not cmd:
                continue
            ms = rel.lower().startswith("microsoft\\")
            author = re.search(r"<Author>(.*?)</Author>", txt, re.S)
            me = os.environ.get("USERNAME", "").lower()
            if me and author and me in author.group(1).lower():
                rep.add(1, "Scheduled task", f"Task created by the current user ({rel}): {cmd[:120]}")
            if (not ms and re.search(r"(cmd\.exe|powershell(_ise)?\.exe|rundll32\.exe|regsvr32\.exe|taskmgr\.exe|launchtm\.exe|winrar\.exe)", cmd)
                    and re.search(r"\b(type|echo|mmc|taskscheduler|task_scheduler)\b", cmd)):
                rep.add(2, "Scheduled task", f"Task {rel} combines a script host with type/echo/mmc: {cmd[:160]}")
            for label, sev in match_sigs(cmd + " " + fn):
                rep.add(sev, "Scheduled task", f"{label}: task {rel}: {cmd[:160]}")
            if any(b in cmd for b in bad):
                rep.add(3, "Scheduled task", f"Task {rel} runs cleanup/encoded commands: {cmd[:160]}")
            elif any(h in cmd for h in USER_DIR_HINT) and not ms:
                rep.add(1, "Scheduled task", f"Task {rel} runs from a user folder: {cmd[:160]}")
            elif not ms and ("<LogonTrigger" in txt or "<BootTrigger" in txt) and re.search(r"(cmd|powershell|rundll32|wscript|mshta)", cmd):
                rep.add(2, "Scheduled task", f"Logon/boot task {rel} launches a script host: {cmd[:160]}")
    out = ps(r"""Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse -ErrorAction SilentlyContinue | Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Id } | ForEach-Object { $_.Name }""", 90)
    for line in out.splitlines():
        if "\\Tree\\" in line:
            rel = line.split("\\Tree\\", 1)[1].strip()
            if rel.lower() not in files and not rel.lower().startswith("microsoft\\") and files:
                rep.add(2, "Scheduled task", f"Ghost task (in registry, no XML file): {rel}")
    for e in ps_json("try { Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational';Id=106,141} -MaxEvents 20 -ErrorAction Stop | ForEach-Object { [pscustomobject]@{T=$_.TimeCreated.ToString('s');I=$_.Id;M=$_.Message} } | ConvertTo-Json -Compress } catch {}", 60):
        rep.add(1, "Scheduled task", f"Event {e.get('I')} ({'created' if e.get('I') == 106 else 'deleted'}) at {e.get('T')}: {str(e.get('M'))[:100]}")

def scan_ps_history(rep):
    log("PowerShell command history...")
    p = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")
    if not os.path.isfile(p):
        rep.info.append("No PowerShell history file (never used or deleted).")
        return
    if time.time() - os.path.getmtime(p) < 1800:
        rep.add(1, "PowerShell history", "History file modified in the last 30 minutes")
    try:
        txt = open(p, "r", encoding="utf-8", errors="ignore").read().lower()
    except OSError:
        return
    pats = [(r"(del|remove-item|rm)\b[^\n]*prefetch", "Prefetch deletion", 3), (r"usn\s+deletejournal", "USN journal deletion", 3),
            (r"wevtutil\s+cl", "event log clearing", 3), (r"\breg(\.exe)?\s+delete", "registry deletion", 3),
            (r"vssadmin\s+delete", "shadow copy deletion", 3),
            (r"net\s+stop\s+eventlog|stop-service[^\n]*eventlog|\bsc(\.exe)?\s+stop\s+(eventlog|sysmain|pcasvc|dps)", "stopping a logging service", 3),
            (r"icacls[^\n]*prefetch|cacls[^\n]*prefetch", "ACL change on Prefetch", 3),
            (r"-enc(odedcommand)?\b", "encoded command", 2), (r"\b(iex|invoke-expression)\b", "Invoke-Expression", 2),
            (r"\b(iwr|invoke-webrequest|downloadstring|invoke-restmethod)\b", "download cradle", 1),
            (r"set-executionpolicy[^\n]*bypass", "execution-policy bypass", 1), (r"set-mppreference[^\n]*exclusion", "Defender exclusion", 2),
            (r"timestomp|\.creationtime\s*=|\.lastwritetime\s*=", "timestamp manipulation", 2)]
    for rx, label, sev in pats:
        m = re.search(rx, txt)
        if m:
            rep.add(sev, "PowerShell history", f"{label}: '{m.group(0)[:100]}'")
    for label, sev in match_sigs(txt):
        rep.add(sev, "PowerShell history", f"{label} referenced in command history")

def scan_temp_artifacts(rep):
    log("Temp folder (JnativeHook, archive extraction residue)...")
    tmp = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp")
    try:
        names = os.listdir(tmp)
    except OSError:
        return
    now = time.time()
    for n in names:
        low = n.lower()
        full = os.path.join(tmp, n)
        try:
            age = now - os.path.getmtime(full)
        except OSError:
            continue
        if low.startswith("jnativehook") and low.endswith(".dll"):
            rep.add(3, "Autoclicker", f"JnativeHook library in Temp (dropped by Java autoclickers): {full}")
        elif (low.startswith("rar$") or re.match(r"7z[a-z0-9]{4,}\.tmp", low)) and age < 86400:
            rep.add(1, "Temp", f"Archive-extraction folder run from an archive in the last day: {full}")

def scan_hosts(rep, path=None):
    """Hosts-file blockers (staff guide, bypass detection): entries that send a site to loopback so a tool or site is
    blocked. Sites for screenshare / anti-cheat tooling are HIGH; any other blocked site is a low-level note."""
    log("Hosts file (blocked screenshare/anti-cheat sites)...")
    p = path or os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
    try:
        lines = open(p, "r", encoding="utf-8", errors="ignore").read().splitlines()
    except OSError:
        return
    plain = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "0.0.0.0",
             "host.docker.internal", "gateway.docker.internal", "kubernetes.docker.internal"}
    blocked = []
    for ln in lines:
        ln = ln.split("#", 1)[0].strip()
        if not ln:
            continue
        parts = ln.split()
        if len(parts) < 2 or parts[0] not in ("127.0.0.1", "0.0.0.0", "::1", "::", "127.0.0.2"):
            continue
        for host in parts[1:]:
            if host.lower() not in plain:
                blocked.append(host.lower())
    ss = [h for h in blocked if any(k in h for k in SS_SITE_KEYWORDS)]
    for h in ss:
        rep.add(3, "Hosts file", f"Hosts file blocks a screenshare/anti-cheat site: {h} (bypass)")
    others = [h for h in blocked if h not in ss]
    if others:
        rep.add(1, "Hosts file", f"Hosts file redirects {len(others)} other domain(s) to loopback: " + ", ".join(others[:6]) + (" ..." if len(others) > 6 else ""))

def scan_recycle(rep, inst, recent_only=False):
    log("Recycle Bin ($I metadata)...")
    root = "C:\\$Recycle.Bin"
    ws = inst[0] or inst[1]
    cut = recent_cut(inst) if recent_only else 0          # recent_only: only deletions around the screenshare count
    try:
        sids = os.listdir(root)
    except OSError:
        return
    now = time.time()
    for sid in sids:
        d = os.path.join(root, sid)
        try:
            if not os.path.isdir(d):
                continue
            if now - os.path.getmtime(d) < 1800:
                rep.add(1, "Recycle Bin", f"Recycle Bin modified in the last 30 minutes ({sid})")
            items = []
            for fn in os.listdir(d):
                if fn.startswith("$I"):
                    try:
                        items.append((os.path.getmtime(os.path.join(d, fn)), fn))
                    except OSError:
                        pass
            for _, fn in sorted(items, reverse=True)[:3000]:     # newest 3000 deletions (old traces matter too)
                data = open(os.path.join(d, fn), "rb").read(4000)
                if len(data) < 28:
                    continue
                ver = int.from_bytes(data[:8], "little")
                dt = int.from_bytes(data[16:24], "little")
                path = (data[28:] if ver == 2 else data[24:]).decode("utf-16le", "ignore").split("\x00")[0]
                ts = (dt - FT_EPOCH) / 1e7
                if recent_only and ts < cut:
                    continue
                iw = bool(ws) and ts >= ws
                for label, sev in match_sigs(path):
                    rep.add(3 if iw else sev, "Recycle Bin", f"{label}: deleted {ft_when(dt)}: {path}")
                if iw and path.lower().endswith((".exe", ".dll", ".jar", ".bat", ".ps1", ".vbs")):
                    rep.add(2, "Recycle Bin", f"Executable/script deleted this session ({ft_when(dt)}): {path}")
        except OSError:
            continue

def scan_activities_cache(rep):
    log("Activities Cache (Timeline database)...")
    for db in glob.glob(os.path.join(os.environ.get("LOCALAPPDATA", ""), "ConnectedDevicesPlatform", "*", "ActivitiesCache.db")):
        tmpd = tempfile.mkdtemp(prefix="sst_")
        try:
            for ext in ("", "-wal", "-shm"):
                if os.path.exists(db + ext):
                    shutil.copy2(db + ext, os.path.join(tmpd, "a.db" + ext))
            con = sqlite3.connect(os.path.join(tmpd, "a.db"))
            rows = con.execute("SELECT AppId, StartTime FROM Activity").fetchall()
            con.close()
            for appid, st in rows:
                for label, sev in match_sigs(str(appid)):
                    rep.add(sev, "ActivitiesCache", f"{label}: {str(appid)[:200]}")
        except Exception:
            rep.info.append("ActivitiesCache.db present but could not be read (activity history may be off).")
        finally:
            shutil.rmtree(tmpd, ignore_errors=True)

MACRO_PATHS = [r"%LOCALAPPDATA%\Logitech\Logitech Gaming Software\*", r"%LOCALAPPDATA%\LGHUB\settings.db",
               r"C:\ProgramData\Razer\Synapse3\Accounts\*", r"%LOCALAPPDATA%\Razer\Synapse3\Log\*", r"%PROGRAMDATA%\Razer\*.xml",
               r"%LOCALAPPDATA%\steelseries-engine-3-client\Local Storage\leveldb\*", r"%APPDATA%\ROCCAT\SWARM\macro\*",
               r"%USERPROFILE%\Documents\M*Gaming Mouse\MacroDB\*", r"%APPDATA%\BY-COMBO2\*", r"%LOCALAPPDATA%\CoolerMaster\*",
               r"%APPDATA%\CoolerMaster\*", r"%PROGRAMDATA%\CoolerMaster\*", r"C:\Program Files (x86)\Bloody7\Bloody7\Data\Mouse\English\ScriptsMacros\GunLib\*",
               r"%LOCALAPPDATA%\VirtualStore\Program Files (x86)\KROM KOLT\Config\sequence.dat", r"C:\Blackweb Gaming AP\config\*",
               r"C:\Program Files\AYAX GamingMouse\record.ini", r"%USERPROFILE%\Documents\ASUS\ROG\ROG Armoury\common\Macro\*",
               r"%APPDATA%\Corsair\CUE\Config.cuecfg", r"%LOCALAPPDATA%\Corsair\CUE\Config.cuecfg"]

def scan_macro_configs(rep):
    log("Mouse / macro software configs and debounce...")
    now = time.time()
    seen = 0
    for pat in MACRO_PATHS:
        for f in glob.glob(os.path.expandvars(pat))[:40]:
            if not os.path.isfile(f):
                continue
            try:
                recent = now - os.path.getmtime(f) < 30 * 86400
                txt = open(f, "rb").read(2_000_000).decode("utf-8", "ignore").lower()
            except OSError:
                continue
            seen += 1
            if recent and re.search(r"macro|autoclick|auto_click|turbo|repeat", txt):
                rep.add(1, "Macro software", f"Recent config with macro keywords: {f}")
            m = re.search(r"(debounce|db_time|click_latency)[^0-9]{0,15}(\d{1,3})", txt)
            if m and int(m.group(2)) <= 4:
                rep.add(1, "Macro software", f"Very low debounce value ({m.group(2)}) in {f}")
    rep.info.append(f"Mouse-software config files examined: {seen}")

def scan_usb(rep):
    log("USB history (setupapi.dev.log)...")
    p = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "INF", "setupapi.dev.log")
    try:
        with open(p, "rb") as f:
            f.seek(0, 2)
            sz = f.tell()
            f.seek(max(0, sz - 4_000_000))
            txt = f.read().decode("utf-8", "ignore")
    except OSError:
        return
    today = datetime.date.today()
    recent = []
    for m in re.finditer(r"\[Device Install[^\]]*?(USBSTOR\\[^\]\s]+)[^\]]*\][\s\S]{0,200}?Section start (\d{4})/(\d{2})/(\d{2}) (\d{2}:\d{2}:\d{2})", txt):
        try:
            d = datetime.date(int(m.group(2)), int(m.group(3)), int(m.group(4)))
        except ValueError:
            continue
        if (today - d).days <= 1:
            recent.append(f"{m.group(1)} at {d} {m.group(5)}")
    for r in recent[:5]:
        rep.add(1, "USB", f"USB storage device connected in the last day: {r}")

def scan_vm_extra(rep):
    log("Virtual machine registry indicators...")
    for key, name in ((r"HKLM:\SOFTWARE\VMware, Inc.\VMware Tools", "VMware Tools"), (r"HKLM:\SOFTWARE\Oracle\VirtualBox Guest Additions", "VirtualBox Guest Additions")):
        if ps("Test-Path -LiteralPath '%s'" % key).strip().lower() == "true":
            rep.add(2, "Virtual machine", f"{name} installed in this Windows (guest VM)")

def _parse_usn_ts(s):
    s = (s or "").strip().strip('"')
    for fmt in ("%Y-%m-%d %H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%d.%m.%Y %H:%M:%S"):
        try:
            return datetime.datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    return None

def recent_cut(inst, hours=6):
    """Start of the 'around the screenshare' window: when the game started, but never more than `hours` ago."""
    return max(inst[0] or 0, time.time() - hours * 3600)

def scan_usn(rep, inst, window_only=False, budget=60):
    """Journal review like the staff guide's Echo Journal Viewer: deleted / renamed / overwritten .jar files, Prefetch
    deletions and attribute changes, JnativeHook libraries. With window_only, only events since the game started
    (max 6 h back) count, i.e. things done around the screenshare."""
    log("USN journal (deleted/renamed .jar files, Prefetch tampering)...")
    if not is_admin():
        rep.info.append("USN journal check skipped (needs administrator).")
        return
    cut = recent_cut(inst) if window_only else 0
    try:
        proc = subprocess.Popen(["fsutil", "usn", "readjournal", "C:", "csv"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", **hidden_kwargs())
    except Exception:
        return
    deadline = time.time() + budget
    hdr_seen = False
    i_name = i_reason = i_time = None
    pf_del, pf_basic, jar_ev, unparsed, rows = [], [], {}, 0, 0
    for line in proc.stdout:
        if time.time() > deadline:
            proc.kill()
            rep.info.append("USN scan stopped at its time budget (journal is large).")
            break
        if not hdr_seen:                       # fsutil prints several info lines before the CSV header
            if line.startswith("Usn,"):
                hdr = [h.strip().strip('"').lower() for h in next(csv.reader([line]))]
                try:
                    i_name = hdr.index("file name"); i_reason = hdr.index("reason"); i_time = hdr.index("time stamp")
                except ValueError:
                    proc.kill()
                    return
                hdr_seen = True
            continue
        rows += 1
        low = line.lower()
        if not any(k in low for k in (".pf", ".exe", ".dll", ".jar", "jnativehook")):
            continue
        try:
            row = next(csv.reader([line]))
            name, reason, ts_s = row[i_name], row[i_reason].lower(), row[i_time]
        except Exception:
            continue
        ts = _parse_usn_ts(ts_s)
        if window_only:
            if ts is None:
                unparsed += 1
                continue
            if ts < cut:
                continue
        nl = name.lower()
        kind = ("deleted" if "file delete" in reason else "renamed" if "rename" in reason
                else "overwritten" if "data overwrite" in reason else None)
        if nl.endswith(".pf"):
            if "file delete" in reason:
                pf_del.append(f"{name} {ts_s}")
            if "basic info change" in reason:
                pf_basic.append(f"{name} {ts_s}")
        if "jnativehook" in nl and ("file create" in reason or "file delete" in reason):
            rep.add(3, "USN journal", f"JnativeHook library {('deleted' if 'delete' in reason else 'created')} ({ts_s}): {name}")
        # deleted/renamed .jar files are the guide's main journal signal; plain overwrites are everyday build/launcher churn,
        # so they only count when the name itself is suspicious (random-looking or a known client name)
        if kind and nl.endswith(".jar") and ".tmp" not in nl and name not in jar_ev:
            if kind != "overwritten" or looks_random(os.path.splitext(nl)[0]) or match_sigs(name):
                jar_ev[name] = (kind, ts_s)
                rep.tl(ts, "USN", f".jar {kind}: {name}")
        if kind in ("deleted", "renamed"):
            for label, sev in match_sigs(name):
                rep.add(sev, "USN journal", f"{label}: {name} {kind} ({ts_s})")
    if len(pf_del) >= 3:
        rep.add(3, "USN journal", f"{len(pf_del)} Prefetch (.pf) files deleted, e.g. {pf_del[-1]}")
    if pf_basic:
        rep.add(3, "USN journal", f"Attribute/timestamp change on Prefetch file(s) (read-only bypass or timestomp): {pf_basic[-1]}")
    if jar_ev:
        names = list(jar_ev)
        scope = "since the game started (max 6 h)" if window_only else "in the journal"
        rep.add(2, "USN journal", f"{len(names)} .jar file(s) deleted or renamed {scope}: " +
                ", ".join(f"{n} ({jar_ev[n][0]} {jar_ev[n][1]})" for n in names[:8]) + (" ..." if len(names) > 8 else ""))
        rnd = [n for n in names if looks_random(os.path.splitext(n)[0])]
        if rnd:
            rep.add(3, "USN journal", "Random-named .jar deleted/renamed (staff guide: most likely a cheat): " + ", ".join(rnd[:6]))
    if unparsed:
        rep.info.append(f"USN: {unparsed} events had timestamps in an unrecognised format and were skipped in the recent-window check.")
    rep.info.append(f"USN journal rows examined: {rows}")

# --- process memory strings (System Informer 'Memory > Strings' workflow, automated) ---
class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p), ("AllocationProtect", wintypes.DWORD),
                ("PartitionId", wintypes.WORD), ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]

# ordinary words that appear in memory for unrelated reasons (month names, item text...) are not searched
MEM_NOISY = {"augustus", "tenacity", "exhibition", "zeroday", "entropy", "inertia"}
MEM_CLIENT_PATTERNS = sorted(({f for f, _, _ in STRONG_SIGS} | {f for f, _ in JAR_CLIENT_STRINGS}) - MEM_NOISY)
MEM_FEATURE_PATTERNS = sorted({f for f, s in JAR_FEATURES if s >= 3 and len(f) >= 7})

def _trie_regex(words):
    """Compile many literal words into one prefix-tree regex: far faster than N separate searches."""
    trie = {}
    for w in words:
        t = trie
        for c in w:
            t = t.setdefault(c, {})
        t[-1] = True
    def build(t):
        branches = [re.escape(bytes([c])) + build(t[c]) for c in sorted(k for k in t if k != -1)]
        if not branches:
            return b""
        body = b"(?:" + b"|".join(branches) + b")"           # always grouped, so the "?" below covers the whole continuation
        return body + b"?" if -1 in t else body
    return build(trie)

def make_matcher(patterns, utf16, mode="trie"):
    """Returns f(lowercase_bytes) -> iterable of (offset, matched_bytes, count)."""
    words = [p.lower().encode() for p in patterns]
    if utf16:
        words += [p.lower().encode("utf-16le") for p in patterns]
    if mode == "trie":
        rx = re.compile(_trie_regex(words))
        def f(low):
            for n, mo in enumerate(rx.finditer(low)):
                if n >= 4000:
                    break
                yield mo.start(), mo.group(0), 1
        return f
    def g(low):
        for w in words:
            i = low.find(w)
            if i >= 0:
                yield i, w, low.count(w)
    return g

def mem_scan(pid, patterns, budget, ctx=(90, 130), utf16=True, mode="trie", detect_pe=False, include_image=False, jar_names=False):
    """Read-only scan of a process's committed private/mapped (and optionally image) memory for ASCII and UTF-16 strings.
    jar_names: also collect random-looking '<name>.jar' strings (staff guide's DcomLaunch check for Doomsday)."""
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.ReadProcessMemory.restype = wintypes.BOOL
    h = k32.OpenProcess(0x0410, False, pid)  # QUERY_INFORMATION | VM_READ
    if not h:
        return None
    matcher = make_matcher(patterns, utf16, mode)   # data is lowercased once per chunk, patterns are lowercase
    jar_rx = ((re.compile(rb"(?<![a-z0-9._\-])[a-z0-9]{8,16}\.jar"),
               re.compile(rb"(?<![a-z0-9._\-]\x00)(?:[a-z0-9]\x00){8,16}\.\x00j\x00a\x00r\x00")) if jar_names else None)
    mbi = MBI(); addr = 0; scanned = 0; hits = {}; timed_out = False
    deadline = time.time() + budget
    CH = 4 * 1024 * 1024
    try:
        while addr < 0x7FFFFFFF0000:
            if time.time() > deadline:
                timed_out = True
                break
            if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                break
            base, size = mbi.BaseAddress or 0, mbi.RegionSize
            # manually-mapped / reflectively-loaded DLL: a PE image sitting in PRIVATE memory that no loaded module backs.
            # This is how injection clients hide from the module list.
            if detect_pe and mbi.State == 0x1000 and mbi.Type == 0x20000 and mbi.Protect and not (mbi.Protect & 0x101):
                hb = ctypes.create_string_buffer(0x400)
                hgot = ctypes.c_size_t()
                if k32.ReadProcessMemory(h, ctypes.c_void_p(base), hb, 0x400, ctypes.byref(hgot)) and hgot.value >= 0x80 and hb.raw[:2] == b"MZ":
                    elf = int.from_bytes(hb.raw[0x3C:0x40], "little")
                    if 0x40 <= elf <= 0x3C0 and hb.raw[elf:elf + 4] == b"PE\x00\x00":
                        ent = hits.setdefault("\x00pe", [0, []])
                        ent[0] += 1
                        if len(ent[1]) < 5:
                            ent[1].append(f"0x{base:x} size {size // 1024} KB protect 0x{mbi.Protect:x}")
            if mbi.State == 0x1000 and mbi.Protect and not (mbi.Protect & 0x101) and (include_image or mbi.Type != 0x1000000):
                off = 0
                while off < size and time.time() < deadline:
                    ln = min(CH + 256, size - off)
                    buf = ctypes.create_string_buffer(ln)
                    got = ctypes.c_size_t()
                    if k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, ln, ctypes.byref(got)) and got.value:
                        data = buf.raw[:got.value]
                        scanned += got.value
                        low = data.lower()
                        if jar_rx is not None:
                            ent = hits.setdefault("\x00rj", [0, []])
                            for rx_, enc in ((jar_rx[0], "latin-1"), (jar_rx[1], "utf-16le")):
                                for mo in rx_.finditer(low):
                                    nm = mo.group(0).decode(enc, "ignore")
                                    if nm not in ent[1] and len(ent[1]) < 40:
                                        ent[1].append(nm)
                                        ent[0] += 1
                        for i, pat, cnt in matcher(low):
                            is16 = b"\x00" in pat
                            key = pat.decode("utf-16le" if is16 else "latin-1", "ignore")
                            ent = hits.setdefault(key, [0, []])
                            ent[0] += cnt
                            if len(ent[1]) < 2:
                                s = max(0, i - ctx[0])
                                if is16 and (i - s) % 2:
                                    s += 1
                                seg = data[s:i + len(pat) + ctx[1]]
                                txt = seg.decode("utf-16le" if is16 else "latin-1", "ignore")
                                ent[1].append(re.sub(r"[^\x20-\x7e]+", " ", txt).strip()[:ctx[0] + ctx[1] + 80])
                    off += CH
            nxt = base + size
            if nxt <= addr:
                break
            addr = nxt
    finally:
        k32.CloseHandle(h)
    return hits, scanned, timed_out

def _mem_job(a):
    pid, pats, budget, pe, image, jar = a
    try:
        return mem_scan(pid, pats, budget, detect_pe=pe, include_image=image, jar_names=jar)
    except Exception:
        return None

MEM_GUIDE_PATTERNS = sorted(GUIDE_MAP)

def memory_start(rep, java, mc_only=False, dcom=False):
    """Start the memory scans in parallel worker processes and return immediately; call memory_finish() later."""
    log("Process memory strings: starting parallel scans of javaw, explorer, csrss and the DPS/PcaSvc/Schedule hosts...")
    if not is_admin():
        rep.info.append("Memory scan limited: not administrator (service processes skipped).")
    targets = [(int(p["ProcessId"]), "javaw.exe (Minecraft)", 90, True) for p in java]
    if dcom:   # staff guide's Doomsday tip: the DcomLaunch service's memory holds the names of recently launched jars
        for s in ps_json(r"""Get-CimInstance Win32_Service -Filter "Name='DcomLaunch'" | Select-Object Name,ProcessId | ConvertTo-Json -Compress""", 30):
            if s.get("ProcessId"):
                targets.append((int(s["ProcessId"]), "svchost.exe hosting DcomLaunch", 20, False))
    if not mc_only:
        seen = set()
        for s in ps_json(r"""Get-CimInstance Win32_Service | Where-Object {$_.Name -in 'DPS','PcaSvc','Schedule','SysMain'} | Select-Object Name,ProcessId | ConvertTo-Json -Compress""", 60):
            pid = s.get("ProcessId")
            if pid and pid not in seen:
                seen.add(pid)
                targets.append((int(pid), f"svchost.exe hosting {s.get('Name')}", 15, False))
        for pr in ps_json("Get-Process -Name explorer,csrss -ErrorAction SilentlyContinue | Select-Object Id,ProcessName | ConvertTo-Json -Compress", 30):
            targets.append((int(pr["Id"]), pr["ProcessName"] + ".exe", 20, False))
    jobs = []
    for pid, plabel, budget, is_mc in targets:
        dc = "DcomLaunch" in plabel
        pats = (MEM_CLIENT_PATTERNS + MEM_GUIDE_PATTERNS + MEM_FEATURE_PATTERNS) if is_mc else (["zzz_no_match_zzz"] if dc else MEM_CLIENT_PATTERNS)
        jobs.append((pid, pats, budget, is_mc, is_mc, dc))      # (pid, patterns, budget, detect injected PE, include image regions, collect jar names)
    try:
        ex = concurrent.futures.ProcessPoolExecutor(max_workers=max(1, min(len(jobs), (os.cpu_count() or 4), 8)))
        futs = [ex.submit(_mem_job, j) for j in jobs]
    except Exception:
        ex, futs = None, [None] * len(jobs)   # no worker processes available: scan sequentially in memory_finish
    return ex, futs, targets, jobs

def _code_context(snip, key):
    """True when the string sits in something code-like (class/package path, file path) rather than free text
    such as a player name in the server's tab list or chat."""
    s, k = (snip or "").lower(), re.escape(key.lower())
    return bool(re.search(r"[a-z0-9_$\-]+[./\\][a-z0-9_$\-]*" + k, s) or re.search(k + r"[./\\$]", s) or re.search(k + r"[a-z0-9_\-]*\.(?:jar|exe|dll|class|json)", s))

def _path_context(snip, key):
    """For system processes: only a real file path / file name counts (domains and free text do not)."""
    s, k = (snip or "").lower(), re.escape(key.lower())
    return bool(re.search(r"[a-z]:\\[^\s]*" + k, s) or re.search(k + r"[^\\/\s]*\.(?:exe|dll|jar|lnk|zip|rar|7z|bat|ps1)\b", s))

def memory_finish(rep, started):
    ex, futs, targets, jobs = started
    seen_other = set()
    for (pid, label, budget, is_mc), fut, job in zip(targets, futs, jobs):
        try:
            res = fut.result(timeout=budget + 90) if fut is not None else _mem_job(job)
        except Exception:
            res = None
        if res is None:
            rep.info.append(f"Memory of {label} (PID {pid}) could not be opened (protected process or no administrator rights).")
            continue
        hits, scanned, timed_out = res
        rep.info.append(f"Memory scan {label} PID {pid}: {scanned // (1024 * 1024)} MB read" + (" (stopped at time budget)" if timed_out else ""))
        features = [k for k in hits if k in MEM_FEATURE_PATTERNS]
        pe = hits.pop("\x00pe", None)
        if pe and is_mc:
            rep.add(3, "Injection", f"{pe[0]} manually-mapped PE image(s) in the private memory of {label} PID {pid} "
                                     f"(no loaded module backs them: reflective/manual-map DLL injection): {'; '.join(pe[1])}")
        rj = hits.pop("\x00rj", None)
        if rj and rj[1]:
            rnd = [n for n in rj[1] if looks_random(os.path.splitext(n)[0])]
            if rnd:
                rep.add(2, "Memory", f"Random-named .jar(s) in the memory of {label} (staff guide's Doomsday check, e.g. b89gpb7d3go.jar): "
                                     + ", ".join(rnd[:8]) + " (a lead: confirm the file/time)")
        weak = []
        for key in [k for k in hits if k in GUIDE_MAP]:        # signature strings from the staff guide
            sig_label, tier = GUIDE_MAP[key]
            count, snips = hits.pop(key)
            if not is_mc:
                continue
            snip = snips[0] if snips else ""
            ok = _inherently_code(key) or _code_context(snip, key)
            if tier == "A":
                rep.add(3 if ok else 1, "Memory", f"{sig_label} signature '{key}' x{count} in {label} [staff-guide memory string]"
                        + ("" if ok else " [no code context: could be text or a player name]") + f": ...{snip}...")
            elif ok:
                weak.append((sig_label, key, count, snip))
        if weak:                                                # generic signatures count more together than alone
            n = len({k for _, k, _, _ in weak})
            wsev = 3 if (n >= 3 or len(features) >= 2) else 2 if n >= 2 else 1
            for sig_label, key, count, snip in weak:
                rep.add(wsev, "Memory", f"Weak signature '{key}' ({sig_label}) x{count} in {label}"
                        + (" [alone it is weak: also found in legitimate libraries]" if wsev == 1 else f" [{n} weak signatures together]") + f": ...{snip}...")
        for key, (count, snips) in hits.items():
            if key in MEM_FEATURE_PATTERNS:
                continue
            if not is_mc:
                if key in seen_other:       # same string seen in several system processes: report once
                    continue
                seen_other.add(key)
            snip = snips[0] if snips else ""
            code = _code_context(snip, key) if is_mc else _path_context(snip, key)
            note = "" if code else " [no code/file-path context: could be a player name, domain or chat text]"
            if is_mc:
                # a name in free text is usually a player/chat name (low). In code, a rare name like Doomsday is high;
                # a common one needs corroboration (many hits or cheat-module names) because anti-detection mods such as
                # OpSec legitimately mention client class names in their own code.
                if not code:
                    sev = 1
                elif key in {f for f, _ in JAR_CLIENT_STRINGS} or count >= 5 or len(features) >= 2:
                    sev = 3
                else:
                    sev = 2
                    note = " [referenced in code but not corroborated: could be an anti-detection mod's blocklist]"
            else:
                sev = 2 if code else 1
            rep.add(sev, "Memory", f"'{key}' x{count} in {label}{note}: ...{snip}...")
        if is_mc and len(features) >= 3:
            rep.add(3, "Memory", f"{label} holds {len(features)} cheat module names in memory: {', '.join(sorted(features))}")
    if ex is not None:
        ex.shutdown(wait=False, cancel_futures=True)

def sha1_file(path):
    h = hashlib.sha1()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()

def http_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "SSTool/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))

def scan_mods_deep(rep, java, online=False):
    """Mod analysis: nested jars (META-INF/jars), download origin (Zone.Identifier) and, only with --verify-online,
    Modrinth hash verification (sends each mod's SHA-1 to api.modrinth.com)."""
    log("Mod analysis (nested jars, download origin" + (", Modrinth hash verification" if online else "") + ")...")
    for d in minecraft_dirs(java):
        mods = os.path.join(d, "mods")
        if not os.path.isdir(mods):
            continue
        for fn in os.listdir(mods):
            if not fn.lower().endswith(".jar"):
                continue
            full = os.path.join(mods, fn)
            verified = False
            if online:
                try:
                    v = http_json("https://api.modrinth.com/v2/version_file/" + sha1_file(full))
                    verified = bool(v.get("project_id"))
                except Exception:
                    verified = False
            if not verified:
                try:
                    with open(full + ":Zone.Identifier", "r", errors="ignore") as z:
                        m = re.search(r"HostUrl=(.+)", z.read())
                        if m and online:
                            rep.info.append(f"Unverified mod {fn} downloaded from {m.group(1).strip()[:120]}")
                except OSError:
                    pass
                if online:
                    rep.info.append(f"Mod not found on Modrinth: {fn}")
            # jar-in-jar: scan nested jars once, with the same analysis
            try:
                with zipfile.ZipFile(full) as z:
                    for n in z.namelist():
                        if n.lower().startswith("meta-inf/jars/") and n.lower().endswith(".jar"):
                            tmpd = tempfile.mkdtemp(prefix="sst_")
                            try:
                                inner = os.path.join(tmpd, os.path.basename(n))
                                with open(inner, "wb") as o:
                                    o.write(z.read(n))
                                before = len(rep.findings)
                                analyze_jar(inner, rep, True)
                                for f in rep.findings[before:]:
                                    f["msg"] = f["msg"].replace(inner, f"{full} -> {n}")
                            finally:
                                shutil.rmtree(tmpd, ignore_errors=True)
            except Exception:
                continue

def scan_alts(rep, needle):
    """Alt-account search: a banned username/UUID, searched ONLY in Minecraft/launcher folders and logs
    (not the whole disk)."""
    log("Alt-account search in Minecraft and launcher folders...")
    roaming, home = os.environ.get("APPDATA", ""), os.path.expanduser("~")
    roots = [os.path.join(roaming, d) for d in (".minecraft", ".lunarclient", ".feather", "PrismLauncher", "MultiMC", "ATLauncher", "Badlion Client", "badlion", ".tlauncher")]
    roots += [os.path.join(home, "curseforge"), os.path.join(home, "AppData", "Local", "Packages")]
    low = needle.lower()
    hits = 0
    for root in [r for r in roots if os.path.isdir(r)]:
        for dp, dns, fns in os.walk(root):
            if dp.count("\\") - root.count("\\") > 5:
                dns[:] = []
            for fn in fns:
                if not fn.lower().endswith((".log", ".txt", ".json", ".properties")):
                    continue
                full = os.path.join(dp, fn)
                try:
                    if os.path.getsize(full) > 25_000_000:
                        continue
                    if low in open(full, "rb").read().decode("utf-8", "ignore").lower():
                        rep.add(2, "Alt account", f"'{needle}' found in {full}")
                        hits += 1
                except OSError:
                    continue
                if hits >= 30:
                    return

def build_text(rep, scan_id):
    verdict, _ = rep.verdict()
    lines = [f"SS TOOL REPORT  {scan_id}", f"Time (UTC): {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M:%S}",
             f"Host: {socket.gethostname()}  User: {os.environ.get('USERNAME','?')}  OS: {platform.platform()}",
             f"Admin: {is_admin()}", f"Verdict: {verdict}  (score {rep.score()})", ""]
    for sev, title in ((3, "HIGH"), (2, "MEDIUM"), (1, "LOW")):
        items = [f for f in rep.findings if f["sev"] == sev]
        if items:
            lines.append(f"== {title} ({len(items)}) ==")
            lines += [f"[{f['cat']}] {f['msg']}" for f in items]
            lines.append("")
    if rep.timeline:
        lines.append(f"== MASTER TIMELINE ({len(rep.timeline)} events, local time) ==")
        for ts, src, msg in sorted(rep.timeline)[-400:]:
            lines.append(f"{datetime.datetime.fromtimestamp(ts):%Y-%m-%d %H:%M:%S}  [{src}] {msg}")
        lines.append("")
    for title, body in rep.sections:
        lines.append(f"== {title} ==")
        lines += body
        lines.append("")
    if rep.info:
        lines.append("== NOTES ==")
        lines += rep.info
    return "\n".join(lines)

def fit_report(text):
    """Keep the report under 20 MB both as a file (UTF-8) and as clipboard text (UTF-16)."""
    note = "\n\n[TRUNCATED: the report exceeded the 20 MB limit]\n"
    if len(text) > MAX_REPORT_CHARS:
        text = text[:MAX_REPORT_CHARS - len(note)] + note
    raw = text.encode("utf-8", "replace")
    if len(raw) > MAX_REPORT_BYTES:
        text = raw[:MAX_REPORT_BYTES - len(note) - 8].decode("utf-8", "ignore") + note
    return text

def set_clipboard(text):
    """Put text on the Windows clipboard (CF_UNICODETEXT). Returns True on success."""
    u, k = ctypes.windll.user32, ctypes.windll.kernel32
    u.OpenClipboard.argtypes = [ctypes.c_void_p]; u.OpenClipboard.restype = wintypes.BOOL
    u.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]; u.SetClipboardData.restype = ctypes.c_void_p
    u.EmptyClipboard.restype = wintypes.BOOL; u.CloseClipboard.restype = wintypes.BOOL
    k.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]; k.GlobalAlloc.restype = ctypes.c_void_p
    k.GlobalLock.argtypes = [ctypes.c_void_p]; k.GlobalLock.restype = ctypes.c_void_p
    k.GlobalUnlock.argtypes = [ctypes.c_void_p]; k.GlobalFree.argtypes = [ctypes.c_void_p]
    data = (text + "\0").encode("utf-16le")
    for _ in range(40):                                     # another program may hold the clipboard for a moment
        if u.OpenClipboard(None):
            break
        time.sleep(0.1)
    else:
        return False
    try:
        u.EmptyClipboard()
        h = k.GlobalAlloc(0x0002, len(data))                # GMEM_MOVEABLE
        if not h:
            return False
        p = k.GlobalLock(h)
        if not p:
            k.GlobalFree(h)
            return False
        ctypes.memmove(p, data, len(data))
        k.GlobalUnlock(h)
        if not u.SetClipboardData(13, h):                   # CF_UNICODETEXT
            k.GlobalFree(h)
            return False
        return True
    finally:
        u.CloseClipboard()

# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------
CONSENT_MC = """
==================== SS TOOL ====================
This is a Minecraft screenshare scan requested by server staff.
It checks ONLY the currently running Minecraft process: its JVM flags,
loaded DLLs, the jars/mods it uses and its window title. Nothing else on
your PC (other programs, downloads, history, browser data) is scanned.
It only READS information; it does not change or delete anything.
The report is copied to your clipboard when the scan ends: paste it to
staff, and you can read exactly what was collected. Nothing is sent over the
internet by this program.
=================================================
"""

CONSENT_RUNNING = """
==================== SS TOOL ====================
This is a Minecraft screenshare scan requested by server staff.
It checks ONLY what is running right now. Having cheat files on your PC
is not what is being checked; running them is. It looks at:
 - your running Minecraft process(es): JVM flags, loaded DLLs, injected
   code in its memory, the jars/mods of the instance that is running, its
   window title, and a read-only scan of its memory for cheat client code
 - the names of other running programs (cheat clients, injectors,
   autoclickers, macro software, virtual machine tools)
 - signs of hiding a scan: cleared logs/Prefetch/USN journal, a stopped
   logging service, a hosts file that blocks screenshare sites, and .jar
   files deleted or renamed around the time of the scan
It only READS information; it does not change or delete anything, it does
not download or run other programs, and it does not read passwords,
browser data, or your personal files. Files, downloads and history that are
not part of what is running are NOT reported.
The report is copied to your clipboard when the scan ends: paste it to
staff, and you can read exactly what was collected. Nothing is sent over the
internet by this program.
=================================================
"""

CONSENT_FULL = """
==================== SS TOOL (FULL SCAN) ====================
This is a Minecraft screenshare scan requested by server staff.
It runs automatically (it will ask Windows for administrator rights) and checks:
 - the running Minecraft process: JVM flags, loaded DLLs, jars/mods, window
   title, and a read-only scan of its memory for cheat strings
 - memory strings of explorer.exe, csrss.exe and the services that log program
   execution (DPS, PcaSvc, Schedule, SysMain)
 - process names, the .minecraft folder, file NAMES and jars in Downloads,
   Desktop, Documents and Temp, disguised executables, hidden data streams
 - execution history: BAM, UserAssist, MuiCache, PCA, Prefetch, Open/Save
   history, Activities Cache, Recycle Bin item names, the NTFS USN journal
 - tampering: cleared logs/Prefetch/USN journal, stopped logging services,
   policies, scheduled tasks, COM/IFEO hijacks, PowerShell command history
 - virtual machine indicators, USB history, mouse/macro software settings
It only READS information; it does not change or delete anything, it does
not download or run other programs, and it does not read passwords, browser
data, or the contents of your personal documents. The report is copied to
your clipboard when the scan ends: paste it to staff, and you can read
exactly what was collected. Nothing is sent over the internet by this program.
Use --mc-only to limit the scan to the running Minecraft process.
=============================================================
"""

def cmd_scan(args):
    global STATUS
    if getattr(args, "headless", False) and args.status:
        STATUS = Status(args.status)
        try:
            _cmd_scan(args)
        except SystemExit as e:
            STATUS.update(state="error", error=str(e) or "The scan stopped.")
        except Exception as e:
            STATUS.update(state="error", error=f"{type(e).__name__}: {e}")
    else:
        _cmd_scan(args)

def _cmd_scan(args):
    headless = getattr(args, "headless", False)
    if platform.system() != "Windows":
        sys.exit("Windows only.")
    if not is_admin() and not args.no_admin and not args.elevated and not headless:
        # auto-elevate: relaunch this same command with a UAC prompt; the scan then runs in the elevated window
        frozen = getattr(sys, "frozen", False)
        params = " ".join(['"%s"' % a if " " in a else a for a in ([] if frozen else [os.path.abspath(__file__)]) + sys.argv[1:]])
        if "scan" not in sys.argv[1:]:
            params += " scan"
        params += " --elevated"
        log("Requesting administrator rights (needed for the full scan)...")
        if ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1) > 32:
            return
        log("Administrator rights were not granted; continuing with a limited scan.")
    if not headless:
        log(CONSENT_FULL if args.forensic else CONSENT_RUNNING)
        if input("Type YES to consent and continue: ").strip().upper() != "YES":
            sys.exit("Cancelled.")
    if not is_admin():
        log("Note: not running as administrator. Right-click -> Run as administrator for a deeper scan.")
    if STATUS is not None:
        STATUS.update(state="running", stage="Looking for the running Minecraft process...")
    scan_id = uuid.uuid4().hex[:8]
    rep = Report()
    java_all = scan_processes(rep)
    java = pick_deep(java_all, args.max_java)
    # memory scans run in separate worker processes while everything else is scanned
    # default = what is RUNNING right now (owning a cheat client is not a violation, running one is);
    # --forensic additionally reports files/history/tampering and scans system-process memory
    # memory: javaw always; the DcomLaunch service (staff guide's Doomsday tip) unless --mc-only; system processes only in --forensic
    mem = None if args.no_memory else memory_start(rep, java, args.mc_only or not args.forensic, dcom=not args.mc_only)
    inst = instance_window(java)
    # independent checks run concurrently; the slowest are listed first
    jobs = [(scan_java_all, (rep, java_all, java)), (scan_mc_files, (rep, java)), (scan_mc_windows, (rep, java)),
            (scan_mods_deep, (rep, java, args.verify_online)), (scan_storage_and_mods, (rep, java_all))]
    if not args.mc_only:
        # bypass detection from the staff guide + things deleted/renamed around the screenshare (time-limited unless --forensic)
        jobs += [(scan_all_processes, (rep,)), (scan_hosts, (rep,)), (scan_prefetch_integrity, (rep, inst)), (scan_services, (rep,)),
                 (scan_event_logs, (rep,)), (scan_usn, (rep, inst, not args.forensic, 90 if args.forensic else 40)),
                 (scan_recycle, (rep, inst, not args.forensic))]
    if args.alt:
        jobs.append((scan_alts, (rep, args.alt)))
    if args.forensic:
        jobs = [(scan_files, (rep,))] + jobs + [
            (scan_disguised_files, (rep,)), (scan_bam_detail, (rep, inst)), (scan_minecraft_folder, (rep, java)),
            (scan_artifacts, (rep,)), (scan_registry, (rep,)), (scan_policies, (rep,)),
            (scan_tasks, (rep,)), (scan_ps_history, (rep,)), (scan_temp_artifacts, (rep,)),
            (scan_activities_cache, (rep,)), (scan_macro_configs, (rep,)), (scan_usb, (rep,)), (scan_vm_extra, (rep,)),
            (scan_bypass, (rep,)), (scan_network_and_drivers, (rep,)), (scan_windows, (rep,))]
    timings = []
    if STATUS is not None:
        # progress units: each check = 1, each Minecraft memory scan = 3, other memory scans = 1
        STATUS.update(total=len(jobs) + (sum(3 if t[3] else 1 for t in mem[2]) if mem is not None else 0))
        if mem is not None:
            for f, t in zip(mem[1], mem[2]):
                if f is not None:
                    f.add_done_callback(lambda _f, w=(3 if t[3] else 1): STATUS.tick(w))
    def run_job(job):
        fn, a = job
        t0 = time.time()
        try:
            fn(*a)
        except Exception as e:
            rep.info.append(f"Check '{fn.__name__}' failed: {type(e).__name__}: {e}")
        timings.append((time.time() - t0, fn.__name__))
        if STATUS is not None:
            STATUS.tick(1)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(run_job, jobs))
    t_mem = time.time()
    if mem is not None:
        memory_finish(rep, mem)
    rep.info.append("Timing: " + ", ".join(f"{n} {t:.0f}s" for t, n in sorted(timings, reverse=True)[:6]) +
                    f"; waiting for memory scans {time.time() - t_mem:.0f}s; total {time.time() - _T0:.0f}s")
    text = fit_report(build_text(rep, scan_id))
    verdict, _ = rep.verdict()
    counts = {"high": sum(1 for f in rep.findings if f["sev"] == 3), "medium": sum(1 for f in rep.findings if f["sev"] == 2),
              "low": sum(1 for f in rep.findings if f["sev"] == 1)}
    local = ""
    if args.save or args.dry_run:                       # a file is written only when asked for
        local = os.path.join(BASE, f"ss_report_{scan_id}.txt")
        with open(local, "w", encoding="utf-8") as f:
            f.write(text)
    copied = False
    if args.dry_run:
        note = "Dry run: the clipboard was not touched."
        if not headless:
            log(text)
    else:
        copied = set_clipboard(text)
        if copied:
            note = f"Report copied to the clipboard ({len(text) // 1024} KB). Paste it to staff."
        else:
            local = local or os.path.join(BASE, f"ss_report_{scan_id}.txt")
            with open(local, "w", encoding="utf-8") as f:
                f.write(text)
            note = f"Could not use the clipboard. The report was saved to {local}: give that file to staff."
    log(f"\nVerdict: {verdict} ({len(rep.findings)} findings). {note}")
    if STATUS is not None:
        STATUS.update(state="done", pct=100, counts=counts, verdict=verdict, report=local, sent=note, copied=copied,
                      findings=len(rep.findings), stage="Scan complete")

# ----------------------------------------------------------------------------
# GUI (separate from the scan: it only starts the scan as a detached process and reads its status file)
# ----------------------------------------------------------------------------
def _pid_alive(pid):
    try:
        h = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))   # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = wintypes.DWORD()
        ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(h)
        return code.value == 259     # STILL_ACTIVE
    except Exception:
        return False

def read_status():
    try:
        with open(STATUS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None

def spawn_scan(extra=()):
    """Start the scan as its own hidden, detached process. It is NOT a child the GUI owns: closing the GUI does not stop it."""
    try:
        os.remove(STATUS_PATH)
    except OSError:
        pass
    frozen = getattr(sys, "frozen", False)
    exe = sys.executable
    if not frozen:                                   # source mode: use pythonw so no console window can exist at all
        pw = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.isfile(pw):
            exe = pw
    cmd = [exe] + ([] if frozen else [os.path.abspath(__file__)]) + \
          ["scan", "--headless", "--status", STATUS_PATH, "--no-admin"] + list(extra)
    DETACHED, NEWGROUP, BREAKAWAY = 0x00000008, 0x00000200, 0x01000000
    for flags in (DETACHED | NEWGROUP | BREAKAWAY, DETACHED | NEWGROUP):      # breakaway fails if the parent job forbids it
        try:
            return subprocess.Popen(cmd, creationflags=flags, close_fds=True, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=BASE)
        except OSError:
            continue
    raise OSError("could not start the scan process")

def run_gui(args=None):
    import tkinter as tk
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    admin = is_admin()
    if not admin and not (args is not None and (getattr(args, "no_admin", False) or getattr(args, "elevated", False))):
        frozen = getattr(sys, "frozen", False)
        params = " ".join(['"%s"' % a for a in ([] if frozen else [os.path.abspath(__file__)])] + ["gui", "--elevated"])
        if ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1) > 32:   # the elevated copy shows the dial
            return
        admin = False          # UAC was declined: continue with a limited scan
    app = SSApp(tk, admin)
    app.run()

BG, TRACK, TXT, DIM = "#0a0c12", "#1b2033", "#e8ecf8", "#6f7894"
ACC, ACC2, OK, WARN, BAD = "#7c5cff", "#00e5ff", "#2ee59d", "#ffb020", "#ff3b6b"

def _hexrgb(c):
    return tuple(int(c[i:i + 2], 16) for i in (1, 3, 5))

def _mix(a, b, t):
    t = max(0.0, min(1.0, t))
    return "#%02x%02x%02x" % tuple(int(x + (y - x) * t) for x, y in zip(_hexrgb(a), _hexrgb(b)))

class SSApp:
    """The whole window is one dial. It only reads the scan's status file; the scan itself is a separate process."""
    S = 380

    def __init__(self, tk, admin):
        self.tk = tk
        self.admin = admin
        self.root = r = tk.Tk()
        r.title("SS Tool")
        r.configure(bg=BG)
        r.geometry(f"{self.S}x{self.S}+{(r.winfo_screenwidth() - self.S) // 2}+{(r.winfo_screenheight() - self.S) // 2}")
        r.resizable(False, False)
        self.cv = tk.Canvas(r, width=self.S, height=self.S, bg=BG, highlightthickness=0)
        self.cv.pack()
        try:                                        # dark title bar on Windows 10/11
            r.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(r.winfo_id())
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(ctypes.c_int(1)), 4)
        except Exception:
            pass
        self.closed = False
        self.t0 = time.time()
        self.state = "scan"           # scan | done | error
        self.pct_shown = 0.0
        self.pct_target = 0
        self.shake = 0
        self.flash = 0
        self.msg = ""
        self.copied = False
        r.protocol("WM_DELETE_WINDOW", self.close)        # closing only closes the dial; the scan is a separate process
        st = read_status()
        if st and st.get("state") in ("starting", "running") and _pid_alive(st.get("pid", 0)) and time.time() - st.get("hb", 0) < 30:
            self.state = "scan"                                 # a scan is already running: re-attach
        else:
            self._start()                                       # no PIN: the scan starts as soon as the dial opens
        r.after(33, self._animate)
        r.after(250, self._poll)

    def close(self):
        self.closed = True
        try:
            self.root.destroy()
        except Exception:
            pass

    def _start(self):
        try:
            spawn_scan()
        except Exception:
            self.state = "error"
            self.msg = "COULD NOT START"
            return
        self.t0 = time.time()
        self.pct_shown = 0.0
        self.pct_target = 0
        self.state = "scan"

    def _poll(self):
        if self.closed:
            return
        if self.state == "scan":
            st = read_status()
            if st:
                state = st.get("state")
                self.pct_target = st.get("pct", 0)
                if state == "done":
                    self.copied = bool(st.get("copied"))
                    self.state = "done"
                elif state == "error":
                    self.state, self.msg = "error", "ERROR"
                elif state in ("starting", "running") and not _pid_alive(st.get("pid", 0)) and time.time() - st.get("hb", 0) > 8:
                    self.state, self.msg = "error", "STOPPED"
        self.root.after(250, self._poll)

    def _animate(self):
        if self.closed:
            return
        try:
            self._draw()
        except Exception:
            pass
        self.root.after(33, self._animate)

    def _draw(self):
        cv, S = self.cv, self.S
        cv.delete("all")
        t = time.time() - self.t0
        cx = cy = S // 2
        R = 132
        dx = (6 if self.shake % 2 else -6) if self.shake else 0
        if self.shake:
            self.shake -= 1
        cx += dx
        pulse = 0.5 + 0.5 * math.sin(t * 2.2)
        st = self.state
        main = {"scan": ACC, "done": OK, "error": BAD}[st]
        if self.flash:
            main = BAD
            self.flash -= 1
        cv.create_oval(cx - R + 28, cy - R + 28, cx + R - 28, cy + R - 28, fill=_mix(BG, main, 0.05 + 0.06 * pulse), outline="")
        cv.create_oval(cx - R, cy - R, cx + R, cy + R, outline=TRACK, width=14)
        if st == "scan":
            self.pct_shown += (self.pct_target - self.pct_shown) * 0.08              # ease toward the real progress
            ang = max(0.0, min(360.0, self.pct_shown * 3.6))
        elif st == "done":
            ang = 360.0
        elif st == "error":
            ang = 360.0
        else:
            ang = 0.0
        n = int(ang / 4)
        for i in range(n + 1):
            e = min(4.6, ang - i * 4)
            if e <= 0:
                break
            col = _mix(OK, ACC2, i / 90) if st == "done" else (BAD if st == "error" else _mix(ACC, ACC2, i / 90))
            cv.create_arc(cx - R, cy - R, cx + R, cy + R, start=90 - i * 4, extent=-e, style="arc", outline=col, width=14)
        if st == "scan":
            base = (t * 160) % 360             # comet sweeping the inner ring
            for k in range(10):
                cv.create_arc(cx - R + 24, cy - R + 24, cx + R - 24, cy + R - 24, start=90 - base - k * 5, extent=-6, style="arc",
                              outline=_mix(ACC2, BG, k / 10), width=4)
        if st == "scan":
            cv.create_text(cx, cy - 8, text=f"{int(self.pct_shown)}%", fill=TXT, font=("Segoe UI Semibold", 40))
            cv.create_text(cx, cy + 38, text="SCANNING", fill=_mix(DIM, ACC2, pulse), font=("Segoe UI Semibold", 10))
        elif st == "done":
            cv.create_line(cx - 30, cy - 4, cx - 8, cy + 20, cx + 34, cy - 24, fill=OK, width=11, capstyle="round", joinstyle="round")
            cv.create_text(cx, cy + 50, text="REPORT COPIED" if self.copied else "SEE STAFF", fill=OK if self.copied else WARN, font=("Segoe UI Semibold", 10))
        else:
            cv.create_line(cx - 24, cy - 24, cx + 24, cy + 24, fill=BAD, width=11, capstyle="round")
            cv.create_line(cx + 24, cy - 24, cx - 24, cy + 24, fill=BAD, width=11, capstyle="round")
            cv.create_text(cx, cy + 50, text=self.msg or "ERROR", fill=BAD, font=("Segoe UI Semibold", 10))

    def run(self):
        self.root.mainloop()

def main():
    ap = argparse.ArgumentParser(description="Minecraft SS tool")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("scan"); c.add_argument("--dry-run", action="store_true", help="print the report and save it to a file (clipboard untouched)")
    c.add_argument("--save", action="store_true", help="also save the report to a file next to the program")
    c.add_argument("--mc-only", action="store_true", help="only scan the running Minecraft process")
    c.add_argument("--forensic", action="store_true", help="also report files, history and tampering on disk (not just what is running)")
    c.add_argument("--no-memory", action="store_true", help="skip the process-memory string scan")
    c.add_argument("--max-java", type=int, default=3, help="deep-scan at most N Minecraft processes (default 3)")
    c.add_argument("--no-admin", action="store_true", help="do not request administrator rights")
    c.add_argument("--verify-online", action="store_true", help="look up each mod's SHA-1 on Modrinth (sends hashes to api.modrinth.com)")
    c.add_argument("--alt", metavar="NAME", help="search Minecraft/launcher folders for a banned username or UUID")
    c.add_argument("--headless", action="store_true", help=argparse.SUPPRESS)      # used by the GUI: no prompts, writes a status file
    c.add_argument("--status", help=argparse.SUPPRESS)
    c.add_argument("--elevated", action="store_true", help=argparse.SUPPRESS); c.set_defaults(fn=cmd_scan)
    g = sub.add_parser("gui", help="open the window (default when started without arguments)")
    g.add_argument("--no-admin", action="store_true"); g.add_argument("--elevated", action="store_true", help=argparse.SUPPRESS)
    g.set_defaults(fn=run_gui)
    frozen = getattr(sys, "frozen", False)
    if frozen and len(sys.argv) > 1 and "--headless" not in sys.argv:
        # the exe is a windowed app; when started from a terminal with arguments, reconnect to that terminal's console
        try:
            if ctypes.windll.kernel32.AttachConsole(-1):
                sys.stdout = sys.stderr = open("CONOUT$", "w", encoding="utf-8")
                sys.stdin = open("CONIN$", "r")
        except Exception:
            pass
    args = ap.parse_args()
    if not args.cmd:
        args = ap.parse_args(["gui"])
    if args.cmd == "scan" and getattr(args, "headless", False) and not getattr(sys, "frozen", False):
        try:                                                           # pool workers must not be console processes either
            pw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            if os.path.isfile(pw):
                import multiprocessing
                multiprocessing.set_executable(pw)
        except Exception:
            pass
    args.fn(args)
    if args.cmd == "scan" and not getattr(args, "headless", False) and (frozen or getattr(args, "elevated", False)):
        try:
            input("\nPress Enter to close...")
        except Exception:
            pass

if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()   # needed so the memory-scan worker processes work in a PyInstaller .exe
    main()
