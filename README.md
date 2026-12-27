# BPCrashHandler

A Blueprint crash-stack tracer for shipping Unreal Engine 4 games. Drop two files next to each
other, run the exe, and play. When the game crashes you get a text file naming the Blueprint
function, the bytecode offset, the node it was about to execute, and the locals and arguments of
each frame, along with the native C++ context of the fault itself.

There is no CLI, no overlay, no per-game rebuild and no generated SDK.

## Use

Two files ship, and one of them is a text file with one required setting in it. The DLL travels inside
the exe as a resource and both binaries link the CRT statically, so there is no redist to install
and nothing else to copy.

```
bpcrash.exe
bpcrash.cfg     ->  process = FSD-Win64-Shipping.exe
```

### Windows, from scratch

1. Get `bpcrash.exe` and `bpcrash.cfg` -- either build them (see [Build](#build)) or take them from
   a release -- and put both in the same folder. They don't need to sit next to the game; the loader
   finds the game by process name, not by folder.
2. Open `bpcrash.cfg` in a text editor and set `process` to the game's exe name, e.g.
   `process = FSD-Win64-Shipping.exe`. Task Manager's Details tab shows the exact name if you're not
   sure.
3. Run `bpcrash.exe`. It stages its embedded DLL beside itself as `bpcrash_live.dll`, prints a
   "watching for ..." line, and then waits.
4. Launch the game (or if it's already running, nothing extra -- the next launch is what gets
   caught, since the loader only started watching just now). The console prints `Found pid ...,
   injecting ...` followed by `Injected.` A few seconds after that, `bpcrash_status.txt` appears next
   to the exe and fills in as startup proceeds; see the phases below for what a healthy run looks
   like.
5. Play. If the game crashes, a `bpcrash_<date>_<time>_<pid>_<seq>_t<tid>.txt` report lands in the
   same folder as the DLL.
6. Restarting the game re-injects automatically -- the loader keeps watching, so you don't need to
   restart it too. Each process gets one attempt, whether it succeeded or failed. Leave the window
   open for as long as you're playing, and close it or hit Ctrl+C when you're done.

The injected file is a separate copy (`bpcrash_live.dll`) on purpose. LoadLibrary holds it locked
for as long as the game runs, so injecting the build output directly would make the next compile
fail until you close the game.

If injection fails with `OpenProcess failed`, try running `bpcrash.exe` as administrator -- some
anti-cheat or overlay software raises the target process's protection level.

### Linux (Steam Play / Proton), from scratch

`bpcrash.exe` runs fine under Wine, but it shouldn't be left *watching* under Wine: the Windows
loader is designed to stay attached to the target forever, and while it's attached, wineserver --
and with it Steam's own "is this game still running" tracking -- never lets go, even long after the
game and its crash dialog have closed. `bpcrash-watch` (`linux/`) is the fix: a native Linux binary
that polls `/proc` (touching Wine not at all) and only invokes `wine bpcrash.exe --once` for the
moment injection actually takes, letting it disconnect immediately after.

1. Get `bpcrash.exe`, `bpcrash.dll` and `bpcrash-watch` -- either build all three (see
   [Build](#build)) or take them from a release.
2. Set `process` in `bpcrash.cfg` (next to `bpcrash.exe`) to the game's `.exe` name, same as on
   Windows -- e.g. `process = FSD-Win64-Shipping.exe`. This is the Windows exe name even though
   you're on Linux; that's what shows up in the Proton process's own command line.
3. Find the game's Proton prefix and `wine` binary:
   - The prefix is `~/.local/share/Steam/steamapps/compatdata/<appid>/pfx` (or the equivalent path
     under a different Steam library). The appid is in the game's Steam store URL.
   - The `wine` binary is the one *that specific Proton build* ships, not your system Wine --
     `<Proton install>/dist/bin/wine64` (older Proton) or `<Proton install>/files/bin/wine64`
     (newer). Proton installs live under `~/.local/share/Steam/steamapps/common/Proton <version>/`.
4. Run the watcher, with `WINEPREFIX` set to that prefix:
   ```bash
   WINEPREFIX=~/.local/share/Steam/steamapps/compatdata/<appid>/pfx \
     ./bpcrash-watch <path-to-proton's-wine64> /path/to/bpcrash.exe
   ```
   It prints `bpcrash-watch -- watching /proc for ...` and returns to a prompt-free wait -- this
   part touches only `/proc`, never Wine.
5. Launch the game through Steam as normal. When `bpcrash-watch` sees the process appear, it
   launches `wine bpcrash.exe --once` for you, prints `Found pid ..., running one-shot injection
   ...` followed by `Done.`, and goes back to watching. `bpcrash_status.txt` and any crash reports
   land next to `bpcrash.exe`, same as on Windows.
6. Leave `bpcrash-watch` running for as long as you're playing; Ctrl+C when done. Because it's a
   plain native process, it never holds wineserver open and never wedges Steam's "Running" state,
   unlike leaving `bpcrash.exe` itself running under Wine would.

`bpcrash.exe --once` also works stand-alone if you'd rather script your own watch loop: it injects
into whatever matches right now (retrying for a few seconds if the process isn't up yet) and exits,
instead of watching forever.

#### Triage after the game exits (`--triage-only`)

`--once` has left by the time the game exits, so nothing appends the load triage
([What you get](#what-you-get)). A launcher that wraps the game command can run it afterwards:

```bash
bpcrash-watch --triage-only <session-file> <triage-exe> <Proton command...>
# e.g.  bpcrash-watch --triage-only "$dir/session.abc" "$dir/bpcrash.exe" /path/to/proton run
```

It picks this session's report, runs `<Proton command...> <triage-exe> --triage <report> <game exe>`
once, and returns that exit code (0 with no report to triage). It keeps no Wine process alive, and
it sets no time limit of its own: wrap it in `timeout`.

The session file is three lines, written from inside Wine by whatever knows them (a DLL or hook in
the game process):

```
<Windows pid of the game>
<Windows path of the game exe>
<Windows path of the folder the reports land in>
```

- The file must sit in the report folder: its own directory is where the reports are looked for,
  and the third line is only that same folder as Wine names it.
- Its modification time is the session start. Reports older than it are ignored, because Wine
  hands out the same low pids on every launch and an old report would otherwise match.
- Both paths must be absolute drive paths (`Z:\...`). Nothing is guessed from Linux mount points.

mintfixed is the one consumer so far: its `bpcrash-proton.sh` launch wrapper creates the file, its
hook fills it in, and the wrapper calls `--triage-only` when Steam's command returns.

A `crash_context.json` written by Linux-native mintfixed names `mods_P.pak` by a POSIX path, which
`bpcrash.exe` cannot resolve under Proton. When `installed_pak` also carries
`"relative_path": "Content/Paks/mods_P.pak"`, the path comparison is skipped and the game's own
`<Project>/Content/Paks/mods_P.pak` is checked by size and modification time alone. No other
relative path is accepted, and a Windows path is still compared as before.

### Status and reports

Reports are named `bpcrash_<date>_<time>_<pid>_<seq>_t<tid>.txt` and land next to the DLL.

`bpcrash_status.txt` records each startup phase as it completes, so you can answer "nothing
happened" without a debugger:

```
02:14:34  loaded
02:14:34  crash handler armed
02:14:35  symbols: ready -- main module: PDB (loaded by explicit path)
02:14:35  waiting for the engine (attempt 1, 0 objects)
02:14:54  endpoint resolved
02:14:54  name pool bound
02:14:54  blueprint hooks installed
02:14:55  self-test report written -- startup complete
```

The handler is armed *first*, before symbols and before the engine is resolved, so a crash during
startup still produces a report.

There is no deadline on the engine wait. A cold shader cache or a long intro can put minutes
between injection and the first object, and a timeout cannot tell that apart from a scan that is
simply broken on your build, so the wait retries (backing off to one attempt every five seconds)
and reports progress instead of giving up. It stops early only on a verdict it can prove: the
object array is up and well populated, and `ProcessInternal` still will not resolve after a
sustained minute of that. Injected into a process with no engine in it at all -- the wrong exe, or
`tests/hostload.exe` -- it therefore waits forever and the last three lines never appear. The
load-time report is written *before* the wait as well as after it, so that case still leaves an
artifact on disk saying how far startup got.

A report is also written at load time, whether or not anything went wrong. Its header carries the
self-test for each of the five resolutions, so you can see what the tool found. For example:

```
--- endpoint self-test ---
  [+] GObjects         +0x76B2A80 (chunked, 214883 objects, item stride 24)
  [+] FNamePool        +0x76A1C00
  [+] ProcessEvent     +0x1A4C210 (vtable index 68)
  [+] ProcessInternal  +0x1A51E90
  [+] ProcessLocal     +0x1A4F0C0
```

`bpcrash.exe --no-selftest-logs` leaves these load-time reports out. `selftest_logs = 0` in
`bpcrash.cfg` does the same for every run, including the ones `bpcrash-watch` or a mod manager
starts. The self-test still runs: if one of the five resolutions failed, its report is written all
the same, and every crash report keeps the result in its header. `bpcrash_status.txt` is written as
before, except that its last line is just `startup complete`.

### Local path privacy

Crash reports and status files redact recognized local filesystem paths before
writing them. Post-exit analysis displays filesystem paths relative to the
game project (e.g. `Content/Paks/mods_P.pak` or `Mods/Foo/Foo_P.pak`) when
inside that project, and the basename otherwise. This preserves the PAK name
needed to identify a broken mod and the content-addressed cache filename
needed to identify a downloaded version. Unreal package paths, mod names,
ZIP member names, line numbers and diagnostic verdicts remain available.
The actual filesystem paths used for opening files and resolving symbols
are unchanged.

Free-form text uses conservative recognition of Windows drive/UNC paths, file
URLs, root-relative Windows paths, drive-relative paths with directory
separators, common home-directory shorthands and POSIX roots; an unquoted
path may cause the rest of that line to be omitted. Filesystem errors omit
the exception's embedded paths, and JSON errors omit potentially sensitive
input excerpts while retaining the parse error ID and byte offset.
This is path redaction, not a guarantee of anonymity: retained filenames,
project-relative directory names, arbitrary relative paths, unusual POSIX
roots, mod names, Blueprint strings, module names and other values can still
contain personal information. Review reports before
sharing. Previously generated files are not retroactively modified.

## Pointing it at another game

Change the one line in `bpcrash.cfg`.

Every address the tool uses comes from `src/dll/Endpoint.h` and nowhere else, and each is found
generically by a layout probe, a pattern, or a vtable walk, rather than from a per-game offset
table. The struct offsets in `src/dll/Ue.h` are fixed by the engine version rather than by the
game, so they hold across titles built on the same UE4 generation.

If a game does break it, the self-test names which of the five resolutions failed.

## What you get

**Native context.** Exception code, faulting address and access kind, RIP with module RVA, the 16
bytes at RIP, the sixteen general-purpose registers, and up to 48 raw stack slots that point into
the main module. Written and flushed before anything that could itself fault.

**Objects.** A crash in native code often has no Blueprint frame to name anything, but the objects
it was working on are usually still in a register or near the top of the stack. This section names
them:

```
--- objects in registers and on the stack ---
  rdx        BP_GunnerCharacter_C_0  (/Game/Character/Gunner/BP_GunnerCharacter:BP_GunnerCharacter_C, /Game/Maps/Cave.Cave:PersistentLevel)
  rdi        Default__STE_HotRockRT-DoT_C  (STE_HotRockRT-DoT_C, /Game/Landscape/ReactiveTerrain/STE_HotRockRT-DoT)
  rsp+0x38   StatusEffects  (/Script/FSD:StatusEffectsComponent, /Game/Maps/Cave.Cave.PersistentLevel:BP_GunnerCharacter_C_0)
```

Each line gives the place, the object's name, its class and its package. A class from another package
is printed with its path, so an instance in a level still leads to the Blueprint it was made from. The
package is followed by any objects between it and this one, so a component leads to its owner.
`[unreachable]` and `[pending kill]` mark an object the engine is about to destroy.

All registers and the first 128 stack words from `rsp` up are checked. Each object is listed once, at
the first place it was found, and 40 at most. A value counts as an object only if the engine's object
array still has it at that address. An object that was already freed is therefore not listed, even if
its memory looks intact: look for the one that still pointed to it.

**Blueprint stack.** For each frame: the full object path, `self`, the bytecode offset within the
function, the opcode about to execute (with the callee's name for a call), and up to 64 locals and
arguments rendered by type. That covers ints, floats, bools, names, strings, object references with
class and name, arrays with their contents, and four common structs (`FVector`, `FRotator`,
`FVector2D`, `FLinearColor`).

**Pending call.** A crash while frame #0 is still passing arguments to a Blueprint function leaves
that function off the stack, since it has not started. Its half-built frame is found on the native
stack instead, and a section names it:

```
--- pending call (frame #0 was still passing its arguments) ---
callee  : /Game/UI/Menu/ITM_Objective.ITM_Objective_C:SetData
on      : /Engine/Transient.GameEngine_0.BP_GameInstance_C_0.ITM_Objective_C_12
declares: 3 parameters, 3 properties in all
verdict : argument count mismatch. Frame #0 had one more argument to pass, and SetData has no
          parameter left to take it. ...
args    : (as copied so far; the ones not reached yet are still zero)
```

The verdict is given for one crash only: an access violation reading address `0x40` in the VM's
argument loop, which is what a caller passing more arguments than the callee has properties does.
That is the mark of a mod shipping a Blueprint cooked for another version of the game, on either
side of the call. The mintfixed attribution counts the callee's package like a stack frame's.

**Engine fatal errors.** A `check()` failure, a `Fatal` log line or a `LowLevelFatalError` is not a
hardware fault: UE raises it as exception `0x4000` with the message attached. It gets a report like
any crash, with the code shown as `UE_FATAL_ERROR` and the message on an `assert  :` line.

**Load triage.** Some fatals happen while the game is loading a mod's Blueprint, not while running
one, and then neither stack names the asset. The commonest is

```
Fatal error: [File:Unknown] [Line: 3159] Could not find SuperStruct ReceiveBeginPlay to create ReceiveBeginPlay
```

on `FAsyncLoadingThread`: a Blueprint was cooked against a different build of its parent class, or
a pak replaced that parent. When the game it watched exits, `bpcrash.exe` appends a section to that
crash's report naming the asset, the parent it could not find, and the `.pak` files holding each:

```
--- load triage (written by bpcrash.exe after the game exited) ---
log     : ...\FSD\Saved\Logs\FSD.log  (last dependency dump at line 581, 0 line(s) before the end)
creating: /Game/_MyMods/Turrets/BP_Turret.BP_Turret_C:ReceiveBeginPlay
in file : ../../../FSD/Content/_MyMods/Turrets/BP_Turret.uasset
missing : /Game/_MyMods/Base/BP_TurretBase.BP_TurretBase_C:ReceiveBeginPlay
paks    : (searched ...\FSD\Content\Paks, ...\FSD\Mods)
  /Game/_MyMods/Turrets/BP_Turret
      ...\FSD\Content\Paks\Turrets_P.pak
  /Game/_MyMods/Base/BP_TurretBase
      ...\FSD\Content\Paks\TurretBase_P.pak
verdict : ReceiveBeginPlay in /Game/_MyMods/Turrets/BP_Turret could not find its parent function ...
```

It reads the game's own log, which is why it runs after the exit: before failing, UE's async loader
logs a `****DumpDependencies` block naming the export, its file and the missing object, but those
lines reach `<Project>/Saved/Logs/<Project>.log` only on UE's own crash path, after the DLL's
handler has run. The log path comes from the exe's (`<Project>/Binaries/<Platform>/<exe>`), so
nothing here is per game. The verdict is given only when the log's last dump is the one the fatal
names; any other crash gets one `no verdict:` line saying why.

The paks searched are `<Project>/Content/Paks` and `<Project>/Mods`, all subfolders included, plus
any folders in the cfg's optional `paks = <dir>;<dir>` line. A mod manager that merges every mod
into one pak (MINT's `mods_P.pak`) makes that pak the answer; point `paks` at the per-mod files to
name the mod. `bpcrash.exe --triage <report.txt> <path to the game exe>` runs the same triage on a
report by hand, for `--once` and Linux, where nothing is watching when the game exits.

Two fatals get a second section, read from the paks alone (no log, no mod manager needed):

```
--- blueprint compatibility (bpcrash.exe, from the paks) ---
failure.function          : SetExecutionerOverlay
failure.target_class      : BP_NavigatorCharacter_C
stale_copy.replaced_game_packages : 1567
stale_copy.detected       : 1
stale_copy[1].package      : fsd/content/character/bp_playercharacter
stale_copy[1].pak          : ...\FSD\Content\Paks\mods_P.pak
stale_copy[1].evidence     : the game's copy names SetExecutionerOverlay, the replacement does not
stale_copy[1].relation     : named_by_target_class
verdict                   : stale_copy
```

- **`Failed to find function F in C`.** A mod that ships its own copy of a game Blueprint keeps the old one
  after a game update, and the game's newer code calls a function that copy never had. For every game
  package another pak replaces, the replacement is searched for `F`'s name and, when it is absent, the
  game's copy: "the game's names it, the replacement does not" is the stale copy. `relation` says whether
  `C`'s own package names it (`C` itself, its parent or a component); a hit `C` does not name leaves the
  verdict at `probable_stale_copy`.
- **`Could not find SuperStruct P to create C`**, also when the log gives the load triage nothing: the paks
  holding a package named `C`, and those holding one named `P`. None for `P` is
  `parent_package_not_installed`: the mod that provides it is missing, or older than that class.

It reads v10/v11 paks with stored or zlib entries, which covers the game's pak on UE 4.25-4.27 and MINT's.
With a Mintfixed `crash_context.json` beside the reporter, each package can also list possible source
mods. A validated `package_ownership.json` annotates the effective source or per-file providers
(including mixed packages and generated inputs), suppressing only explicitly discarded contributions.
A source-index candidate already represented or explicitly discarded by the ledger
is not repeated in the package-level list; other candidates are shown as additional
sources. Without these optional files the physical PAK is the available source evidence.

### bitfix patches

[bitfix](https://github.com/trumank/bitfix) is a proxy DLL that runs Lua scripts rewriting bytes of the
game exe at startup, and it logs every byte it writes to `bitfix.txt` beside the exe. When that log holds
the crashed process's session, the report gets one more section after the game exits:

```
--- bitfix patches (written by bpcrash.exe from bitfix.txt) ---
session : 2026-11-15 18:00:31  bitfix v0.1.0-7cd8ee9, 7 patches ran, 57 bytes written
observed: normal_terrain_scanner_mat/1 wrote 1 of the 16 bytes at the crash address, and they were still there
frame   : terrain_memory_crash_fix/3 patched +0x3F86AE1, beside stack entry 0 (+0x3F86B00)
verdict : the crash is on code a bitfix script rewrote (observed above). Disable that script to confirm.
```

- `observed`: the patch (`script/label`) wrote bytes of the faulting instruction's 16 `bytes`, and the
  report shows those values. This is what the session did, read from its own log.
- `changed`: it wrote there, but the crash shows other values, so something rewrote them afterwards.
- `near` / `frame`: a patch within 0x100 bytes of the crash address, or of a main-module value on the
  raw stack. These are candidates only. A raw stack value need not be a return address.

The log has no pid. A session is taken as the crashed process's when it is the last one that started
before the crash and every byte it wrote lies inside the report's main module, whose load address
changes from launch to launch. Nothing is replayed and no script is read. With no `bitfix.txt`, or no
such session, the section is left out. Rolled-over logs (bitfix rolls at 100 MB) are not read.

## Symbols

The main module's PDB is looked for in two places, in this order:

1. **`symbols\<pdb>\<GUID><age>\<pdb>` beside `bpcrash.exe`**: a symstore-layout cache, keyed by the
   exe's CodeView (RSDS) record. A mod manager drops the game's PDB for the exact build here; Mintfixed
   does this for DRG. One folder per build, so release and experimental sit side by side.
2. **`<GameName>.pdb` beside `<GameName>.exe`**: where a generated PDB lives (binfold writes a
   guessed-name PDB from a matched function database).

When the exe carries an RSDS record (DRG's does), a PDB is loaded only if its GUID and age match it,
and `SYMOPT_LOAD_ANYTHING` is switched off so dbghelp's own search cannot take a mismatched one
either. A PDB left over from the previous game build would otherwise name every frame wrong. A
skipped candidate is identified on the startup line (`skipped PDB in symbol cache`
or `skipped PDB beside exe`, followed by `(built for another exe)`) and frames fall
back to module+RVA. An exe with no RSDS record has nothing to compare against, so `<GameName>.pdb`
is loaded on trust with `SYMOPT_LOAD_ANYTHING`, as before.

Either way the PDB is loaded with an explicit `SymLoadModuleExW`, the `.pdb` as the image name,
bound to the module's real base. The startup line says whether a PDB was loaded by explicit path
and what dbghelp ended
up with for the main module, so you can tell a loaded PDB from a silently absent one.

The search path is set explicitly to the exe's directory plus the DLL's, and does *not* inherit
`_NT_SYMBOL_PATH`, which usually names a symbol server; a network fetch inside a crash handler is
not acceptable. Set `BPCRASH_SYMBOLS=0` to switch the whole thing off.

Symbolication covers **every loaded module**, not just the game:

```
--- faulting instruction ---
FSD-Win64-Shipping.exe!UPlayerCharacter::Tick+0x1A4

--- native call stack (x64 metadata unwind) ---
   0  FSD-Win64-Shipping.exe!UPlayerCharacter::Tick+0x1A4  [pc=0x...; rsp=0x...; symbol_pc=0x...; exception context]
   1  FSD-Win64-Shipping.exe!UObject::ProcessInternal+0x2C1  [pc=0x...; rsp=0x...; symbol_pc=0x...; unwind metadata]
```

The native walk starts with a copy of the exception context and uses x64 runtime function
entries (`RtlLookupFunctionEntry`, `RtlVirtualUnwind`). On systems exporting
`RtlVirtualUnwind2`, it uses that version for status reporting, stack limits and machine-frame
identification, falling back to the original API if the newer export is absent or explicitly
unsupported. Exports are resolved at startup, not during the crash. This works independently of
RTTI and PDBs, and does not require an RBP frame-pointer chain. The original API cannot bound
its internal reads; the SEH guard and validation of returned frames are best-effort, not a
proof of stack integrity or protection against a blocked runtime function-table callback.
The real PC is preserved; only known return addresses use PC-1 for symbol lookup (`symbol_pc`). Ambiguous function boundaries stop the walk rather than unwind the wrong entry.

The raw PC/RSP walk is flushed before DbgHelp is called. A later symbol pass names those same
frames where possible; it cannot erase the raw walk. A missing table entry may be an ABI leaf or
an unregistered trampoline. For image-backed code with a plausible return address, a leaf pop
is allowed, but that frame and every dependent frame are explicitly speculative. Any speculative
walk, early zero PC, missing/invalid metadata, non-progress, invalid caller or unwind fault keeps
the original scanner under its separate `probable return addresses, any module` heading. The
scanner still starts at the original exception RSP. Its candidates are not confirmed callers.
A zero PC exactly at the stack boundary or a non-speculative 40-frame limit skips the scanner;
the latter is explicitly a truncated trace, not a complete stack. The metadata walk is skipped
on stack overflow to avoid adding pressure to the faulting thread. The raw-RVA line and its
format are unchanged, including for Bitfix attribution; Blueprint and pending-call tracing are
independent and unchanged.

The portable native-walk regression test can be built without a Windows SDK or game:

```sh
c++ -std=c++20 -O2 tests/native_unwind.cpp -o native_unwind_test
./native_unwind_test
```

On Windows/Proton, build and run `native_unwind_test.exe` with CMake; it also exercises the
real Win32 backend against a captured live context. Use the existing `hostload.exe <dll> --crash`
(and `--overflow --vm`) harness for the exception-report path. Run under the target Proton
version as well as native Windows; successful mock tests alone do not establish compatibility.

When another injected DLL is on the stack, its frames get named out of its own PDB. The report also
carries a full module table, and the endpoint self-test names what each resolution landed on, which
is how you tell a found address from the correct one:

```
  [+] ProcessInternal  +0x1A51E90  == FSD-Win64-Shipping.exe!UObject::ProcessInternal
```

dbghelp allocates, so it is initialised at load and the main module's PDB is forced resident then,
which keeps symbol parsing off the crash path. It is loaded explicitly from System32, because UE
game folders do sometimes ship their own `dbghelp.dll`. All of it is optional: with no symbols
anywhere, every address falls back to `module+RVA`.

## Antivirus

This will get flagged, and the heuristics are not wrong. The tool waits for a process, opens it,
writes into its address space, starts a remote thread and detours functions, which is the same
sequence a malicious loader runs. No amount of code change makes it look otherwise.

What is done about it here is ordinary hygiene rather than evasion:

- **A version resource on both binaries.** Company and product strings are cheap to fill in, and
  their absence is a common input to reputation heuristics.
- **No packing, no obfuscation, no encrypted payload.** The embedded DLL is stored plainly.
- **`-DBPC_EMBED_DLL=OFF`** ships the DLL as a separate file. A PE that carries another PE in its
  resources, drops it to disk and loads it into a third process has the shape of a dropper, and
  this removes that signal at the cost of one extra file.

None of it is a substitute for an Authenticode certificate. Failing that, add an exclusion for the
folder and send a false-positive report to whichever vendor is blocking you.

## Known limits

- **Native functions called from bytecode do not get their own frame.** The VM calls their
  `ExecFunction` directly, bypassing both hooks. The scripted frame that called them is present,
  with a bytecode offset pointing at the call. A native function entered through *ProcessEvent*,
  such as an RPC, an event, or a manual `call` from a tool, does get a frame, tagged
  `native call via ProcessEvent`. It has no VM frame and so no locals and no bytecode offset, but
  its arguments are printed from ProcessEvent's parameter block, tagged `in` / `out` / `in/out` /
  `ret`.
- **A stack overflow reports fully only on a thread that has run Blueprint.** The handler runs
  on the faulting thread, which by definition has almost no stack left, so the interceptor asks
  for a 64 KB cushion (`SetThreadStackGuarantee`) the first time it sees a thread call into the
  VM. With it the report is complete; without it -- a thread that overflowed having never run a
  UFunction -- the native context, registers and raw stack still land on disk and the rest of
  the passes are lost. The recorder also keeps the outermost 256 frames, so a runaway recursion
  is missing the frames it actually died in; the report says so, and the repeating cycle is
  visible in what survived. `tests/hostload.exe <dll> --overflow [--vm]` reproduces both
  cases.
- **One opcode, not a full disassembly.** `FFrame::Code` is the VM's instruction pointer, so the
  opcode at the crash is read directly. The operands are not decoded, so a call reads
  `EX_FinalFunction -> Foo` without its argument expressions.
- **Rendering stops at fixed depths.** Enums print numerically, nested structs go one level deep and
  show their first 6 members, arrays show their first 8 elements, and each frame prints at most 64
  properties.
- **`FText` payloads are not decoded.** The value renders as `<FText>`, because the concrete
  `ITextData` subclass behind the shared pointer is unknown and there is no offset that can be read
  from it safely.
- **UE4 only, and specifically the UE4.23+ `FNamePool` and the UE4.25+ `FField`/`FProperty` split.**
  The offsets in `Ue.h` were checked against UE4.27. A UE5 build keeps `FName` unchanged but packs
  `FFieldVariant` into 8 bytes, which shifts every `FProperty` field down by 8, and widens `FVector`
  and `FRotator` to doubles. The offsets here do not apply to it.
- **The load triage judges one fatal, and needs the log.** Only `Could not find SuperStruct` gets
  a verdict. A launch that writes no log (DRG launched `-nullrhi -unattended` writes none) gets
  `no verdict`, and so does a log that a relaunch rotated away before the loader saw the exit. Paks
  with an encrypted index are skipped, and the pak list shows the disk as it is after the crash, not
  as it was when the game mounted them.
- **Symbol names are only as good as the PDB.** Generated PDBs carry public symbols with gaps, so
  dbghelp attributes an address to whatever symbol precedes it. Past a plausible function size the
  report leads with `module+RVA` and demotes the name to `(nearest: …)`, rather than asserting
  something like `CheatGodMode_Implementation+0x1B13` as fact.

## Build

The release version is set in `project()` in `CMakeLists.txt`. Update it to match the release
tag before building release binaries. The `version :` line in a crash report or startup self-test
identifies the DLL that captured it; the Windows file/product version metadata uses the same
version with a fourth component of zero.

### On Windows

```bash
cmake -B build -A x64 && cmake --build build --config Release
```

MinHook and the header-only [nlohmann/json](https://github.com/nlohmann/json) v3.12.0
library are fetched by CMake. The JSON release archive is SHA-256 pinned. An internet
connection is needed on first configuration (or use a pre-populated CMake download cache).
There is no separate JSON runtime DLL.

### Cross-compiled from Linux

```bash
sudo apt install g++ clang mingw-w64 cmake ninja-build   # Debian/Ubuntu

cmake -B build-linux -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/linux-mingw-clang.toolchain.cmake
cmake --build build-linux           # -> build-linux/bpcrash.exe, bpcrash.dll (real Windows PE, for Wine)

g++ -O2 -std=c++20 -o bpcrash-watch linux/bpcrash-watch.cpp   # native Linux binary, outside CMake
```

The toolchain file sets `CMAKE_SYSTEM_NAME Windows`, which is what makes the `WIN32`-only check
below pass on a Linux host: the CMake build's output is a real Windows PE pair, run under Wine, not
a Linux binary. `bpcrash-watch` is built separately with a plain host compiler since it never links
against anything Windows-shaped. Plain GCC mingw cannot build the CMake half of this codebase; see
`cmake/linux-mingw-clang.toolchain.cmake`'s header comment for why clang is required.

Windows only, natively -- CMake refuses a non-cross build on a non-Windows host outright, rather
than letting you find out through missing headers. The resolution layer's contact with the OS is
behind one API -- `src/dll/Platform.h`, six functions, implemented in `src/dll/Platform_Win32.cpp`
-- so that part of a port is small, and `src/dll/Platform_Posix.cpp` marks the seam. The rest is not
abstracted and is not close: the handler is a vectored exception handler, the symbol layer is
dbghelp, the interceptor is MinHook detouring x86-64 prologues, and the loader injects with
`CreateRemoteThread` -- all Win32-only, which is exactly what the mingw cross-compile still targets.

The `selftest` target covers the hand-rolled decoders (pattern scanner, FName pool, opcode table)
and the dbghelp path, without needing a game. It also crashes on purpose with a small fake engine in
place, and checks which objects the report names:

```bash
cmake --build build --config Release --target selftest && build/Release/selftest.exe
```

`report_selection_test` checks which report a finished session is triaged from (pid, sequence,
fatal first, a cut-short waiter last, session cutoff). The code is shared with `bpcrash-watch`, so it builds on both sides:

```bash
cmake --build build --config Release --target report_selection_test && build/Release/report_selection_test.exe
g++ -O2 -std=c++20 -o report_selection_test tests/report_selection.cpp && ./report_selection_test
```

## Credits and license

MIT, see [LICENSE](LICENSE).

- [MinHook](https://github.com/TsudaKageyu/minhook) (MIT), fetched by CMake.
- [nlohmann/json](https://github.com/nlohmann/json) v3.12.0 (MIT), header-only, fetched and SHA-256 pinned by CMake.
- [Dumper-7](https://github.com/Encryqed/Dumper-7). The generic FNamePool, GObjects and
  ProcessEvent resolution techniques in `src/dll/Endpoint.cpp` are cut-down ports of its scanners.


### Experimental static Blueprint symbol evidence

Opt in with `static_analysis = 1` in the `bpcrash.cfg` beside the loader.
It is off by default, including manual `--triage`. The loader writes and
flushes the original load-triage, Mintfixed, compatibility and bitfix
sections before the experimental pass. The static pass has a cooperative
five-second wall-clock scan budget; it checks between work units and within
long decoding loops, and reports `capped_time` on expiration. Already collected
evidence is grouped and formatted after the scan regardless of expiration.
A blocking OS file operation cannot be interrupted by this deadline.

After exit, the loader matches active Blueprint frames, typed local object
references and clearly labelled invalid return-value locals against decoded
UE4.27 package name maps, imports and exports. It follows bounded resource
outer chains to report resolved imported identities, distinguishes definitions
from imports. Generic engine events are excluded and name-map-only matches
are counted rather than individually listed. Symbol rarity is measured across
successfully inspected package copies and used only to prioritize package evidence. The innermost two
frames receive the highest relevance, the next two medium relevance, and
later inspected frames lower relevance. Unknown package
layouts, malformed tables, unsupported entries and scan limits are reported.

Imports and name matches alone do not establish calls, property writes,
execution or causation. The separate bytecode pass below provides additional
static assignment evidence.

An optional `package_ownership.json` (see
[the proposed contract](https://github.com/Wasserkleber/mintfixed/pull/19))
maps packages in the current merged PAK to their original effective mod when
the fingerprint and source table validate. Generated, mixed and ambiguous
packages do not get a single owner. Qualified export definitions and resolved
imports for reported frame identities are grouped by evidence kind and source
mod, in integration order, without a numerical mod score. Only the actual header provider is credited with qualified resource-map
evidence; sidecar providers and generated inputs are annotated separately
as per-file provenance.
Generated package evidence is listed separately. Mixed, generated and unknown
packages retain per-file providers and non-discarded candidates. Source-index
matches are suppressed only when the ledger explicitly records all known
contributions from that mod as overwritten or rejected. The reporter still analyzes physical PAKs
without Mintfixed or either manifest. Neither runtime hooks nor dependencies
are changed.

The package reader also exposes typed UFunction export discovery and bounded
payload views for inline and split `.uasset`/`.uexp` layouts, used by the
tagged UStruct script reader and bytecode decoder.
The PAK adapter resolves the header and export sidecar within the same physical
archive; absent or unreadable payloads do not borrow bytes from other mods.

The experimental bytecode module now ports AssetGen's UE4.27 walker with
bounded operand reads, separate disk/runtime offsets and conservative direct
assignment evidence. The cooked tagged-function envelope reader rejects
unsupported layouts. The post-exit report now lists bounded class-related assignment evidence
from symbol-matching mod packages, separately from import/export evidence.
It does not infer a runtime receiver or causal property value. Repeated writes
in the same physical PAK, package, function, declaring field and receiver
category are grouped with their occurrence count and earliest offset. Explicit
context writes rank ahead of default-object and current-object writes; within
those tiers qualified class correlations and crash proximity rank first.
Generated writes have their own list. Display caps apply separately to
package matches, qualified mod evidence, symbols, grouped assignments and
frame mappings. Total and omitted counters distinguish output limits from
analysis work limits. The scanner only finds supported direct assignments;
native or Lua setters, by-reference struct or array operations, out-parameters,
data assets and DataTable rows are outside this evidence model.

The static analysis is uncached. Each scan reads the relevant entries from
the current physical PAKs and checks file size and modification time before
and after reading. A changed archive's evidence is discarded separately from
parse failures; this metadata check is not content authentication.

The static scanner treats case-colliding PAK entries as unreadable and rejects
invalid index ranges and zlib checksums. Reported assignment candidates are
heuristic static relationships, not probabilities or a determination of runtime
causation.

For exact stack-frame packages in the inspected mod PAKs, the decoder also
compares the function identity, reported runtime script size and opcode before
showing a candidate disk offset. This does not verify which copy was actually
loaded. Each mapping also reports the verified merged-package ownership when
available, otherwise it identifies unresolved ownership or a physical PAK copy.
Vanilla-only frames are not mapped by this mod scan. Exact frame packages
are inspected before general symbol candidates, under independent package,
function and byte budgets. `frame_map.coverage` and its counters describe
incomplete scans separately from a zero-match result.
