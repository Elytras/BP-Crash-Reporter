#pragma once
/*
Symbols.h

Turns native addresses into names, for every module in the process. Used by Dump.cpp for the
faulting instruction and the native call stack, and by Endpoint.cpp to look up
ProcessLocalScriptFunction by name.

The main module's PDB comes from a symstore-layout cache beside this DLL (filled by a mod manager
with the game's PDB for the exact build) or from <exe>.pdb (a generated one, from binfold). When the
exe has a CodeView (RSDS) record, only a PDB whose GUID and age match it is loaded; see
LoadMainModulePdb in Symbols.cpp.

The scope is the whole process rather than just the game module. If another injected DLL is on the
stack (a mod loader, an overlay, an anti-cheat, your own tooling) its frames get named from its own
PDB, which is usually the fastest way to see that the crash was not the game's fault.

Two things keep this out of the crash handler's way:

  * dbghelp allocates, so it is initialised at load time and the main module's symbols are forced
    resident then. The fault path is never the first thing to parse a 20 MB PDB.
  * dbghelp.dll is loaded explicitly from System32. A plain import would go through the normal
    search order, and UE game folders not infrequently ship their own dbghelp.dll.

Symbols are optional throughout. If none of this works, every caller falls back to module+RVA.
*/

#include <cstddef>

namespace bpc::sym
{
    // Load dbghelp, enumerate modules, warm the main module. Returns false if symbols are off.
    bool Init();
    bool Ready();

    // One-line status for the dump header.
    const char* Status();

    /*
    "Module.dll!Class::Method+0x1F", or "Module.dll+0x12345" with no symbol for that address.
    False if the address is in no loaded module at all. Never throws; safe on garbage pointers.
    */
    bool Resolve(const void* addr, char* out, size_t cap);

    /*
    Reverse lookup, from a symbol name to its address, or null. This only works with a real PDB,
    so every caller needs a fallback. When one is present it beats any signature, being the
    linker's own answer rather than a guess about instruction bytes.
    */
    const void* AddressOf(const char* symbol);

    /*
    How many times a caller was turned away from dbghelp because another thread held it (a report
    being written, or the startup worker). A turned-away Resolve or AddressOf answers as if the
    symbol were absent, so a caller for whom "busy" and "not found" differ compares this before and
    after: a change means the answer may only have been "not now". Recursion on the owning thread
    is not counted.
    */
    unsigned Refusals();

    // Pick up modules injected after Init. Cheap enough to call once per crash.
    void Refresh();

    /*
    Drop dbghelp's symbols for every module except the main one, releasing the file handles it
    holds on their PDBs.

    dbghelp keeps a PDB mapped for as long as the module is in its session, so after one report
    has named a frame in an injected DLL, that DLL's PDB stays locked for the life of the process
    - and a PDB under active development is one the linker is about to rewrite (LNK1201). Nothing
    is lost by dropping them: Refresh() re-registers on the next crash and SYMOPT_DEFERRED_LOADS
    means the reload costs nothing until a frame actually lands there. The main module is kept
    because it is the one deliberately warmed at load time, and nobody is relinking the game.
    */
    void ReleaseInjected();

    // Every loaded module, one "name  base  size" line each, into the dump.
    void ForEachModule(void (*fn)(const char* name, const void* base, size_t size, void* ctx), void* ctx);
}
