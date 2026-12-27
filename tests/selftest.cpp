/*
selftest.cpp

The one check that runs without a game. Most of the tool needs a live UE process, but the pure
decoders do not: the pattern scanner, the FName pool reader, the opcode table, and the dbghelp
path. All of them are hand-rolled and all of them fail silently if they drift, and a synthetic
name pool is enough to catch that.

  cmake --build build --config Release --target selftest && build/Release/selftest.exe
*/

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "../src/dll/Bytecode.h"
#include "../src/dll/Dump.h"
#include "../src/dll/Interceptor.h"
#include "../src/dll/NamePool.h"
#include "../src/dll/PendingCall.h"
#include "../src/dll/Platform.h"
#include "../src/dll/Symbols.h"
#include "../src/dll/Ue.h"
#include "../src/loader/Triage.h"
#include "../src/loader/AssetAnalysis.h"
#include "../src/loader/Bitfix.h"
#include "../src/loader/MintfixedContext.h"
#include "../src/loader/FileModifiedUnixMs.h"
#include "../src/loader/BlueprintRefs.h"
#include "../src/loader/AnalysisCommon.h"
#include "../src/loader/PakContent.h"
#include "../src/loader/StaticSymbols.h"
#include "../src/loader/FunctionPackage.h"
#include "../src/loader/FunctionScript.h"
#include "../src/SelftestLogs.h"
#include <nlohmann/json.hpp>

using namespace bpc;

/* We do not use assert() here, because this builds in Release, where NDEBUG compiles the checks
   and the calls inside them out of existence and leaves a test that passes by doing nothing. */
static int g_fails = 0;

static bool Check(bool cond, const char* expr, int line)
{
    if (!cond) { std::printf("FAIL selftest.cpp:%d  %s\n", line, expr); ++g_fails; }
    return cond;
}
#define CHECK(expr) Check(!!(expr), #expr, __LINE__)

namespace
{
    alignas(16) uint8_t g_block[4096];

    /* A stand-in FNameEntryAllocator, laid out like the engine's so the reader runs against its
       real offsets rather than hand-set globals:
         +0x08 CurrentBlock (read live on every lookup)   +0x10 Blocks[] */
    alignas(16) uint8_t g_pool[0x40];

    // Write an FNameEntry at `off` (in entry-stride units of 2 bytes) and return that offset.
    uint32_t PutName(uint32_t off, const char* text)
    {
        const uint16_t len = static_cast<uint16_t>(::strlen(text));
        uint8_t* e = g_block + static_cast<size_t>(off) * 2;
        *reinterpret_cast<uint16_t*>(e) = static_cast<uint16_t>(len << 6);   // bit0 = wide, clear
        ::memcpy(e + 2, text, len);
        return off;
    }

    void TestNames()
    {
        *reinterpret_cast<uint32_t*>(g_pool + 0x08) = 0;                   // CurrentBlock
        *reinterpret_cast<uint8_t**>(g_pool + 0x10) = g_block;             // Blocks[0]
        names::g_pool = g_pool;
        names::g_blocks = reinterpret_cast<uint8_t**>(g_pool + 0x10);
        names::g_blockCount = 0;
        names::g_ok = true;

        const uint32_t none = PutName(0, "None");
        const uint32_t foo = PutName(8, "Foo");

        char out[64];
        names::Decode({ static_cast<int32_t>(none), 0 }, out, sizeof(out));
        CHECK(::strcmp(out, "None") == 0);

        names::Decode({ static_cast<int32_t>(foo), 0 }, out, sizeof(out));
        CHECK(::strcmp(out, "Foo") == 0);

        // FName.Number is 1-based on the wire, so Number 4 renders as _3.
        names::Decode({ static_cast<int32_t>(foo), 4 }, out, sizeof(out));
        CHECK(::strcmp(out, "Foo_3") == 0);

        // A block index past the live CurrentBlock must degrade, and say which index failed.
        names::Decode({ 0x7F000000, 0 }, out, sizeof(out));
        CHECK(::strcmp(out, "<name?#7F000000>") == 0);

        /* This is what guards the live-count read: a name in a block allocated after bind time
           has to resolve, because the pool grows for the whole session. */
        *reinterpret_cast<uint8_t**>(g_pool + 0x18) = g_block;             // Blocks[1]
        *reinterpret_cast<uint32_t*>(g_pool + 0x08) = 1;                   // CurrentBlock grew
        names::Decode({ static_cast<int32_t>((1u << 16) | foo), 0 }, out, sizeof(out));
        CHECK(::strcmp(out, "Foo") == 0);

        std::printf("names   ok\n");
    }

    void TestPattern()
    {
        const uint8_t hay[] = { 0x90, 0x48, 0x8D, 0x0D, 0x11, 0x22, 0x33, 0x44, 0xE8, 0x90 };

        plat::PatternByte pat[8];
        CHECK(plat::ParsePattern("48 8D 0D ? ? ? ? E8", pat, 8) == 8);
        CHECK(pat[0].value == 0x48 && !pat[0].wild);
        CHECK(pat[3].wild);
        CHECK(plat::ParsePattern("48 ZZ", pat, 8) == 0);          // malformed
        CHECK(plat::ParsePattern("48 8D 0D", pat, 2) == 0);       // exceeds capacity

        const uint8_t* hit = plat::FindPatternIn(hay, sizeof(hay), "48 8D 0D ? ? ? ? E8");
        CHECK(hit == hay + 1);
        CHECK(plat::FindPatternIn(hay, sizeof(hay), "48 8D 0E") == nullptr);

        // rip-relative: lea is 7 bytes, disp32 at +3.
        CHECK(plat::RipTarget(hit, 3, 7) == reinterpret_cast<uintptr_t>(hit) + 7 + 0x44332211);

        CHECK(plat::BadRead(nullptr));
        CHECK(!plat::BadRead(hay, sizeof(hay)));

        std::printf("pattern ok\n");
    }

    void TestBytecode()
    {
        char out[128];
        const uint8_t nothing = 0x0B;
        bytecode::Describe(&nothing, out, sizeof(out));
        CHECK(::strcmp(out, "EX_Nothing") == 0);

        const uint8_t unknown = 0x77;
        bytecode::Describe(&unknown, out, sizeof(out));
        CHECK(::strcmp(out, "EX_?") == 0);

        bytecode::Describe(nullptr, out, sizeof(out));
        CHECK(::strcmp(out, "<code?>") == 0);

        std::printf("opcode  ok\n");
    }

    /* A fake stack holding what ProcessScriptFunction leaves while it copies arguments: the
       callee's FFrame, linked back to the caller's, not yet started. */
    void TestPendingCall()
    {
        using namespace ue;
        static UClass functionClass{}, widgetClass{};
        functionClass.CastFlags = CAST_UFunction;
        static uint8_t script[2] = { 0x0B, 0x53 };
        static UFunction callee{};
        callee.Class = &functionClass;
        callee.ScriptData = script;
        static UObject widget{};
        widget.Class = &widgetClass;

        uint8_t callerCode[2] = { 0x00, pending::kEndFunctionParms };   // EX_LocalVariable, then the end
        FFrame caller{};
        caller.Code = callerCode;
        const auto link = reinterpret_cast<uintptr_t>(&caller);

        uintptr_t stack[64] = {};
        stack[3] = link;                                   // the caller as a saved argument: no frame under it
        auto* made = reinterpret_cast<FFrame*>(&stack[20]);
        made->Node = &callee;
        made->Object = &widget;
        made->Code = script;
        stack[20 + 14] = link;                             // PreviousFrame, +0x70 in 4.27
        CHECK(pending::Find(stack, 64, &caller) == made);

        made->Code = script + 1;                           // already running: not a pending call
        CHECK(!pending::Find(stack, 64, &caller));
        made->Code = script;
        functionClass.CastFlags = CAST_UClass;             // Node is not a function
        CHECK(!pending::Find(stack, 64, &caller));
        functionClass.CastFlags = CAST_UFunction;
        made->Object = reinterpret_cast<UObject*>(uintptr_t{ 0x10 });   // unreadable object
        CHECK(!pending::Find(stack, 64, &caller));
        made->Object = &widget;
        stack[20 + 14] = 0;                                // no link back to the caller
        CHECK(!pending::Find(stack, 64, &caller));
        CHECK(!pending::Find(stack, 64, nullptr));

        CHECK(pending::RanOutOfProperties(true, offsetof(FProperty, PropertyFlags), &caller));
        CHECK(!pending::RanOutOfProperties(true, 0x48, &caller));       // some other null read
        CHECK(!pending::RanOutOfProperties(false, 0x40, &caller));      // not a read fault
        caller.Code = callerCode + 1;                                   // the argument list had ended
        CHECK(!pending::RanOutOfProperties(true, 0x40, &caller));

        std::printf("pending ok\n");
    }

    /* Symbolication against this exe's own PDB. Covers the whole dbghelp path end to end: dynamic
       load, SymInitialize, module attribution and name lookup, with no game involved. */
    void TestSymbols()
    {
        char out[512];

        CHECK(!sym::Resolve(nullptr, out, sizeof(out)));
        int onTheStack = 0;
        CHECK(!sym::Resolve(&onTheStack, out, sizeof(out)));   // the stack is in no module

        const bool ready = sym::Init();
        std::printf("symbols %s\n  status: %s\n", ready ? "ok" : "off", sym::Status());
        // The selftest executable is built with /DEBUG and ships a PDB.
        // Initialization failure is a test failure, not permission to skip
        // the precise symbol-resolution assertion.
        CHECK(ready);

        const void* here = reinterpret_cast<const void*>(&sym::Init);
        CHECK(sym::Resolve(here, out, sizeof(out)));
        const std::string ownSymbol(out);
        CHECK(ownSymbol.find("selftest.exe") != std::string::npos);
        std::printf("  self  : %s\n", ownSymbol.c_str());
        CHECK(ownSymbol.find('!') != std::string::npos);
        CHECK(ownSymbol.find(" (nearest: ") == std::string::npos);
        CHECK(ownSymbol.find("Init") != std::string::npos);

        const void* sleepFn = plat::ImportedFunction(L"kernel32.dll", "Sleep");
        CHECK(sym::Resolve(sleepFn, out, sizeof(out)));
        CHECK(::_strnicmp(out, "kernel32", 8) == 0);
        std::printf("  export: %s\n", out);

    }

    /*
    The OS layer behind Platform.h. Only the parts with a decision in them: the section filter and
    the cap. Everything the filter feeds -- the pattern scan above, the GObjects walk in Endpoint --
    silently finds nothing if this returns an empty or wrong set, which is the failure mode worth a
    check of its own.
    */
    void TestSections()
    {
        plat::Section all[plat::kMaxSections]{};
        const size_t n = plat::Sections(all, plat::kMaxSections, plat::SectionKind::Any);
        CHECK(n > 0);

        for (size_t i = 0; i < n; ++i)
        {
            CHECK(all[i].start != nullptr);
            CHECK(plat::InModule(all[i].start));
        }

        // This exe has code in it, and every executable section is one of the sections.
        plat::Section exec[plat::kMaxSections]{};
        const size_t e = plat::Sections(exec, plat::kMaxSections, plat::SectionKind::Executable);
        CHECK(e > 0 && e <= n);
        CHECK(plat::IsExecutable(exec[0].start));

        // A short buffer truncates rather than overruns.
        plat::Section one{};
        CHECK(plat::Sections(&one, 1, plat::SectionKind::Any) == 1);
        CHECK(plat::Sections(&one, 0, plat::SectionKind::Any) == 0);

        std::printf("section ok\n");
    }
}

namespace
{
    // The log reading behind the load triage, on a dump as DRG writes it (CL-135784).
    void TestTriage()
    {
        const std::string e = "[2026.03.17-19.10.56:756][497]LogStreaming: Error: ";
        const std::vector<std::string> lines{ "noise", e + "****DumpDependencies [Dependencies]:",
            e + "    Export 4 /Game/M/WBP_Child.WBP_Child_C:Setup",
            e + "    Linker is ../../../FSD/Content/M/WBP_Child.uasset",
            e + "        Dep S_BEFORE_S Import    43   /Game/P/WBP_Base.WBP_Base_C:Setup",
            e + "Missing Dependency, request for /Game/P/WBP_Base.WBP_Base_C:Setup but it hasn't been created yet." };
        triage::Dump d;
        CHECK(triage::LastDump(lines, d));
        CHECK(d.line == 1 && d.after == 0);
        CHECK(d.exportPath == "/Game/M/WBP_Child.WBP_Child_C:Setup");
        CHECK(d.linker == "../../../FSD/Content/M/WBP_Child.uasset");
        CHECK(d.missing.size() == 1 && d.missing[0] == "/Game/P/WBP_Base.WBP_Base_C:Setup");

        std::string super, created;
        CHECK(triage::FatalNames("Fatal error: [File:Unknown] [Line: 3159] Could not find SuperStruct Setup to create Setup",
                                 super, created));
        CHECK(super == "Setup" && created == "Setup");
        CHECK(triage::Matches(d, super, created));
        CHECK(!triage::Matches(d, "ReceiveTick", "ReceiveTick"));
        CHECK(!triage::FatalNames("Assertion failed: x", super, created));

        CHECK(triage::PackageOf(d.linker, "FSD") == "/Game/M/WBP_Child");
        CHECK(triage::PackageOf(d.missing[0], "FSD") == "/Game/P/WBP_Base");

        // Plugin mount names are virtual paths, not host filesystem paths.
        namespace fs = std::filesystem;
        const auto temp = fs::temp_directory_path() / ("bpcrash-plugin-triage-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        struct Cleanup { fs::path path; ~Cleanup() { std::error_code ec; fs::remove_all(path, ec); } } cleanup{temp};
        const auto project = temp / "FSD";
        const auto log = project / "Saved" / "Logs" / "FSD.log";
        fs::create_directories(log.parent_path());
        {
            std::ofstream out(log);
            out << e << "****DumpDependencies [Dependencies]:\n"
                << e << "    Export 4 /Game/M/WBP_Child.WBP_Child_C:Setup\n"
                << e << "    Linker is ../../../FSD/Content/M/WBP_Child.uasset\n"
                << e << "Missing Dependency, request for /Niagara/Foo.Foo:Setup but it hasn't been created yet.\n";
        }
        const auto triaged = triage::Run("Could not find SuperStruct Setup to create Setup",
            project / "Binaries" / "Win64" / "FSD-Win64-Shipping.exe", {});
        CHECK(triaged.find("missing : /Niagara/Foo.Foo:Setup") != std::string::npos);
        CHECK(triaged.find("Saved/Logs/FSD.log") != std::string::npos);
        CHECK(triaged.find(shared::PathUtf8(temp)) == std::string::npos);

        std::vector<std::string> none{ "a", "b" };
        CHECK(!triage::LastDump(none, d));
        std::printf("triage ok\n");
    }
}

namespace {
void TestMintfixedContext()
{
    namespace fs = std::filesystem;
    const auto unique = std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path temp = fs::temp_directory_path() / ("bpcrash-mintfixed-v2-" + std::to_string(unique));
    struct Cleanup { fs::path path; ~Cleanup() { std::error_code ec; fs::remove_all(path, ec); } } cleanup{temp};
    try {
        const fs::path bin = temp / "FSD" / "Binaries" / "Win64";
        fs::create_directories(bin / "mintfixed-bpcrash");
        const fs::path exe = bin / "FSD-Win64-Shipping.exe";
        { std::ofstream out(exe); out << "test"; }
        const auto jsonEscape = [](const fs::path& path) {
            const auto chars = path.u8string();
            std::string value;
            for (auto c : chars) {
                const auto ch = static_cast<char>(c);
                if (ch == '\\' || ch == '"') value.push_back('\\');
                value.push_back(ch);
            }
            return value;
        };
        const fs::path installed = temp / "FSD" / "Content" / "Paks" / "mods_P.pak";
        fs::create_directories(installed.parent_path());
        { std::ofstream out(installed, std::ios::binary); out << "sample merged PAK"; }
        const auto testFingerprint = [&]() {
            using nlohmann::json;
            const auto ms = mintfixed::FileModifiedUnixMs(installed);
            CHECK(ms.has_value());
            return json{{"path", shared::PathUtf8(installed)}, {"exists", true},
                        {"byte_size", fs::file_size(installed)}, {"modified_unix_ms", ms.value_or(0ULL)}};
        };
        const auto stampInstalledPak = [&](std::string data) {
            auto json = nlohmann::json::parse(data);
            json["installed_pak"] = testFingerprint();
            for (auto& mod : json["installed_mods"]) {
                if (!mod["archive"].contains("modified_unix_ms"))
                    mod["archive"]["modified_unix_ms"] = nullptr;
            }
            return json.dump();
        };
        const fs::path context = bin / "mintfixed-bpcrash" / "crash_context.json";
        // These source archives deliberately do not exist. v2 must rely ONLY
        // on the installation snapshot, without reopening either source file.
        {
            std::ostringstream out;
            out << R"({"schema_version":2,"producer":"mintfixed","captured_after_successful_install":true,"generated_unix_ms":123,"installed_pak":{"path":"merged","exists":true,"byte_size":42},"installed_mods":[)"
                << "{\"name\":\"Direct PAK\",\"provider\":\"file\",\"integration_order\":0,\"archive\":{\"path\":\""
                << jsonEscape(temp/"does-not-exist.pak")
                << "\",\"exists\":false,\"byte_size\":0},\"archive_type\":\"pak_or_unknown\",\"archive_index\":{\"status\":\"complete\",\"paks\":[{\"member\":null,\"complete\":true,\"packages\":[\"../../../FSD/Content/WeaponsNTools/DualMachinePistols/WPN_DualMPs.uasset\"]}]}} ,"
                << "{\"name\":\"Nested PAK\",\"provider\":\"modio\",\"integration_order\":1,\"archive\":{\"path\":\""
                << jsonEscape(temp/"no-zip-needed")
                << "\",\"exists\":false,\"byte_size\":0},\"archive_type\":\"zip\",\"modio_reference\":\"https://mod.io/g/drg/m/test\",\"archive_index\":{\"status\":\"complete\",\"paks\":[{\"member\":\"mods/packed.pak\",\"complete\":true,\"packages\":[\"../../../FSD/Content/WeaponsNTools/_Crosshairs/NewCrosshairs/HUD_CroNewGrenadeLauncher.uasset\"]}]}}]}";
            std::ofstream manifestOut(context);
            manifestOut << stampInstalledPak(out.str());
        }
        const auto loaded = mintfixed::Load(exe);
        CHECK(loaded.valid && loaded.context.schemaVersion == 2);
        CHECK(loaded.context.installedMods.size() == 2);
        // Ownership is optional; the v2 archive index alone still works.
        const auto ownerPath = bin / "mintfixed-bpcrash" / "package_ownership.json";
        CHECK(!mintfixed::LoadOwnership(exe, &loaded.context).present);
        {
            using nlohmann::json;
            const std::string key = "fsd/content/test/bp_test";
            auto ownership = json::parse(R"({"schema_version":1,"producer":"mintfixed","generated_unix_ms":123,"captured_after_successful_install":true,"source_mods":[{"integration_order":0,"name":"Direct PAK","provider":"file","modio_mod_id":null,"modio_file_id":null},{"integration_order":1,"name":"Nested PAK","provider":"modio","modio_mod_id":null,"modio_file_id":null}],"packages":[]})");
            ownership["installed_pak"] = testFingerprint();
            ownership["packages"].push_back(json::parse(R"({"package":"fsd/content/test/bp_test","status":"effective","effective_mod_order":0,"files":{"fsd/content/test/bp_test.uasset":{"effective_provider":{"kind":"mod","integration_order":0},"candidates":{"0":"won","1":"overwritten"}}}})"));
            const auto save = [&]() { std::ofstream out(ownerPath); out << ownership.dump(); };
            save();
            const auto valid = mintfixed::LoadOwnership(exe, &loaded.context);
            CHECK(valid.valid);
            CHECK(valid.Find(key) && valid.Find(key)->effectiveModOrder == 0);
            CHECK(valid.Find(key) && valid.Find(key)->PossibleSource(0));
            CHECK(valid.Find(key) && !valid.Find(key)->PossibleSource(1));
            CHECK(mintfixed::LoadOwnership(exe).valid); // independently usable
            ownership["packages"][0]["effective_mod_order"] = 1;
            save();
            CHECK(!mintfixed::LoadOwnership(exe, &loaded.context).valid);
            ownership["packages"][0]["effective_mod_order"] = 0;
            ownership["source_mods"][0]["name"] = "Wrong source";
            save();
            CHECK(!mintfixed::LoadOwnership(exe, &loaded.context).valid);
            ownership["source_mods"][0]["name"] = "Direct PAK";
            ownership["installed_pak"]["byte_size"] = 0;
            save();
            CHECK(mintfixed::LoadOwnership(exe).stale);
            ownership["installed_pak"] = testFingerprint();
            ownership["packages"][0]["files"][key + ".uasset"]["effective_provider"] = {{"kind", "generated"}};
            ownership["packages"][0]["files"][key + ".uasset"]["candidates"]["0"] = "generated_input";
            ownership["packages"][0]["status"] = "generated";
            ownership["packages"][0]["effective_mod_order"] = nullptr;
            save();
            const auto generated = mintfixed::LoadOwnership(exe, &loaded.context);
            CHECK(generated.valid && generated.Find(key) && !generated.Find(key)->effectiveModOrder);
            CHECK(generated.Find(key) && generated.Find(key)->PossibleSource(0));
            CHECK(generated.Find(key) && !generated.Find(key)->PossibleSource(1));
            fs::remove(ownerPath);
        }
        const fs::path report = temp / "crash.txt";
        {
            std::ofstream out(report);
            out << "assert  : Failed to find function ChangeColorOfDot in HUD_CroNewGrenadeLauncher_C "
                   "/Game/Maps/SpaceRig/LVL_SpaceRig.LVL_SpaceRig.PersistentLevel:HUD_CroNewGrenadeLauncher_C_123\n"
                   "#0  /Game/WeaponsNTools/DualMachinePistols/WPN_DualMPs.WPN_DualMPs_C:ExecuteUbergraph\n";
        }
        CHECK(triage::AppendTo(report, exe, {}));
        CHECK(triage::AppendTo(report, exe, {}));
        std::ifstream in(report);
        const std::string result((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        const auto count = [&](std::string_view marker) {
            std::size_t occurrences = 0, at = 0;
            while ((at = result.find(marker, at)) != std::string::npos) { ++occurrences; at += marker.size(); }
            return occurrences;
        };
        CHECK(count("--- load triage (written by bpcrash.exe after the game exited) ---") == 1);
        CHECK(count("--- mintfixed mod attribution (bpcrash.exe) ---") == 1);
        CHECK(count("--- blueprint function compatibility (mintfixed) ---") == 1);
        CHECK(result.find("context.schema_version   : 2") != std::string::npos);
        CHECK(result.find("scan.source                   : mintfixed_manifest_v2") != std::string::npos);
        CHECK(result.find("scan.archives.indexed         : 2") != std::string::npos);
        CHECK(result.find("scan.nested_zip_paks          : 1") != std::string::npos);
        CHECK(result.find("Nested PAK") != std::string::npos);
        // A nested PAK used only as a Blueprint class candidate must still
        // reveal the precise ZIP member that supplied the class.
        CHECK(result.find(".zip_member       : mods/packed.pak") != std::string::npos);
        CHECK(result.find("Direct PAK") != std::string::npos);
        CHECK(result.find("Binaries/Win64/mintfixed-bpcrash/crash_context.json") != std::string::npos);
        CHECK(result.find("does-not-exist.pak") != std::string::npos);
        CHECK(result.find(shared::PathUtf8(temp)) == std::string::npos);
        CHECK(result.find("verification.pak_names") == std::string::npos);
        CHECK(result.find("symbols.function.mod_hits") == std::string::npos);
        CHECK(result.find("target_class_name") == std::string::npos);
        CHECK(result.find("integrity.archive_sha256") == std::string::npos);
        CHECK(result.find("fsd/content/maps/spacerig") == std::string::npos);
        CHECK(result.find("verification.causation    : not_established") != std::string::npos);
        CHECK(result.find("--- asset overlap analysis") == std::string::npos);

        // The callee of a pending call has no frame of its own. Its package is attributed all the same.
        {
            const fs::path pendingReport = temp / "pending-crash.txt";
            {
                std::ofstream out(pendingReport);
                out << "--- pending call (frame #0 was still passing its arguments) ---\n"
                       "callee  : /Game/WeaponsNTools/_Crosshairs/NewCrosshairs/HUD_CroNewGrenadeLauncher.HUD_CroNewGrenadeLauncher_C:SetData\n"
                       "on      : /Game/WeaponsNTools/DualMachinePistols/WPN_DualMPs.WPN_DualMPs_C:Ignored\n";
            }
            CHECK(triage::AppendTo(pendingReport, exe, {}));
            std::ifstream pendingIn(pendingReport);
            const std::string text((std::istreambuf_iterator<char>(pendingIn)), std::istreambuf_iterator<char>());
            CHECK(text.find("ranked_mods.total         : 1") != std::string::npos);
            CHECK(text.find("rank[1].mod                 : Nested PAK") != std::string::npos);
        }

        // v1 must NOT be silently treated as indexed v2 data.
        { std::ofstream out(context); out << R"({"schema_version":1,"producer":"mintfixed","captured_after_successful_install":true})"; }
        CHECK(!mintfixed::Load(exe).valid);
        // Incomplete indexes must not claim complete coverage.
        { std::ofstream out(context); out << R"({"schema_version":2,"producer":"mintfixed","captured_after_successful_install":true,"generated_unix_ms":1,"installed_pak":{"path":"p","exists":true,"byte_size":1},"installed_mods":[{"name":"Bad","provider":"file","integration_order":0,"archive":{"path":"p","exists":true,"byte_size":1},"archive_type":"zip","archive_index":{"status":"complete","paks":[]}}]})"; }
        CHECK(!mintfixed::Load(exe).valid);

        // Use the library parser for JSON syntax/Unicode without weakening
        // the existing strict schema, duplicate-key or resource-limit checks.
        const std::string minimal = stampInstalledPak(R"({"schema_version":2,"producer":"mintfixed","captured_after_successful_install":true,"generated_unix_ms":9223372036854775808,"installed_pak":{"path":"merged","exists":true,"byte_size":42},"installed_mods":[]})");
        const auto writeContext = [&](const std::string& bytes) {
            std::ofstream out(context, std::ios::binary | std::ios::trunc);
            out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        };
        writeContext(minimal.substr(0, minimal.size() - 1));
        const auto truncated = mintfixed::Load(exe);
        CHECK(!truncated.valid);
        CHECK(truncated.error.find("byte ") != std::string::npos);
        CHECK(truncated.error.find("unexpected end of input") != std::string::npos);
        CHECK(truncated.error.find(shared::PathUtf8(temp)) == std::string::npos);
        writeContext(minimal);
        const auto minimalLoaded = mintfixed::Load(exe);
        CHECK(minimalLoaded.valid);
        CHECK(minimalLoaded.context.generatedUnixMs == 9223372036854775808ULL);

        // Unicode escapes, including surrogate pairs, must be decoded correctly.
        std::string withUnicode = minimal;
        withUnicode.insert(withUnicode.size() - 1, R"(,"extra":"\uD83D\uDE80")");
        writeContext(withUnicode);
        CHECK(mintfixed::Load(exe).valid);

        // Duplicate keys must fail, including keys in otherwise ignored data.
        std::string duplicateKey = minimal;
        duplicateKey.insert(duplicateKey.size() - 1, R"(,"extra":{"x":1,"x":2})");
        writeContext(duplicateKey);
        CHECK(!mintfixed::Load(exe).valid);

        std::string invalidSurrogate = minimal;
        invalidSurrogate.insert(invalidSurrogate.size() - 1, R"(,"extra":"\uD800")");
        writeContext(invalidSurrogate);
        CHECK(!mintfixed::Load(exe).valid);

        std::string decimal = minimal;
        decimal.insert(decimal.size() - 1, R"(,"extra":1.5)");
        writeContext(decimal);
        CHECK(!mintfixed::Load(exe).valid);

        std::string rawNul = minimal;
        rawNul.push_back('\0');
        writeContext(rawNul);
        CHECK(!mintfixed::Load(exe).valid);

        std::string tooDeep = minimal;
        tooDeep.insert(tooDeep.size() - 1, ",\"extra\":" + std::string(26, '[') + "0" + std::string(26, ']'));
        writeContext(tooDeep);
        CHECK(!mintfixed::Load(exe).valid);

        // A missing source archive may have null byte size and mtime.
        writeContext(minimal);
        CHECK(mintfixed::Load(exe).valid);
        auto missingArchive = nlohmann::json::parse(minimal);
        missingArchive["installed_mods"] = nlohmann::json::array({
            {{"name", "Missing"}, {"provider", "file"}, {"integration_order", 0},
             {"archive", {{"path", "missing.pak"}, {"exists", false},
                          {"byte_size", nullptr}, {"modified_unix_ms", nullptr}}},
             {"archive_type", "missing"},
             {"archive_index", {{"status", "unreadable"}, {"paks", nlohmann::json::array()}}}}
        });
        writeContext(missingArchive.dump());
        CHECK(mintfixed::Load(exe).valid);
        missingArchive["installed_mods"][0]["archive"]["exists"] = true;
        writeContext(missingArchive.dump());
        CHECK(!mintfixed::Load(exe).valid); // Existing archive cannot have null byte_size.

        writeContext(minimal);
        CHECK(mintfixed::Load(exe).valid);
        { std::ofstream out(installed, std::ios::binary | std::ios::app); out << "changed"; }
        const auto changed = mintfixed::Load(exe);
        CHECK(!changed.valid && changed.stale);
        CHECK(changed.error.find("mods_P.pak") != std::string::npos);
        const fs::path staleReport = temp / "stale-crash.txt";
        {
            std::ofstream out(staleReport);
            out << "assert  : Failed to find function ChangeColorOfDot in HUD_CroNewGrenadeLauncher_C\n";
        }
        CHECK(triage::AppendTo(staleReport, exe, {}));
        std::ifstream staleInput(staleReport);
        const std::string staleText((std::istreambuf_iterator<char>(staleInput)),
                                    std::istreambuf_iterator<char>());
        CHECK(staleText.find("status                  : stale_context") != std::string::npos);
        CHECK(staleText.find("class.candidates") == std::string::npos);
        CHECK(staleText.find("Nested PAK") == std::string::npos);
        // Correct size but wrong mtime must also be rejected.
        auto wrongTime = nlohmann::json::parse(stampInstalledPak(minimal));
        wrongTime["installed_pak"]["modified_unix_ms"] =
            wrongTime["installed_pak"]["modified_unix_ms"].get<std::uint64_t>() + 10000;
        writeContext(wrongTime.dump());
        CHECK(mintfixed::Load(exe).stale);
        writeContext(stampInstalledPak(minimal));
        CHECK(mintfixed::Load(exe).valid);

        // Linux-native mintfixed names the merged PAK by a POSIX path, which this exe cannot
        // resolve under Proton. The one fixed relative locator stands in for the path check,
        // and nothing else does; size and mtime are still compared.
        const auto portable = [&](const char* path, const char* relative) {
            auto json = nlohmann::json::parse(stampInstalledPak(minimal));
            json["installed_pak"]["path"] = path;
            if (relative) json["installed_pak"]["relative_path"] = relative;
            return json;
        };
        const char* posixPak = "/home/deck/steamapps/common/Deep Rock Galactic/FSD/Content/Paks/mods_P.pak";
        const char* locator = "Content/Paks/mods_P.pak";
        writeContext(portable(posixPak, locator).dump());
        CHECK(mintfixed::Load(exe).valid);
        writeContext(portable(posixPak, nullptr).dump());
        CHECK(mintfixed::Load(exe).stale);   // no locator: the path must be this install's
        writeContext(portable(posixPak, "Content/Paks/other.pak").dump());
        CHECK(mintfixed::Load(exe).stale);   // any other locator is ignored
        writeContext(portable("/home/deck/FSD/Content/Paks/other.pak", locator).dump());
        CHECK(mintfixed::Load(exe).stale);   // the path must name the merged PAK
        writeContext(portable("C:/Games/FSD/Content/Paks/mods_P.pak", locator).dump());
        CHECK(mintfixed::Load(exe).stale);   // a Windows path keeps the path check
        auto wrongSize = portable(posixPak, locator);
        wrongSize["installed_pak"]["byte_size"] = wrongSize["installed_pak"]["byte_size"].get<std::uint64_t>() + 1;
        writeContext(wrongSize.dump());
        CHECK(mintfixed::Load(exe).stale);   // portable still checks the size

        fs::remove(installed);
        CHECK(mintfixed::Load(exe).stale); // Uninstall / missing merged PAK.

        std::printf("mintfixed context ok\n");
    } catch (const std::exception& ex) {
        std::printf("mintfixed context selftest error: %s\n", ex.what());
        CHECK(false);
    }
}
}

namespace {
void TestBlueprintRefs() {
    const std::string fatal =
        "assert  : Failed to find function Try Set Lit in PRJ_GrenadeLauncher_C /Game/Maps/SpaceRig\n"
        "#0  /Game/WeaponsNTools/GrenadeLauncher/WPN_GrenadeLauncher.WPN_GrenadeLauncher_C:ExecuteUbergraph\n";
    const auto parsed = blueprint::ParseFailure(fatal, "fsd");
    CHECK(parsed.functionName == "Try Set Lit");
    CHECK(parsed.targetClass == "PRJ_GrenadeLauncher_C");
    CHECK(parsed.callerPackage == "fsd/content/weaponsntools/grenadelauncher/wpn_grenadelauncher");
    CHECK(shared::PackageKey("/Game/WeaponsNTools/GrenadeLauncher/PRJ_GrenadeLauncher.PRJ_GrenadeLauncher_C:OnImpact", "fsd") ==
          shared::PackageKey("../../../FSD/Content/WeaponsNTools/GrenadeLauncher/PRJ_GrenadeLauncher.uasset", "fsd"));
    CHECK(shared::PackageKey("/Engine/Transient.GameEngine_123", "fsd") == "engine/content/transient");
    CHECK(shared::PackageKey("../../../FSD/Content/Maps/Game/LVL_Inside.umap", "fsd") ==
          "fsd/content/maps/game/lvl_inside");
    CHECK(shared::PackageKey("../../../FSD/Content/Maps/Engine/LVL_Inside.uasset", "fsd") ==
          "fsd/content/maps/engine/lvl_inside");
    CHECK(shared::PackageKey("OtherFSD/Content/Maps/Level.uasset", "fsd").empty());
    CHECK(shared::PackageKey("/Game/Maps/Game/LVL_Inside.LVL_Inside_C:Call", "fsd") ==
          "fsd/content/maps/game/lvl_inside");
    // The vanilla PAK must be derived from the project name, not hard-coded to FSD.
    const auto otherGame = std::filesystem::path("C:/Games/OtherProject/Binaries/Win64/Game.exe");
    const auto vanilla = shared::VanillaPakPath(otherGame);
    CHECK(vanilla.filename() == "OtherProject-WindowsNoEditor.pak");
    CHECK(vanilla.parent_path().filename() == "Paks");
    CHECK(vanilla.parent_path().parent_path().filename() == "Content");
    CHECK(shared::VanillaPakPath("C:/Games/OtherProject/Invalid/Game.exe").empty());
    CHECK(blueprint::ParseFailure("#0  /Game/A/B\n", "fsd").functionName.empty());
    const auto paths = blueprint::ClassPathCandidates({
        "../../../FSD/Content/WeaponsNTools/GrenadeLauncher/PRJ_GrenadeLauncher.uasset",
        "../../../FSD/Content/WeaponsNTools/GrenadeLauncher/PRJ_GrenadeLauncher.uexp",
        "../../../FSD/Content/WeaponsNTools/GrenadeLauncher/PRJ_GrenadeLauncher_OLD.uasset"},
        parsed.targetClass, "fsd");
    CHECK(paths.size() == 1);
    CHECK(paths[0] == "fsd/content/weaponsntools/grenadelauncher/prj_grenadelauncher");
    std::printf("blueprint refs ok\n");
}
}

namespace {
// ---- a v11 pak small enough to write here: one folder, entries stored or in one zlib block of stored deflate.
struct PakFile { std::string name; std::string data; bool zlib = false; };

template <class T> void Put(std::string& out, T value) { out.append(reinterpret_cast<const char*>(&value), sizeof(T)); }
void PutFString(std::string& out, const std::string& text)
{
    Put<std::int32_t>(out, static_cast<std::int32_t>(text.size() + 1));
    out += text;
    out.push_back('\0');
}
// A zlib stream holding one stored deflate block: what a compressor emits for data it cannot shrink.
std::string StoredZlib(const std::string& data)
{
    std::string out("\x78\x01\x01", 3);
    Put<std::uint16_t>(out, static_cast<std::uint16_t>(data.size()));
    Put<std::uint16_t>(out, static_cast<std::uint16_t>(~data.size()));
    out += data;
    std::uint32_t a = 1, b = 0;
    for (unsigned char ch : data) {
        a = (a + ch) % 65521u;
        b = (b + a) % 65521u;
    }
    const auto adler = (b << 16) | a;
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(static_cast<char>(adler >> shift));
    return out;
}
void WritePak(const std::filesystem::path& path, const std::string& folder, const std::vector<PakFile>& files)
{
    std::string pak, encoded, fdi;
    Put<std::int32_t>(fdi, 1);
    PutFString(fdi, folder);
    Put<std::int32_t>(fdi, static_cast<std::int32_t>(files.size()));
    for (const auto& file : files)
    {
        const std::string body = file.zlib ? StoredZlib(file.data) : file.data;
        PutFString(fdi, file.name);
        Put<std::int32_t>(fdi, static_cast<std::int32_t>(encoded.size()));
        // Offset and both sizes fit 32 bits; a zlib entry is method 1, one block.
        Put<std::uint32_t>(encoded, 0xE0000000u | (file.zlib ? (1u << 23) | (1u << 6) | 32u : 0u));
        Put<std::uint32_t>(encoded, static_cast<std::uint32_t>(pak.size()));
        Put<std::uint32_t>(encoded, static_cast<std::uint32_t>(file.data.size()));
        if (file.zlib) Put<std::uint32_t>(encoded, static_cast<std::uint32_t>(body.size()));
        pak.append(53 + (file.zlib ? 4 + 16 : 0), '\0');   // the FPakEntry record the data follows
        pak += body;
    }
    const auto fdiOffset = static_cast<std::int64_t>(pak.size());
    pak += fdi;
    std::string index;
    PutFString(index, "../../../");
    Put<std::int32_t>(index, static_cast<std::int32_t>(files.size()));
    Put<std::uint64_t>(index, 0);
    Put<std::int32_t>(index, 0);                           // no path hash index
    Put<std::int32_t>(index, 1);                           // a full directory index
    Put<std::int64_t>(index, fdiOffset);
    Put<std::int64_t>(index, static_cast<std::int64_t>(fdi.size()));
    index.append(20, '\0');
    Put<std::int32_t>(index, static_cast<std::int32_t>(encoded.size()));
    index += encoded;
    Put<std::int32_t>(index, 0);
    const auto indexOffset = static_cast<std::int64_t>(pak.size());
    pak += index;
    pak.append(17, '\0');                                  // the key GUID and "index not encrypted"
    pak += "\xE1\x12\x6F\x5A";
    Put<std::int32_t>(pak, 11);
    Put<std::int64_t>(pak, indexOffset);
    Put<std::int64_t>(pak, static_cast<std::int64_t>(index.size()));
    pak.append(20, '\0');
    std::string methods(5 * 32, '\0');
    methods.replace(0, 4, "Zlib");
    pak += methods;
    std::ofstream(path, std::ios::binary) << pak;
}

void TestPakCompatibility()
{
    namespace fs = std::filesystem;
    // zlib.compress of the sentence six times, then bytes 0..63: one fixed-Huffman block with back-references.
    static const unsigned char packed[] = {
        0x78,0xda,0x0b,0xc9,0x48,0x55,0x28,0x2c,0xcd,0x4c,0xce,0x56,0x48,0x2a,0xca,0x2f,0xcf,0x53,0x48,0xcb,0xaf,0x50,0xc8,0x2a,
        0xcd,0x2d,0x28,0x56,0xc8,0x2f,0x4b,0x2d,0x52,0x28,0x01,0x4a,0xe7,0x24,0x56,0x55,0x2a,0xa4,0xe4,0xa7,0xeb,0x29,0x84,0x0c,
        0x77,0xc5,0x0c,0x8c,0x4c,0xcc,0x2c,0xac,0x6c,0xec,0x1c,0x9c,0x5c,0xdc,0x3c,0xbc,0x7c,0xfc,0x02,0x82,0x42,0xc2,0x22,0xa2,
        0x62,0xe2,0x12,0x92,0x52,0xd2,0x32,0xb2,0x72,0xf2,0x0a,0x8a,0x4a,0xca,0x2a,0xaa,0x6a,0xea,0x1a,0x9a,0x5a,0xda,0x3a,0xba,
        0x7a,0xfa,0x06,0x86,0x46,0xc6,0x26,0xa6,0x66,0xe6,0x16,0x96,0x56,0xd6,0x36,0xb6,0x76,0xf6,0x00,0x68,0x97,0x68,0xcb };
    std::string plain;
    for (int i = 0; i < 6; ++i) plain += "The quick brown fox jumps over the lazy dog. ";
    for (int i = 0; i < 64; ++i) plain.push_back(static_cast<char>(i));
    std::vector<char> out;
    CHECK(pak::Inflate(reinterpret_cast<const char*>(packed), sizeof(packed), out, plain.size()));
    CHECK(std::string(out.begin(), out.end()) == plain);
    out.clear();
    CHECK(!pak::Inflate(reinterpret_cast<const char*>(packed), sizeof(packed), out, plain.size() - 1));   // past the limit
    out.clear();
    CHECK(!pak::Inflate(reinterpret_cast<const char*>(packed), 40, out, plain.size()));                   // cut short
    CHECK(out.empty());
    auto badChecksum = std::string(reinterpret_cast<const char*>(packed), sizeof(packed));
    badChecksum.back() ^= 1;
    CHECK(!pak::Inflate(badChecksum.data(), badChecksum.size(), out, plain.size()));
    CHECK(out.empty());
    out = {'x'};
    CHECK(pak::Inflate(reinterpret_cast<const char*>(packed), sizeof(packed), out, plain.size() + 1));
    CHECK(out.size() == plain.size() + 1 && out.front() == 'x');

    const auto names = [](std::initializer_list<const char*> list) {
        std::string table("\xC1\x83\x2A\x9E", 4);
        for (const char* name : list) PutFString(table, name);
        return table;
    };
    const std::string withFn = names({ "BP_Parent", "NewFn", "ReceiveTick" });
    CHECK(pak::HasName({ withFn.begin(), withFn.end() }, "newfn"));
    CHECK(!pak::HasName({ withFn.begin(), withFn.end() }, "NewF"));
    CHECK(!pak::HasName({ withFn.begin(), withFn.end() }, "Tick"));

    const auto unique = std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path temp = fs::temp_directory_path() / ("bpcrash-pakcompat-" + std::to_string(unique));
    struct Cleanup { fs::path path; ~Cleanup() { std::error_code ec; fs::remove_all(path, ec); } } cleanup{ temp };
    const fs::path exe = temp / "FSD" / "Binaries" / "Win64" / "FSD-Win64-Shipping.exe";
    const fs::path paks = temp / "FSD" / "Content" / "Paks";
    fs::create_directories(exe.parent_path());
    fs::create_directories(paks);
    { std::ofstream(exe) << "test"; }

    // The game: a parent that has NewFn (compressed), the child that derives from it, and a caller.
    WritePak(paks / "FSD-WindowsNoEditor.pak", "FSD/Content/A/", {
        { "BP_Parent.uasset", withFn, true },
        { "BP_Child.uasset", names({ "BP_Child", "/Game/A/BP_Parent", "BP_Parent_C" }) },
        { "BP_Caller.uasset", names({ "BP_Caller", "NewFn" }), true },
        { "BP_Other.uasset", names({ "BP_Other", "NewFn" }) } });
    // A mod: the parent from before NewFn, an unrelated game package that also lost it, a current copy of the
    // caller (harmless), and a manifest whose parent no pak holds.
    WritePak(paks / "Old_P.pak", "FSD/Content/A/", {
        { "BP_Parent.uasset", names({ "BP_Parent", "ReceiveTick" }) },
        { "BP_Other.uasset", names({ "BP_Other" }) },
        { "BP_Caller.uasset", names({ "BP_Caller", "NewFn" }) },
        { "EmmManifest.uasset", names({ "EmmManifest", "ModManifest_C" }) } });

    pak::Reader game(paks / "FSD-WindowsNoEditor.pak");
    CHECK(game.Ok() && game.Files().size() == 4);
    const auto parent = game.Read("fsd/content/a/bp_parent.uasset");
    CHECK(std::string(parent.begin(), parent.end()) == withFn);
    CHECK(game.Read("fsd/content/a/missing.uasset").empty());
    const auto collisionPak = temp / "case-collision.pak";
    WritePak(collisionPak, "FSD/Content/A/", {
        {"BP_Case.uasset", "one"}, {"bp_case.uasset", "two"}});
    const auto longPathPak = temp / "long-path.pak";
    WritePak(longPathPak, "FSD/Content/A/", {{std::string(1024, 'x') + ".uasset", "one"}});
    CHECK(!pak::Reader(longPathPak).Ok());
    pak::Reader collision(collisionPak);
    CHECK(collision.Ok());
    CHECK(collision.Files().contains("fsd/content/a/bp_case.uasset"));
    CHECK(collision.Read("fsd/content/a/bp_case.uasset").empty());

    const auto analyse = [&](const char* name, const char* assertLine) {
        const fs::path report = temp / name;
        { std::ofstream(report) << assertLine; }
        CHECK(triage::AppendTo(report, exe, {}, true));
        CHECK(triage::AppendTo(report, exe, {}, true));   // a second pass adds nothing
        std::ifstream in(report);
        return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    };
    const auto has = [](const std::string& text, std::string_view piece) { return text.find(piece) != std::string::npos; };

    // No mintfixed manifest anywhere: the paks alone name the stale copy.
    const std::string stale = analyse("stale.txt",
        "assert  : LowLevelFatalError [File:Unknown] [Line: 1334]  Failed to find function NewFn in BP_Child_C "
        "/Game/Maps/LVL.LVL:PersistentLevel.BP_Child_C_2147411924\n"
        "#0  /Game/A/BP_Caller.BP_Caller_C:ExecuteUbergraph_BP_Caller\n");
    CHECK(has(stale, "--- blueprint compatibility (bpcrash.exe, from the paks) ---"));
    CHECK(!has(stale, "--- mintfixed mod attribution"));
    CHECK(has(stale, "stale_copy.replaced_game_packages : 3"));
    CHECK(has(stale, "stale_copy.detected       : 2"));
    CHECK(has(stale, "stale_copy[1].package      : fsd/content/a/bp_parent"));
    CHECK(has(stale, "stale_copy[1].relation     : named_by_target_class"));
    CHECK(has(stale, "stale_copy[2].package      : fsd/content/a/bp_other"));
    CHECK(has(stale, "stale_copy[2].relation     : not_named_by_target_class"));
    CHECK(has(stale, "Content/Paks/Old_P.pak"));
    CHECK(!has(stale, shared::PathUtf8(temp)));
    CHECK(has(stale, "verdict                   : stale_copy\n"));
    CHECK(stale.find("--- blueprint compatibility") == stale.rfind("--- blueprint compatibility"));

    const std::string orphan = analyse("orphan.txt",
        "assert  : LowLevelFatalError [File:Unknown] [Line: 3159]  Could not find SuperStruct ModManifest_C to create EmmManifest_C     \n");
    CHECK(has(orphan, "failure.child_class       : EmmManifest_C"));
    CHECK(has(orphan, "child[1].package      : fsd/content/a/emmmanifest"));
    CHECK(has(orphan, "parent.packages           : 0"));
    CHECK(has(orphan, "verdict                   : parent_package_not_installed"));

    // Real-shaped UE4.27 resource maps; the old name-only compatibility
    // fixtures above intentionally do not constitute valid package summaries.
    const auto cooked = [](bool importFunction, const std::string& symbol, bool badOuter = false,
                           bool functionExport = false, std::int64_t payloadSize = 3) {
        std::vector<std::string> map{
            "None", "/Script/CoreUObject", "Package", "/Game/Data/BP_GameData",
            "BlueprintGeneratedClass", "BP_GameData_C", "Function", symbol, "BP_CustomCosmetics_C"
        };
        if (functionExport) {
            map.emplace_back("Class");
            map.emplace_back("ConfigureCosmetics");
        }
        std::string body;
        const auto i32 = [&](std::int32_t v) { Put<std::int32_t>(body, v); };
        const auto fn = [&](std::int32_t v) { i32(v); i32(0); };
        const auto fix = [&](std::size_t at, std::int32_t v) {
            std::memcpy(body.data() + at, &v, sizeof(v));
        };
        Put<std::uint32_t>(body, 0x9e2a83c1u);
        i32(-7); i32(0); i32(0); i32(0); i32(0);
        const auto headerAt = body.size(); i32(0);
        i32(0); // empty folder
        Put<std::uint32_t>(body, 0x80000000u);
        i32(static_cast<std::int32_t>(map.size()));
        const auto namesAt = body.size(); i32(0);
        i32(0); i32(0); // gatherable text
        i32(functionExport ? 2 : 1); const auto exportsAt = body.size(); i32(0);
        const auto baseImports = importFunction ? 3 : 2;
        i32(baseImports + (functionExport ? 2 : 0));
        const auto importsAt = body.size(); i32(0);
        i32(0); i32(0); i32(0); i32(0); i32(0); // depends, soft refs, searchable, thumbnail
        body.append(64, '\0'); // remaining summary fields not used by this reader
        fix(namesAt, static_cast<std::int32_t>(body.size()));
        for (const auto& name : map) {
            PutFString(body, name);
            i32(0); // name hashes
        }
        fix(importsAt, static_cast<std::int32_t>(body.size()));
        fn(1); fn(2); i32(0); fn(3); // package
        fn(1); fn(4); i32(-1); fn(5); // class
        if (importFunction) { fn(1); fn(6); i32(badOuter ? -99 : -2); fn(7); }
        if (functionExport) {
            fn(1); fn(2); i32(0); fn(1);
            fn(1); fn(9); i32(-baseImports - 1); fn(6);
        }
        fix(exportsAt, static_cast<std::int32_t>(body.size()));
        i32(-2); i32(0); i32(0); i32(0); fn(8); i32(0);
        Put<std::int64_t>(body, 0); Put<std::int64_t>(body, 0);
        body.append(60, '\0');
        if (functionExport) {
            i32(-baseImports - 2); i32(0); i32(0); i32(1); fn(10); i32(0);
            Put<std::int64_t>(body, payloadSize);
            // After this int64 offset, 60 bytes remain in the export map.
            Put<std::int64_t>(body, static_cast<std::int64_t>(body.size() + 8 + 60 + 2));
            body.append(60, '\0');
        }
        fix(headerAt, static_cast<std::int32_t>(body.size()));
        return body;
    };
    const auto validPackage = cooked(true, "GetVanityCategoryIcon");
    const auto bytesOf = [](const std::string& data) { return std::vector<char>(data.begin(), data.end()); };
    const auto tables = package::Parse(bytesOf(validPackage));
    CHECK(tables && tables->imports.size() == 3 && tables->exports.size() == 1);
    if (tables) {
        CHECK(tables->Identity(-3) == "/Game/Data/BP_GameData.BP_GameData_C.GetVanityCategoryIcon");
        CHECK(tables->Identity(1, "/Game/Mod/BP_CustomCosmetics") ==
              "/Game/Mod/BP_CustomCosmetics.BP_CustomCosmetics_C");
        auto cyclic = *tables;
        cyclic.imports[1].outer = -2;
        CHECK(cyclic.Identity(-3).empty());
    }
    if (tables) {
        // Extend the parsed resource map with the actual Function class and
        // a function export. No script bytes are inferred from the name.
        auto functionTables = *tables;
        const auto addName = [&](const char* name) {
            functionTables.names.emplace_back(name);
            return package::Name{static_cast<std::int32_t>(functionTables.names.size() - 1), 0};
        };
        const auto corePackage = addName("/Script/CoreUObject");
        const auto className = addName("Class");
        const auto functionName = addName("Function");
        package::Import root;
        root.objectName = corePackage;
        functionTables.imports.push_back(root);
        package::Import type;
        type.objectName = functionName;
        type.className = className;
        type.outer = -static_cast<std::int32_t>(functionTables.imports.size());
        functionTables.imports.push_back(type);
        package::Export function;
        function.classIndex = -static_cast<std::int32_t>(functionTables.imports.size());
        function.outer = 1;
        function.objectName = addName("ConfigureCosmetics");
        function.serialOffset = static_cast<std::int64_t>(functionTables.headerSize + 2);
        function.serialSize = 3;
        functionTables.exports.push_back(function);
        const auto functions = package::FindFunctions(functionTables, "/Game/Mod/BP_CustomCosmetics");
        CHECK(functions.size() == 1);
        if (!functions.empty()) {
            CHECK(functions[0].identity == "/Game/Mod/BP_CustomCosmetics.BP_CustomCosmetics_C.ConfigureCosmetics");
            CHECK(functions[0].declaringObject == "/Game/Mod/BP_CustomCosmetics.BP_CustomCosmetics_C");
            auto asset = bytesOf(validPackage);
            const auto uexp = bytesOf("xxABCtail");
            auto view = package::FunctionPayload(functionTables, functions[0], asset, std::span<const char>(uexp));
            CHECK(view && std::string(view->begin(), view->end()) == "ABC");
            CHECK(!package::FunctionPayload(functionTables, functions[0], asset, std::nullopt));
            asset.insert(asset.end(), uexp.begin(), uexp.end());
            view = package::FunctionPayload(functionTables, functions[0], asset, std::nullopt);
            CHECK(view && std::string(view->begin(), view->end()) == "ABC");
            CHECK(!package::FunctionPayload(functionTables, functions[0], asset, std::span<const char>(uexp)));
            functionTables.exports.back().serialOffset = 1;
            CHECK(!package::FunctionPayload(functionTables, functions[0], asset, std::nullopt));
        }
    }
    // Exercise the real PAK reader and serialized export table together.
    // These fixtures are outside the game's scanned PAK directory.
    {
        const auto header = cooked(true, "GetVanityCategoryIcon", false, true);
        const std::string folder = "FSD/Content/Mod/";
        const std::string file = "fsd/content/mod/bp_test.uasset";
        const std::string ownPackage = "/Game/Mod/BP_Test";
        const auto splitPak = temp / "split-fixture.pak";
        WritePak(splitPak, folder, {{"BP_Test.uasset", header, true}, {"BP_Test.uexp", "xxABCtail", true}});
        pak::Reader splitReader(splitPak);
        const auto split = package::LoadFunctions(splitReader, file, ownPackage);
        CHECK(split.status == package::FunctionPackageStatus::Ready);
        CHECK(split.functions.size() == 1);
        auto body = split.Payload(0);
        CHECK(body && std::string(body->begin(), body->end()) == "ABC");
        CHECK(!split.Payload(1));
        const auto inlinePak = temp / "inline-fixture.pak";
        WritePak(inlinePak, folder, {{"BP_Test.uasset", header + "xxABCtail"}});
        pak::Reader inlineReader(inlinePak);
        const auto inlineAsset = package::LoadFunctions(inlineReader, file, ownPackage);
        body = inlineAsset.Payload(0);
        CHECK(body && std::string(body->begin(), body->end()) == "ABC");
        const auto missingPak = temp / "missing-fixture.pak";
        WritePak(missingPak, folder, {{"BP_Test.uasset", header}});
        pak::Reader missingReader(missingPak);
        const auto missing = package::LoadFunctions(missingReader, file, ownPackage);
        CHECK(!missing.Payload(0)); // cannot borrow the other PAK's sidecar
        const auto emptyPak = temp / "empty-fixture.pak";
        WritePak(emptyPak, folder, {{"BP_Test.uasset", header}, {"BP_Test.uexp", ""}});
        pak::Reader emptyReader(emptyPak);
        const auto empty = package::LoadFunctions(emptyReader, file, ownPackage);
        CHECK(empty.status == package::FunctionPackageStatus::UnreadableSidecar);
        CHECK(!empty.Payload(0));
    }
    CHECK(!package::Parse(bytesOf(cooked(true, "GetVanityCategoryIcon", true))));
    CHECK(!package::Parse(bytesOf(validPackage.substr(0, validPackage.size() - 1))));
    auto unsupported = validPackage;
    unsupported[4] = static_cast<char>(-8); // UE5 summary
    CHECK(!package::Parse(bytesOf(unsupported)));
    CHECK(!package::Parse(bytesOf(names({"GetVanityCategoryIcon"}))));
    WritePak(paks / "Cosmetics_P.pak", "FSD/Content/Mod/", {
        { "BP_CustomCosmetics.uasset", validPackage, true },
        { "BP_Common.uasset", cooked(false, "UnrelatedName") },
        { "BP_Substring.uasset", cooked(false, "GetVanityCategoryIconExtra") },
        { "BP_OnlyName.uasset", cooked(false, "GetVanityCategoryIcon") } });
    // A real-shaped tagged function export with a direct assignment to a
    // property declared on the imported BP_GameData_C. Its LHS uses an
    // instance field path, not a local name or an import-only guess.
    {
        std::string script;
        script.push_back(0x5f); script.push_back(0x01);
        Put<std::int32_t>(script, 1);
        Put<std::int32_t>(script, 7); // property name (symbol name-map slot)
        Put<std::int32_t>(script, 0);
        Put<std::int32_t>(script, -2); // BP_GameData_C
        script.push_back(0x2a);
        const auto repeated = script;
        script += repeated; // same destination in the same function, different offset
        // Explicit context: a local receiver expression followed by an
        // instance property. It must rank ahead of both self assignments.
        script.push_back(0x5f); script.push_back(0x19);
        script.push_back(0x00);
        Put<std::int32_t>(script, 1);
        Put<std::int32_t>(script, 7);
        Put<std::int32_t>(script, 0);
        Put<std::int32_t>(script, -2);
        Put<std::int32_t>(script, 0); // context skip
        Put<std::int32_t>(script, 0); // empty result field path
        Put<std::int32_t>(script, 0); // null result field owner
        script.append(repeated.substr(1)); // instance field and RHS
        script.push_back(0x53);
        std::string payload;
        for (int i = 0; i < 6; ++i) Put<std::int32_t>(payload, 0);
        Put<std::int32_t>(payload, 56);
        Put<std::int32_t>(payload, static_cast<std::int32_t>(script.size()));
        payload += script;
        for (int i = 0; i < 3; ++i) Put<std::int32_t>(payload, 0);
        const auto header = cooked(true, "VanityIcon", false, true,
                                  static_cast<std::int64_t>(payload.size()));
        WritePak(paks / "Writes_P.pak", "FSD/Content/Mod/", {
            {"BP_Writes.uasset", header}, {"BP_Writes.uexp", "xx" + payload}});
    }
    const std::string reportText =
        "--- blueprint call stack (2 frames, innermost first) ---\n"
        "#0  /Game/UI/Slot.Slot_C:SetTypeIcon\n"
        "#1  /Game/UI/Vanity.Vanity_C:ExecuteUbergraph_Vanity\n"
        "       local  CallFunc_GetFSDGameData_ReturnValue = BP_GameData_C'BP_GameData_C_123' @0x1234\n"
        "       local  CallFunc_GetVanityCategoryIcon_ReturnValue = 0x7543c8 <bad>\n";
    const auto fatalSymbols = symbols::FromReport(
        "assert  : Failed to find function NewFn in BP_Child_C /Game/Maps/Example\n");
    CHECK(std::any_of(fatalSymbols.begin(), fatalSymbols.end(), [](const auto& symbol) {
        return symbol.name == "NewFn" && symbol.relevance == 3;
    }));
    const auto superSymbols = symbols::FromReport(
        "assert  : Could not find SuperStruct ModManifest_C to create EmmManifest_C\n");
    CHECK(superSymbols.size() == 2);
    const auto evidence = symbols::FromReport(reportText);
    CHECK(std::any_of(evidence.begin(), evidence.end(), [](const auto& symbol) {
        return symbol.name == "GetVanityCategoryIcon" && symbol.relevance == 3;
    }));
    CHECK(symbols::Weight(1, 100, 1) > symbols::Weight(1, 100, 90));
    CHECK(symbols::FrameRelevance(1) > symbols::FrameRelevance(3));
    CHECK(symbols::FrameRelevance(3) > symbols::FrameRelevance(8));
    const auto generic = symbols::FromReport(
        "--- blueprint call stack (3 frames) ---\n"
        "#0 /Game/A/BP_A.BP_A_C:ReceiveTick\n"
        "#1 /Game/A/BP_A.BP_A_C:ReceiveBeginPlay\n"
        "#2 /Game/A/BP_A.BP_A_C:UserConstructionScript\n");
    CHECK(generic.size() == 1 && generic[0].name == "BP_A_C");
    if (tables) {
        const auto matched = [&](const char* owner) {
            const auto query = symbols::FromReport(std::string("--- blueprint call stack (1 frame) ---\n#0  ") +
                owner + ":GetVanityCategoryIcon\n");
            const symbols::Matcher matcher(query);
            const auto hits = matcher.MatchTables(*tables, "/Game/Mod/BP_CustomCosmetics");
            for (const auto& hit : hits)
                if (query[hit.symbol].name == "GetVanityCategoryIcon") return hit;
            return symbols::Match{};
        };
        const auto exact = matched("/Game/Data/BP_GameData.BP_GameData_C");
        CHECK(exact.kind == symbols::Kind::Import && exact.qualified);
        const auto unrelated = matched("/Game/Other/Unrelated.Unrelated_C");
        CHECK(unrelated.kind == symbols::Kind::NameMap && !unrelated.qualified);

        // Two different qualified frame identities can share a short name.
        // Preserve both, but do not promote an unrelated same-name resource.
        auto duplicate = *tables;
        duplicate.names.emplace_back("/Game/Other/BP_GameData");
        auto root = duplicate.imports[0];
        root.objectName = {static_cast<std::int32_t>(duplicate.names.size() - 1), 0};
        auto owner = duplicate.imports[1]; owner.outer = -4;
        auto function = duplicate.imports[2]; function.outer = -5;
        duplicate.imports.push_back(root);
        duplicate.imports.push_back(owner);
        duplicate.imports.push_back(function);
        const auto query = symbols::FromReport(
            "--- blueprint call stack (2 frames) ---\n"
            "#0 /Game/Data/BP_GameData.BP_GameData_C:GetVanityCategoryIcon\n"
            "#1 /Game/Other/BP_GameData.BP_GameData_C:GetVanityCategoryIcon\n");
        const auto matches = symbols::Matcher(query).MatchTables(duplicate, "/Game/Mod/BP_CustomCosmetics");
        std::set<std::string> identities;
        for (const auto& match : matches)
            if (query[match.symbol].name == "GetVanityCategoryIcon" &&
                match.qualified && match.kind == symbols::Kind::Import)
                identities.insert(match.identity);
        CHECK(identities.size() == 2);
        CHECK(identities.contains("/Game/Data/BP_GameData.BP_GameData_C.GetVanityCategoryIcon"));
        CHECK(identities.contains("/Game/Other/BP_GameData.BP_GameData_C.GetVanityCategoryIcon"));
        // A definition must not disappear merely because a different
        // qualified class with the same short name is also imported.
        auto definition = duplicate.exports[0];
        definition.objectName = duplicate.imports[1].objectName;
        duplicate.exports.push_back(definition);
        const auto bothKinds = symbols::Matcher(query).MatchTables(duplicate, "/Game/Other/BP_GameData");
        CHECK(std::any_of(bothKinds.begin(), bothKinds.end(), [&](const auto& match) {
            return query[match.symbol].name == "BP_GameData_C" && match.qualified &&
                match.kind == symbols::Kind::Export;
        }));
        CHECK(std::any_of(bothKinds.begin(), bothKinds.end(), [&](const auto& match) {
            return query[match.symbol].name == "BP_GameData_C" && match.qualified &&
                match.kind == symbols::Kind::Import;
        }));
        const auto weak = symbols::FromReport(reportText);
        const auto weakMatches = symbols::Matcher(weak).MatchTables(duplicate, "/Game/Mod/BP_CustomCosmetics");
        CHECK(std::any_of(weakMatches.begin(), weakMatches.end(), [&](const auto& match) {
            return weak[match.symbol].name == "GetVanityCategoryIcon" && !match.qualified &&
                match.type == "ambiguous";
        }));
    }
    const auto staticReport = analyse("static.txt", reportText.c_str());
    CHECK(has(staticReport, "--- static Blueprint symbol evidence"));
    CHECK(has(staticReport, "analysis.mode             : ue4_27_resource_maps"));
    CHECK(has(staticReport, "symbol_match[1].package : fsd/content/mod/bp_customcosmetics"));
    CHECK(has(staticReport, "symbol_match[1].name    : GetVanityCategoryIcon"));
    CHECK(has(staticReport, "symbol_match[1].evidence: resolved_import"));
    CHECK(has(staticReport, "symbol_match[1].identity: /Game/Data/BP_GameData.BP_GameData_C.GetVanityCategoryIcon"));
    CHECK(has(staticReport, "name_map_only_headers=1"));
    CHECK(!has(staticReport, "evidence: name_map"));
    CHECK(!has(staticReport, "name    : GetVanityCategoryIconExtra"));
    CHECK(has(staticReport, "verification.causation    : not_established"));
    CHECK(has(staticReport, "write_scan.related_writes     : 3"));
    CHECK(has(staticReport, "write_scan.listed_groups  : 2"));
    CHECK(has(staticReport, "write_scan.represented_assignments : 3"));
    CHECK(has(staticReport, "static_write[1].receiver      : explicit_context_unknown_instance"));
    CHECK(has(staticReport, "static_write[2].receiver      : current_object"));
    CHECK(has(staticReport, "static_write[2].memory_offset : 0; disk_offset=0; occurrences=2"));
    CHECK(has(staticReport, "static_mod_evidence.total : 0"));
    CHECK(has(staticReport, "static_write[1].property_owner: /Game/Data/BP_GameData.BP_GameData_C"));
    CHECK(has(staticReport, "static_write[1].property      : VanityIcon"));
    CHECK(has(staticReport, "static_write[1].memory_offset : 22"));
    CHECK(staticReport.find("--- static Blueprint symbol evidence") ==
          staticReport.rfind("--- static Blueprint symbol evidence"));
    // Independent scans of the same input must produce equivalent evidence.
    const auto warm = analyse("static-repeat.txt", reportText.c_str());
    const auto evidenceOnly = [](const std::string& report) {
        const auto start = report.find("--- static Blueprint symbol evidence");
        if (start == std::string::npos) return std::string{};
        std::istringstream input(report.substr(start));
        std::string result, line;
        while (std::getline(input, line)) {
            // Another analysis section may follow; it is not part of this test.
            if (line.starts_with("--- ") && !line.starts_with("--- static Blueprint")) break;
            result += line + "\n";
        }
        return result;
    };
    CHECK(!evidenceOnly(staticReport).empty());
    CHECK(evidenceOnly(warm) == evidenceOnly(staticReport));
    // A different crash must not inherit the previous crash's class filter.
    const std::string differentReport =
        "--- blueprint call stack (1 frame) ---\n"
        "#0  /Game/Other/Unrelated.Unrelated_C:ConfigureCosmetics\n";
    const auto different = analyse("static-different.txt", differentReport.c_str());
    CHECK(has(different, "write_scan.related_writes     : 0"));
    CHECK(has(different, "write_scan.verdict        : none_found_in_direct_assignments"));
    CHECK(has(different, "by-ref struct/array operations"));
    CHECK(has(different, "out-parameters, data assets and DataTable rows"));
    CHECK(!has(different, "static_write[1].property      : VanityIcon"));
    const std::string frameReport =
        "--- blueprint call stack (1 frame) ---\n"
        "#0  /Game/Mod/BP_Writes.BP_CustomCosmetics_C:ConfigureCosmetics\n"
        "     offset : 0x0000 / 0x0038   EX_LetObj\n";
    const auto frames = symbols::FrameInstructions(frameReport);
    CHECK(frames.size() == 1 && frames[0].offset == 0 && frames[0].scriptSize == 56);
    const auto mapped = analyse("static-mapped.txt", frameReport.c_str());
    CHECK(has(mapped, "frame_map.candidate_copies : 1"));
    CHECK(has(mapped, "frame_map.coverage        : inspected_mod_pak_copies"));
    CHECK(has(mapped, "frame_map.functions_attempted : 1"));
    CHECK(has(mapped, "frame_map[1].disk_offset   : 0"));
    CHECK(has(mapped, "frame_map[1].ownership : physical_pak_only"));
    CHECK(has(mapped, "frame_map[1].verification  : matching_identity_size_opcode_not_loaded_copy_proof"));
    auto wrong = frameReport;
    wrong.replace(wrong.find("EX_LetObj"), 9, "EX_Jump");
    const auto rejectedMapping = analyse("static-wrong-opcode.txt", wrong.c_str());
    CHECK(has(rejectedMapping, "frame_map.candidate_copies : 0"));
    // Real-shaped merged PAK and independent v1 provenance. Only the
    // header provider receives qualified resource-map evidence, not the
    // sidecar provider or a generated input.
    {
        std::string writeHeader, writePayload;
        {
            pak::Reader source(paks / "Writes_P.pak");
            const auto header = source.Read("fsd/content/mod/bp_writes.uasset");
            const auto payload = source.Read("fsd/content/mod/bp_writes.uexp");
            CHECK(!header.empty() && !payload.empty());
            writeHeader.assign(header.begin(), header.end());
            writePayload.assign(payload.begin(), payload.end());
        }
        fs::remove(paks / "Writes_P.pak");
        const auto merged = paks / "mods_P.pak";
        WritePak(merged, "FSD/Content/Mod/", {
            {"BP_Owned.uasset", validPackage},
            {"BP_OwnedAgain.uasset", validPackage},
            {"BP_Mixed.uasset", validPackage}, {"BP_Mixed.uexp", "sidecar"},
            {"BP_Writes.uasset", writeHeader}, {"BP_Writes.uexp", writePayload}});
        using nlohmann::json;
        auto manifest = json::parse(R"({"schema_version":1,"producer":"mintfixed","generated_unix_ms":123,"captured_after_successful_install":true,"source_mods":[{"integration_order":0,"name":"Winning mod","provider":"file","modio_mod_id":null,"modio_file_id":null},{"integration_order":1,"name":"Overwritten mod","provider":"file","modio_mod_id":null,"modio_file_id":null}],"packages":[]})");
        const auto ms = mintfixed::FileModifiedUnixMs(merged);
        CHECK(ms.has_value());
        manifest["installed_pak"] = {{"path", shared::PathUtf8(merged)}, {"exists", true},
            {"byte_size", fs::file_size(merged)}, {"modified_unix_ms", ms.value_or(0ULL)}};
        for (const std::string key : {"fsd/content/mod/bp_owned", "fsd/content/mod/bp_ownedagain",
                                     "fsd/content/mod/bp_mixed", "fsd/content/mod/bp_writes"}) {
            const bool generated = key.ends_with("bp_writes");
            const bool mixed = key.ends_with("bp_mixed");
            json files = json::object();
            const auto fileRecord = [&](int order) -> json {
                if (generated) return {{"effective_provider", {{"kind", "generated"}}},
                                       {"candidates", {{"1", "generated_input"}}}};
                return {{"effective_provider", {{"kind", "mod"}, {"integration_order", order}}},
                        {"candidates", {{std::to_string(order), "won"},
                                        {std::to_string(1 - order), "overwritten"}}}};
            };
            files[key + ".uasset"] = fileRecord(0);
            if (generated || mixed) files[key + ".uexp"] = fileRecord(1);
            manifest["packages"].push_back({{"package", key},
                {"status", generated ? "generated" : mixed ? "mixed" : "effective"},
                {"effective_mod_order", generated || mixed ? json(nullptr) : json(0)},
                {"files", files}});
        }
        const auto directory = exe.parent_path() / "mintfixed-bpcrash";
        fs::create_directories(directory);
        { std::ofstream out(directory / "package_ownership.json"); out << manifest.dump(); }
        CHECK(mintfixed::LoadOwnership(exe).valid);
        const auto reportWithFrame = reportText +
            "#2  /Game/Mod/BP_Writes.BP_CustomCosmetics_C:ConfigureCosmetics\n"
            "     offset : 0x0000 / 0x0038   EX_LetObj\n"
            "#3  /Game/Data/BP_GameData.BP_GameData_C:GetVanityCategoryIcon\n";
        const auto owned = analyse("static-owned.txt", reportWithFrame.c_str());
        CHECK(has(owned, "analysis.ownership        : verified_current_installation"));
        CHECK(has(owned, "static_mod_evidence.resolved_import.total : 1"));
        CHECK(has(owned, "static_mod_evidence.resolved_import[1].mod : Winning mod (integration_order=0)"));
        CHECK(!has(owned, "static_mod_evidence.resolved_import[2].mod"));
        CHECK(has(owned, "fsd/content/mod/bp_mixed; mixed_header_provider"));
        CHECK(!has(owned, "static_mod_rank"));
        // The second mod is overwritten for ordinary packages, but wins
        // the mixed sidecar and is a generated input elsewhere.
        CHECK(has(owned, "file[uexp].provider : mod Overwritten mod (integration_order=1)"));
        CHECK(has(owned, "possible_source : Overwritten mod (integration_order=1; generated_input)"));
        CHECK(!has(owned, ".mod       : Overwritten mod"));
        CHECK(has(owned, "static_mod_evidence.resolved_import[1].packages.total : 3"));
        CHECK(has(owned, "generated_packages.total  : 1"));
        CHECK(has(owned, "generated_match[1].package : fsd/content/mod/bp_writes"));
        CHECK(has(owned, "generated_match[1].ownership : generated"));
        CHECK(has(owned, "ownership : mixed"));
        CHECK(has(owned, "generated_write[1].receiver      : explicit_context_unknown_instance"));
        CHECK(has(owned, "write_scan.listed_groups  : 0"));
        CHECK(has(owned, "write_scan.generated_groups : 2"));
        CHECK(has(owned, "frame_map[1].ownership : generated"));
        CHECK(!has(owned, "frame_map[1].mod"));
        const auto ownedWarm = analyse("static-owned-warm.txt", reportWithFrame.c_str());
        CHECK(evidenceOnly(ownedWarm) == evidenceOnly(owned));

        // Exercise the same ledger in the legacy Mintfixed and compatibility
        // sections. A third, unrecorded source remains a possible source,
        // but the two recorded providers must not be repeated in modLines.
        manifest["source_mods"].push_back({{"integration_order", 2},
            {"name", "Unrecorded source"}, {"provider", "file"},
            {"modio_mod_id", nullptr}, {"modio_file_id", nullptr}});
        { std::ofstream out(directory / "package_ownership.json"); out << manifest.dump(); }
        json legacy = {{"schema_version", 2}, {"producer", "mintfixed"},
            {"generated_unix_ms", 123}, {"captured_after_successful_install", true},
            {"installed_pak", manifest["installed_pak"]}, {"installed_mods", json::array()}};
        for (int i = 0; i < 3; ++i) {
            json indexed = json::array({"FSD/Content/Mod/BP_Mixed.uasset"});
            if (i == 1) indexed.push_back("FSD/Content/Mod/BP_Writes.uasset");
            legacy["installed_mods"].push_back({
                {"name", manifest["source_mods"][i]["name"]}, {"provider", "file"},
                {"integration_order", i}, {"archive_type", "pak_or_unknown"},
                {"archive", {{"path", shared::PathUtf8(temp / ("source" + std::to_string(i) + ".pak"))},
                    {"exists", false}, {"byte_size", 0}, {"modified_unix_ms", nullptr}}},
                {"archive_index", {{"status", "complete"}, {"paks", json::array({
                    {{"member", nullptr}, {"complete", true}, {"packages", indexed}}
                })}}}
            });
        }
        const auto contextPath = directory / "crash_context.json";
        { std::ofstream out(contextPath); out << legacy.dump(); }
        const auto loaded = mintfixed::Load(exe);
        CHECK(loaded.valid && mintfixed::LoadOwnership(exe, &loaded.context).valid);
        const std::string native =
            "time    : 2026-11-15 18:20:46\n"
            "--- native context ---\n"
            "module  : 0x00007FF700000000  size 0x10000\n"
            "rip     : 0x00007FF700001000  (+0x1000)\n"
            "bytes   : 41 75 CC 18 7D 13 48 6B C8 58 49 8B 40 10 48 8B\n";
        {
            std::ofstream log(exe.parent_path() / "bitfix.txt");
            log << "2026-11-15 18:00:31.878541500 [INFO] <bitfix:24>:bitfix v0.1.0-7cd8ee9 loaded\n"
                << "2026-11-15 18:00:31.901697300 [INFO] <bitfix:291>:calling patcher cap/1: on 7FF700001000\n"
                << "2026-11-15 18:00:31.901714700 [INFO] <bitfix:142>:writing 75 to 7FF700001001\n"
                << "2026-11-15 18:00:31.902662600 [INFO] <bitfix:80>:done executing\n";
        }
        const auto legacyReport = [&](const char* child) {
            return native + "assert  : Could not find SuperStruct MissingParent_C to create " + child + "\n"
                "--- blueprint call stack (2 frames) ---\n"
                "#0 /Game/Mod/BP_Mixed.BP_CustomCosmetics_C:ConfigureCosmetics\n"
                "#1 /Game/Mod/BP_Writes.BP_CustomCosmetics_C:ConfigureCosmetics\n";
        };
        const auto legacyMixed = analyse("legacy-mixed.txt", legacyReport("BP_Mixed_C").c_str());
        CHECK(has(legacyMixed, "asset[1].ownership        : mixed"));
        CHECK(has(legacyMixed, "asset[1].source_pak_hits  : 3"));
        CHECK(has(legacyMixed, "asset[1].file[uasset].provider : mod Winning mod (integration_order=0)"));
        CHECK(has(legacyMixed, "asset[1].file[uexp].provider : mod Overwritten mod (integration_order=1)"));
        CHECK(has(legacyMixed, "asset[2].ownership        : generated"));
        CHECK(has(legacyMixed, "asset[2].source_pak_hits  : 1"));
        CHECK(has(legacyMixed, "asset[2].file[uasset].possible_source : Overwritten mod (integration_order=1; generated_input)"));
        CHECK(has(legacyMixed, "child[1].ownership   : mixed"));
        CHECK(has(legacyMixed, "child[1].file[uasset].provider : mod Winning mod (integration_order=0)"));
        CHECK(has(legacyMixed, "child[1].file[uexp].provider : mod Overwritten mod (integration_order=1)"));
        CHECK(has(legacyMixed, "child[1].additional_source.total : 1"));
        CHECK(has(legacyMixed, "child[1].additional_source[1] : Unrecorded source (integration_order=2)"));
        CHECK(!has(legacyMixed, "child[1].additional_source[2]"));
        const auto legacyGenerated = analyse("legacy-generated.txt", legacyReport("BP_Writes_C").c_str());
        CHECK(has(legacyGenerated, "child[1].ownership   : generated"));
        CHECK(has(legacyGenerated, "child[1].file[uasset].provider : generated"));
        CHECK(has(legacyGenerated, "child[1].file[uasset].possible_source : Overwritten mod (integration_order=1; generated_input)"));
        CHECK(has(legacyGenerated, "child[1].additional_source.total : 0"));
        const auto checkOrder = [&](const std::string& result, bool enabled) {
            const auto mint = result.find("--- mintfixed mod attribution");
            const auto compat = result.find("--- blueprint compatibility");
            const auto bitfix = result.find("--- bitfix patches");
            const auto stat = result.find("--- static Blueprint symbol evidence");
            CHECK(mint != std::string::npos && mint < compat && compat < bitfix && bitfix != std::string::npos);
            CHECK(enabled ? bitfix < stat && stat != std::string::npos : stat == std::string::npos);
        };
        checkOrder(legacyMixed, true);
        const auto legacyOff = temp / "legacy-static-off.txt";
        { std::ofstream(legacyOff) << legacyReport("BP_Mixed_C"); }
        CHECK(triage::AppendTo(legacyOff, exe, {}));
        {
            std::ifstream in(legacyOff);
            const std::string result((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            checkOrder(result, false);
        }
        // Bitfix must still run when the bounded asset reader refuses a
        // report, regardless of the experimental setting. Repeating triage
        // must not append a second Bitfix section.
        for (const bool enabled : {false, true}) {
            const auto oversized = temp / (enabled ? "large-static-on.txt" : "large-static-off.txt");
            {
                std::ofstream out(oversized, std::ios::binary);
                out << legacyReport("BP_Mixed_C");
                const std::string padding(1023, 'x');
                for (int i = 0; i < 16 * 1024 + 1; ++i) out << padding << '\n';
            }
            CHECK(triage::AppendTo(oversized, exe, {}, enabled));
            CHECK(triage::AppendTo(oversized, exe, {}, enabled));
            std::ifstream in(oversized, std::ios::binary);
            const std::string result((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            const auto bitfix = result.find("--- bitfix patches");
            CHECK(bitfix != std::string::npos);
            if (bitfix != std::string::npos)
                CHECK(result.find("--- bitfix patches", bitfix + 1) == std::string::npos);
            CHECK(has(result, "observed: cap/1 wrote 1 of the 16 bytes"));
            CHECK(!has(result, "--- mintfixed mod attribution"));
            CHECK(!has(result, "--- blueprint compatibility"));
            CHECK(!has(result, "--- static Blueprint symbol evidence"));
        }
        fs::remove(exe.parent_path() / "bitfix.txt");

        // Deterministically expire the scan after the first merged header
        // (BP_Mixed). Collected evidence must still be grouped and printed.
        {
            analysis::ScanHooks hooks;
            int checks = 0;
            hooks.stopBeforeHeader = [&](const fs::path& path) {
                return path == merged && ++checks == 2;
            };
            const auto timed = temp / "static-mid-timeout.txt";
            { std::ofstream(timed) << reportWithFrame; }
            CHECK(analysis::AppendTo(timed, exe, {}, true, std::chrono::seconds(5), &hooks));
            std::ifstream in(timed);
            const std::string result((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            CHECK(checks == 2);
            CHECK(has(result, "analysis.coverage         : capped_time"));
            CHECK(has(result, "static_mod_evidence.coverage : capped_time"));
            CHECK(has(result, "analysis.deadline        : capped_time"));
            CHECK(has(result, "write_scan.coverage       : capped_time"));
            CHECK(has(result, "static_mod_evidence.resolved_import.total : 1"));
            CHECK(has(result, "fsd/content/mod/bp_mixed; mixed_header_provider"));
            CHECK(has(result, "possible_source.coverage : capped_time"));
            const auto staticPart = evidenceOnly(result);
            CHECK(has(staticPart, "additional_source.total : 1"));
            CHECK(has(staticPart, "additional_source : Unrecorded source (integration_order=2)"));
        }
        fs::remove(contextPath);
        // Alter the stamp at the archive commit boundary, not by racing a
        // worker thread. Neither resource evidence nor frame mapping survives.
        {
            const auto originalStamp = fs::last_write_time(merged);
            const auto originalSize = fs::file_size(merged);
            analysis::ScanHooks hooks;
            hooks.beforeResourceVerify = [&](const fs::path& path) {
                if (path == merged) {
                    std::ofstream out(path, std::ios::binary | std::ios::app);
                    out.put('X');
                    out.close();
                    CHECK(static_cast<bool>(out));
                }
            };
            const auto changed = temp / "static-changed-pak.txt";
            { std::ofstream(changed) << reportWithFrame; }
            CHECK(analysis::AppendTo(changed, exe, {}, true, std::chrono::seconds(5), &hooks));
            fs::resize_file(merged, originalSize);
            fs::last_write_time(merged, originalStamp);
            std::ifstream in(changed);
            const std::string result((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            CHECK(has(result, "analysis.paks_changed_or_unverified : 1"));
            CHECK(has(result, "analysis.headers_discarded : 4"));
            CHECK(has(result, "analysis.headers_not_parsed : 4"));
            CHECK(has(result, "static_mod_evidence.resolved_import.total : 0"));
            CHECK(has(result, "write_scan.related_writes     : 0"));
            CHECK(has(result, "frame_map.candidate_copies : 0"));
            CHECK(has(result, "frame_map.paks_changed_or_unverified : 1"));
            CHECK(has(result, "frame_map.paks_unreadable : 0"));
            CHECK(has(result, "frame_map.discarded_copies : 1"));
        }

        // Exceed the display limits for generated packages and assignments.
        // Every discovered group contributes to totals, not necessarily display.
        manifest["source_mods"] = json::array();
        manifest["packages"] = json::array();
        std::vector<PakFile> manyFiles;
        for (int i = 0; i < 25; ++i) {
            const bool isGenerated = i >= 18;
            const auto name = "BP_Many" + std::to_string(i);
            const auto key = "fsd/content/mod/" + symbols::Folded(name);
            if (!isGenerated)
                manifest["source_mods"].push_back({{"integration_order", i},
                    {"name", "Owner " + std::to_string(i)}, {"provider", "file"},
                    {"modio_mod_id", nullptr}, {"modio_file_id", nullptr}});
            manyFiles.push_back({name + ".uasset", writeHeader});
            manyFiles.push_back({name + ".uexp", writePayload});
            const json record = isGenerated
                ? json{{"effective_provider", {{"kind", "generated"}}}, {"candidates", json::object()}}
                : json{{"effective_provider", {{"kind", "mod"}, {"integration_order", i}}},
                       {"candidates", {{std::to_string(i), "won"}}}};
            manifest["packages"].push_back({{"package", key},
                {"status", isGenerated ? "generated" : "effective"},
                {"effective_mod_order", isGenerated ? json(nullptr) : json(i)},
                {"files", {{key + ".uasset", record}, {key + ".uexp", record}}}});
        }
        WritePak(merged, "FSD/Content/Mod/", manyFiles);
        const auto manyMs = mintfixed::FileModifiedUnixMs(merged);
        CHECK(manyMs.has_value());
        manifest["installed_pak"] = {{"path", shared::PathUtf8(merged)}, {"exists", true},
            {"byte_size", fs::file_size(merged)}, {"modified_unix_ms", manyMs.value_or(0ULL)}};
        { std::ofstream out(directory / "package_ownership.json"); out << manifest.dump(); }
        CHECK(mintfixed::LoadOwnership(exe).valid);
        const auto qualifiedReport = reportText +
            "#2 /Game/Data/BP_GameData.BP_GameData_C:GetVanityCategoryIcon\n";
        const auto full = analyse("static-all.txt", qualifiedReport.c_str());
        CHECK(!has(full, "static_mod_rank"));
        CHECK(has(full, "static_mod_evidence.resolved_import.total : 18"));
        CHECK(has(full, "static_mod_evidence.resolved_import.omitted : 3"));
        CHECK(!has(full, "static_mod_evidence.resolved_import[16].mod"));
        CHECK(has(full, "symbol_match[15].package : "));
        CHECK(!has(full, "symbol_match[16].package : "));
        CHECK(has(full, "generated_packages.total  : 7"));
        CHECK(has(full, "generated_match.omitted   : 2"));
        CHECK(!has(full, "generated_match[6].package : "));
        CHECK(has(full, "write_scan.related_writes     : 75"));
        CHECK(has(full, "static_write.total        : 36"));
        CHECK(has(full, "static_write.omitted      : 21"));
        CHECK(has(full, "generated_write.total     : 14"));
        CHECK(has(full, "generated_write.omitted   : 6"));
        CHECK(has(full, "write_scan.listed_groups  : 15"));
        CHECK(has(full, "write_scan.generated_groups : 8"));
        CHECK(!has(full, "static_write[16].property"));
        CHECK(!has(full, "generated_write[9].property"));

        // The general assignment budget is exhausted before the exact frame
        // package (sorted last). Its independent frame pass must still map it.
        fs::remove(directory / "package_ownership.json");
        manyFiles.clear();
        for (int i = 0; i < 513; ++i) {
            const auto name = "AA_Match" + std::to_string(i);
            manyFiles.push_back({name + ".uasset", writeHeader});
            manyFiles.push_back({name + ".uexp", writePayload});
        }
        manyFiles.push_back({"ZZ_Frame.uasset", writeHeader});
        manyFiles.push_back({"ZZ_Frame.uexp", writePayload});
        WritePak(merged, "FSD/Content/Mod/", manyFiles);
        const auto starvationReport = reportText +
            "#2 /Game/Mod/ZZ_Frame.BP_CustomCosmetics_C:ConfigureCosmetics\n"
            "     offset : 0x0000 / 0x0038   EX_LetObj\n";
        const auto starved = analyse("static-frame-first.txt", starvationReport.c_str());
        CHECK(has(starved, "write_scan.coverage       : capped\n"));
        CHECK(has(starved, "write_scan.packages_attempted : 512"));
        CHECK(has(starved, "frame_map.candidate_copies : 1"));
        CHECK(has(starved, "frame_map.coverage        : inspected_mod_pak_copies"));
        CHECK(has(starved, "frame_map[1].function      : /Game/mod/zz_frame.BP_CustomCosmetics_C.ConfigureCosmetics"));
    }
    // Static analysis is opt-in. A zero budget is a deterministic deadline test.
    const auto disabled = temp / "disabled.txt";
    { std::ofstream(disabled) << reportText; }
    CHECK(triage::AppendTo(disabled, exe, {}));
    {
        std::ifstream in(disabled);
        const std::string report((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(!has(report, "--- static Blueprint symbol evidence"));
        CHECK(has(report, "--- load triage"));
    }
    const auto expired = temp / "expired.txt";
    { std::ofstream(expired) << reportText; }
    CHECK(triage::AppendTo(expired, exe, {}, true, std::chrono::milliseconds(0)));
    {
        std::ifstream in(expired);
        const std::string report((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(has(report, "analysis.coverage         : capped_time"));
        CHECK(report.find("--- load triage") < report.find("--- static Blueprint symbol evidence"));
    }
    // Neither fatal nor Blueprint evidence: no compatibility/static section.
    const std::string plainCrash = analyse("plain.txt", "assert  : Assertion failed: x\n");
    CHECK(!has(plainCrash, "--- blueprint compatibility"));
}
}

/* The bitfix section: a session is tied to the crash by the module's load address, a patched byte
   the report still shows is "observed", and a patch that is only close by is a candidate. */
void TestBitfix()
{
    const auto log = [](const char* base) {
        const std::string b = base;
        return std::vector<std::string>{
            "2026-11-15 18:00:31.878541500 [INFO] <bitfix:24>:bitfix v0.1.0-7cd8ee9 loaded",
            "2026-11-15 18:00:31.901697300 [INFO] <bitfix:291>:calling patcher cap/1: on " + b + "1000",
            "2026-11-15 18:00:31.901714700 [INFO] <bitfix:142>:writing 75 to " + b + "1001",
            "2026-11-15 18:00:31.901714800 [INFO] <bitfix:142>:writing 90 to " + b + "1002",
            "2026-11-15 18:00:31.901800000 [INFO] <bitfix:291>:calling patcher late/fix: on " + b + "1002",
            "2026-11-15 18:00:31.901800100 [INFO] <bitfix:142>:writing CC to " + b + "1002",
            "2026-11-15 18:00:31.901900000 [INFO] <bitfix:291>:calling patcher pool/1: on " + b + "5000",
            "2026-11-15 18:00:31.901900100 [INFO] <bitfix:142>:writing 00 to " + b + "5010",
            "2026-11-15 18:00:31.902000000 [INFO] <bitfix:291>:calling patcher far/1: on " + b + "9000",
            "2026-11-15 18:00:31.902000100 [INFO] <bitfix:142>:writing 00 to " + b + "9000",
            "2026-11-15 18:00:31.902662600 [INFO] <bitfix:80>:done executing",
        };
    };
    const auto report = [](const char* rip, const char* bytes) {
        return std::vector<std::string>{
            "time    : 2026-11-15 18:20:46",
            "--- native context ---",
            "module  : 0x00007FF700000000  size 0x10000",
            std::string("rip     : 0x00007FF70000") + rip + "  (+0x" + rip + ")",
            std::string("bytes   : ") + bytes,
            "stack   : (raw fallback -- read the call stack below instead)",
            "          +2000 +5000 +0",
            "",
        };
    };
    const char* at = "41 75 CC 18 7D 13 48 6B C8 58 49 8B 40 10 48 8B";

    // On the patch: `cap` wrote 0x75 and it is still there; its 0x90 was overwritten by `late`, whose 0xCC is.
    std::string s = bitfix::Section(report("1000", at), log("7FF70000"));
    CHECK(s.find("session : 2026-11-15 18:00:31  bitfix v0.1.0-7cd8ee9, 4 patches ran, 4 bytes written") != std::string::npos);
    CHECK(s.find("observed: cap/1 wrote 1 of the 16 bytes") != std::string::npos);
    CHECK(s.find("observed: late/fix wrote 1 of the 16 bytes") != std::string::npos);
    CHECK(s.find("frame   : pool/1 patched +0x5010, beside stack entry 1 (+0x5000)") != std::string::npos);
    CHECK(s.find("far/1") == std::string::npos);
    CHECK(s.find("verdict : the crash is on code a bitfix script rewrote") != std::string::npos);

    // Same address, but the crash shows the original bytes: written, not observed.
    s = bitfix::Section(report("1000", "41 74 40 18"), log("7FF70000"));
    CHECK(s.find("observed:") == std::string::npos);
    CHECK(s.find("changed : cap/1 wrote 1 of the bytes") != std::string::npos);

    // Next to a patch is a candidate, and away from all of them is a clean bill.
    s = bitfix::Section(report("1080", at), log("7FF70000"));
    CHECK(s.find("near    : cap/1 patched +0x1001, 0x7F bytes from the crash address") != std::string::npos);
    CHECK(s.find("candidates, not causes") != std::string::npos);
    auto quiet = report("3000", at);
    quiet[6] = "          +2000 +0";
    CHECK(bitfix::Section(quiet, log("7FF70000")).find("verdict : no bitfix patch is at or near") != std::string::npos);

    // A session at another load address, or one that started after the crash, is another process's.
    CHECK(bitfix::Section(report("1000", at), log("7FF60000")).empty());
    auto later = log("7FF70000");
    for (auto& line : later) line.replace(0, 10, "2026-11-16");
    CHECK(bitfix::Section(report("1000", at), later).empty());
    // And a newer session that wrote nothing means the older one's patches were gone by then.
    auto idle = log("7FF70000");
    idle.push_back("2026-11-15 18:10:00.000000000 [INFO] <bitfix:24>:bitfix v0.1.0-7cd8ee9 loaded");
    CHECK(bitfix::Section(report("1000", at), idle).empty());
    // No native context, no section.
    CHECK(bitfix::Section({ "time    : 2026-11-15 18:20:46" }, log("7FF70000")).empty());
    std::printf("bitfix ok\n");
}


void TestStaticBytecode()
{
    using namespace bpc;
    package::Tables tables;
    tables.names = {"None", "Texture", "SomeLocal", "Owner"};
    tables.exports.resize(1);
    tables.exports[0].objectName = {3, 0};
    tables.editorFiltered = true;
    const auto path = [](std::string& data, std::int32_t name) {
        Put<std::int32_t>(data, 1);
        Put<std::int32_t>(data, name);
        Put<std::int32_t>(data, 0);
        Put<std::int32_t>(data, 1);
    };
    std::string script;
    script.push_back(0x5f); // LetObj
    script.push_back(0x01); path(script, 1); // InstanceVariable
    script.push_back(0x2a); // NoObject
    script.push_back(0x14); // LetBool
    script.push_back(0x00); path(script, 2); // LocalVariable
    script.push_back(0x27); // True
    script.push_back(0x21); // NameConst (8 disk, 12 memory)
    Put<std::int32_t>(script, 1); Put<std::int32_t>(script, 0);
    script.push_back(0x20); Put<std::int32_t>(script, 1); // ObjectConst
    script.push_back(0x6a); // InstrumentationEvent
    script.push_back(0x53);
    const auto span = [](const std::string& s) { return std::span<const char>(s.data(), s.size()); };
    constexpr std::size_t memorySize = 11 + 11 + 13 + 9 + 2 + 1;
    auto decoded = bytecode::Walker(span(script), tables, memorySize).Run();
    CHECK(decoded.complete && decoded.writes.size() == 1);
    if (!decoded.writes.empty()) {
        CHECK(decoded.writes[0].destination.field.segments[0] == "Texture");
        CHECK(decoded.writes[0].memoryOffset == 0);
        CHECK(decoded.writes[0].destination.receiver == bytecode::Receiver::CurrentObject);
    }
    const auto* name = bytecode::AtMemoryOffset(decoded, 22);
    CHECK(name && name->opcode == 0x21 && name->diskOffset == 38);
    CHECK(!bytecode::AtMemoryOffset(decoded, 23));
    CHECK(!bytecode::Walker(span(script), tables, memorySize - 1).Run().complete);
    for (std::size_t i = 0; i < script.size(); ++i)
        CHECK(!bytecode::Walker(span(script).first(i), tables, memorySize).Run().complete);
    auto malformed = script;
    malformed.back() = static_cast<char>(0xff);
    auto failed = bytecode::Walker(span(malformed), tables, memorySize).Run();
    CHECK(!failed.complete && failed.writes.empty() && failed.expressions.empty());
    // Tagged cooked function with one FProperty definition and a strict trailer.
    std::string payload;
    const auto i32 = [&](std::int32_t n) { Put<std::int32_t>(payload, n); };
    i32(0); i32(0); // None tag
    i32(0); // no GUID
    i32(0); // super
    i32(0); // children
    i32(0); // properties
    i32(static_cast<std::int32_t>(memorySize));
    i32(static_cast<std::int32_t>(script.size()));
    payload += script;
    i32(0); i32(0); i32(0); // flags, event graph, offset
    auto view = bytecode::FunctionReader(span(payload), tables).ReadScript();
    CHECK(view && view->memorySize == memorySize && view->bytes.size() == script.size());
    if (view) CHECK(bytecode::Walker(view->bytes, tables, view->memorySize).Run().complete);
    payload.push_back(0);
    CHECK(!bytecode::FunctionReader(span(payload), tables).ReadScript());
    payload.pop_back();
    tables.names[0] = "none";
    CHECK(bytecode::FunctionReader(span(payload), tables).ReadScript());
    // A real FProperty descriptor with a mixed-case name-map entry.
    // Name() folds type names before dispatch; all six integer variants must work.
    for (const auto* type : {"Int8Property", "Int16Property", "Int64Property",
                             "UInt16Property", "UInt32Property", "UInt64Property"}) {
        tables.names.push_back(type);
        std::string property;
        Put<std::int32_t>(property, static_cast<std::int32_t>(tables.names.size() - 1));
        Put<std::int32_t>(property, 0); // type FName
        Put<std::int32_t>(property, 2); Put<std::int32_t>(property, 0); // name
        property.append(4 + 4 + 4 + 8 + 2, '\0');
        property.append(8 + 1, '\0'); // rep-notify FName and condition
        auto withProperty = payload;
        withProperty[20] = 1; // property count, little endian
        withProperty.insert(24, property);
        CHECK(bytecode::FunctionReader(span(withProperty), tables).ReadScript());
        tables.names.pop_back();
    }
    tables.unversionedProperties = true;
    CHECK(!bytecode::FunctionReader(span(payload), tables).ReadScript());
    tables.names[1] = std::string(4097, 'X');
    CHECK(!bytecode::Walker(span(script), tables, memorySize).Run().complete);
}


void TestReportPrivacy()
{
    using shared::RedactReportText;
    CHECK(RedactReportText(R"(C:\Users\Full Name\Private 123\My Name.pak)") == "***");
    CHECK(RedactReportText("Z:/home/deck/private folder/secret.pak") == "***");
    CHECK(RedactReportText(R"(\\server\personal share\secret.pak)") == "***");
    CHECK(RedactReportText(R"(\\?\C:\Users\Private\file.pak)") == "***");
    CHECK(RedactReportText("/home/deck/Private Folder/secret.pak") == "***");
    CHECK(RedactReportText("file:///home/deck/secret.pak") == "***");
    CHECK(RedactReportText(R"(assert  : Fatal error: [File:C:\Build Private\Source.cpp] [Line: 3159] Could not find SuperStruct X to create Y)") ==
          "assert  : Fatal error: [File:***] [Line: 3159] Could not find SuperStruct X to create Y");
    CHECK(RedactReportText("assert  : [File:Unknown] [Line: 1] Failed to find function F") ==
          "assert  : [File:Unknown] [Line: 1] Failed to find function F");
    CHECK(RedactReportText(R"(local = "C:\Users\Private\file.txt")") == R"(local = "***")");
    CHECK(RedactReportText("#0 /Game/A/B.B_C:ExecuteUbergraph\n/Engine/Transient\n/Script/CoreUObject\n/Plugin/Asset\nhttps://mod.io/g/drg/m/example\n../../../FSD/Content/A.uasset") ==
          "#0 /Game/A/B.B_C:ExecuteUbergraph\n/Engine/Transient\n/Script/CoreUObject\n/Plugin/Asset\nhttps://mod.io/g/drg/m/example\n../../../FSD/Content/A.uasset");
    CHECK(RedactReportText("C:/private\nD:/other\nnative context") == "***\n***\nnative context");
    CHECK(RedactReportText("X:/") == "***");
    CHECK(RedactReportText(R"(C:Private\secret.pak)") == "***");
    CHECK(RedactReportText(R"(\Private\secret.pak)") == "***");
    CHECK(RedactReportText(R"(%USERPROFILE%\secret.pak)") == "***");
    CHECK(RedactReportText("~/private name/secret.pak") == "***");
    CHECK(RedactReportText("$HOME/private/secret.pak") == "***");
    CHECK(RedactReportText("|C:/private") == "|***");
    CHECK(RedactReportText("[File:Unknown] assertion failed") == "[File:Unknown] assertion failed");
    CHECK(RedactReportText(R"(value = "C:\secret.pak"; next = 7)") == R"(value = "***"; next = 7)");
    const auto fsError = std::filesystem::filesystem_error(
        "cannot open", std::filesystem::path("secret relative filename.pak"),
        std::make_error_code(std::errc::permission_denied));
    CHECK(shared::ReportError(fsError).find("secret relative filename") == std::string::npos);
    CHECK(triage::PackageOf(R"(C:\Private\FSD\Content\M\BP.uasset)", "FSD") == "/Game/M/BP");
    CHECK(triage::PackageOf("C:/Private/NotFSD/Content/M/BP.uasset", "FSD") ==
          "C:/Private/NotFSD/Content/M/BP.uasset");
    CHECK(RedactReportText("[File:X] [Line: 1]") == "[File:*] [Line: 1]");
    CHECK(RedactReportText("Skins // Pack") == "Skins // Pack");
    CHECK(RedactReportText("//server/share/secret.pak") == "***");
    CHECK(RedactReportText("#0 /Data/Foo/BP_A.BP_A_C:ExecuteUbergraph_BP_A") ==
          "#0 /Data/Foo/BP_A.BP_A_C:ExecuteUbergraph_BP_A");
    CHECK(RedactReportText("/Run/Foo /App/Bar /Niagara/Foo.Foo") == "/Run/Foo /App/Bar /Niagara/Foo.Foo");
    CHECK(RedactReportText("x*D:/SteamLibrary/secret.pak") == "x****");
    CHECK(RedactReportText("path.E:/Games/secret.pak") == "path.***");
    CHECK(RedactReportText("Script Msg:/Game/Foo/BP_A.BP_A_C") ==
          "Script Msg:/Game/Foo/BP_A.BP_A_C");
    CHECK(RedactReportText("Error:/Game/Foo.Foo") == "Error:/Game/Foo.Foo");
    CHECK(RedactReportText(R"(Pickaxe:\Parts)") == R"(Pickaxe:\Parts)");
    CHECK(RedactReportText("1D:/Game/Foo") == "1D:/Game/Foo");
    CHECK(RedactReportText(R"(path.E:\Games\secret.pak)") == "path.***");
    CHECK(RedactReportText(R"(path: \Private\secret.pak)") == "path: ***");
    CHECK(RedactReportText(R"(path:\\host\share\secret.pak)") == "path:***");
    CHECK(RedactReportText("%APPDATA%/secret.pak") == "***");
    CHECK(RedactReportText("%LOCALAPPDATA%/secret.pak") == "***");
    CHECK(RedactReportText("https://mod.io/g/drg/m/example") == "https://mod.io/g/drg/m/example");
    CHECK(shared::ReportError(fsError).find("cannot open") != std::string::npos);

    const shared::ReportPaths paths(std::filesystem::path("C:/Full Name/FSD"));
    CHECK(paths.Text("C:/Full Name/FSD/Content/Paks/mods_P.pak") == "Content/Paks/mods_P.pak");
    CHECK(paths.Text(R"(c:\full name\fsd\Mods\Foo\Foo_P.pak)") == "Mods/Foo/Foo_P.pak");
    CHECK(paths.Text("C:/Full Name/FSD/Content/Paks/FSD-WindowsNoEditor.pak") ==
          "Content/Paks/FSD-WindowsNoEditor.pak");
    CHECK(paths.Text("C:/Full Name/FSD-other/private/Foo_P.pak") == "Foo_P.pak");
    CHECK(paths.Text("C:/Full Name/FSD/../private/Foo_P.pak") == "Foo_P.pak");
    CHECK(paths.Text("/unusual/root/another archive.pak") == "another archive.pak");
    CHECK(paths.Text("C:/private/cache/abc0123456789") == "abc0123456789");
    CHECK(paths.Text("relative/name.zip") == "name.zip");
    CHECK(paths.Text("").empty());
    const shared::ReportPaths posix(std::filesystem::path("/home/deck/FSD"));
    CHECK(posix.Text("/home/deck/FSD/Mods/Foo/Foo_P.pak") == "Mods/Foo/Foo_P.pak");
    CHECK(posix.Text("/home/deck/fsd/private/Foo_P.pak") == "Foo_P.pak");

    // Exercise redaction branches, not just uniformly random bytes. The
    // generated values contain no line breaks or quote delimiters.
    constexpr const char* prefixes[] = { "C:/", R"(Z:\)", "//host/share/",
        R"(\\host\share\)", "/home/deck/", "%APPDATA%/", "%LOCALAPPDATA%/",
        "file:///mnt/", "~/", "C:private/" };
    unsigned seed = 0xDEADBEEF;
    for (unsigned trial = 0; trial < 10000; ++trial) {
        std::string leaf = "private-";
        for (unsigned j = 0, len = trial % 64; j < len; ++j) {
            seed = seed * 1664525u + 1013904223u;
            leaf += "abcdefghijklmnopqrstuvwxyz0123456789 _-"[(seed >> 16) % 39];
        }
        const std::string path = prefixes[trial % (sizeof(prefixes) / sizeof(*prefixes))] +
                                 leaf + "/file.pak";
        const std::string input = trial % 2 ?
            "assert  : [File:" + path + "] [Line: 3159] fatal message" :
            "path = " + path;
        const auto redacted = RedactReportText(input);
        CHECK(redacted.size() <= input.size());
        CHECK(redacted.find(leaf) == std::string::npos);
        CHECK(RedactReportText(redacted) == redacted);
        CHECK(redacted == (trial % 2 ?
            "assert  : [File:***] [Line: 3159] fatal message" : "path = ***"));
    }
    std::printf("report privacy ok\n");
}

/*
--no-selftest-logs, both halves in one process: the event named after our own pid is what the loader
holds while it injects us. Then the rule that keeps the report of a self-test that failed.
*/
void TestSelftestLogs()
{
    const DWORD pid = ::GetCurrentProcessId();
    HANDLE otherGame = selftest_logs::TurnOff(pid + 4);
    CHECK(selftest_logs::Wanted());
    HANDLE off = selftest_logs::TurnOff(pid);
    CHECK(!selftest_logs::Wanted());
    if (off) ::CloseHandle(off);
    if (otherGame) ::CloseHandle(otherGame);
    CHECK(selftest_logs::Wanted());

    // An elevated loader's event as the game may see it: it exists, but nobody is let in.
    ACL nobody{};
    SECURITY_DESCRIPTOR closed{};
    ::InitializeAcl(&nobody, sizeof(nobody), ACL_REVISION);
    ::InitializeSecurityDescriptor(&closed, SECURITY_DESCRIPTOR_REVISION);
    ::SetSecurityDescriptorDacl(&closed, TRUE, &nobody, FALSE);
    SECURITY_ATTRIBUTES sa{ sizeof(sa), &closed, FALSE };
    HANDLE elevated = ::CreateEventW(&sa, TRUE, FALSE, selftest_logs::EventName(pid).text);
    CHECK(elevated && !selftest_logs::Wanted());
    ::CloseHandle(elevated);

    int found = 0;
    endpoint::Resolved all;
    all.processEvent = all.processInternal = all.processLocal = &found;
    all.namePool = all.gObjects = reinterpret_cast<uint8_t*>(&found);
    CHECK(all.Complete());
    const auto failsWithout = [&](auto one) { auto r = all; r.*one = nullptr; return !r.Complete(); };
    CHECK(failsWithout(&endpoint::Resolved::processEvent));
    CHECK(failsWithout(&endpoint::Resolved::processInternal));
    CHECK(failsWithout(&endpoint::Resolved::processLocal));
    CHECK(failsWithout(&endpoint::Resolved::namePool));
    CHECK(failsWithout(&endpoint::Resolved::gObjects));
}

/* What Dump.cpp takes from the rest of the DLL. Its reports land beside this module, null being the
   exe, and no thread here has been through a Blueprint hook. */
HMODULE g_SelfModule = nullptr;
const interceptor::Frame* interceptor::Stack(int& count) { count = 0; return nullptr; }

namespace
{
    constexpr DWORD64 kNowhere = 0x10;   // the unmapped address Crash() runs into
    CONTEXT g_afterCrash;

    /* Runs behind the DLL's handler: with the report written, the test goes on where Crash() left
       off. A fault inside the report is left alone, since the report has to cope with it. */
    LONG CALLBACK GoOn(EXCEPTION_POINTERS* ep)
    {
        if (ep->ContextRecord->Rip != kNowhere) return EXCEPTION_CONTINUE_SEARCH;
        *ep->ContextRecord = g_afterCrash;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    /* Crashes with the registers and stack words that `set` fills in, all others zero, and returns
       once the report is written. The handler runs right below `stack`, over the rest of this
       frame, so nothing but the return may follow. */
    template <class Set>
    __declspec(noinline) void Crash(Set set)
    {
        static CONTEXT at;
        static volatile bool reported;
        uintptr_t stack[160]{};
        reported = false;
        ::RtlCaptureContext(&g_afterCrash);
        if (reported) return;
        reported = true;
        at = g_afterCrash;
        ::memset(&at.Rax, 0, 16 * sizeof(DWORD64));
        set(at, stack);
        at.Rsp = reinterpret_cast<DWORD64>(stack);
        at.Rip = kNowhere;
        ::RtlRestoreContext(&at, nullptr);
    }

    // The report this process has just written. Nothing of it stays on the disk.
    std::string TakeReport()
    {
        namespace fs = std::filesystem;
        wchar_t exe[MAX_PATH]{};
        ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
        const auto pid = L"_" + std::to_wstring(::GetCurrentProcessId()) + L"_";
        std::ostringstream text;
        for (const auto& file : fs::directory_iterator(fs::path(exe).parent_path()))
        {
            const auto name = file.path().filename().wstring();
            const bool report = name.starts_with(L"bpcrash_") && name.find(pid) != name.npos;
            if (report) text << std::ifstream(file.path(), std::ios::binary).rdbuf();
            if (report || name == L"bpcrash_status.txt") fs::remove(file.path());
        }
        return text.str();
    }

    /*
    The objects a crash report names, from the scan that finds the object array to the lines in the
    file. A freed object still reads like one in memory, so only the array can tell: its entry is
    null, or holds the object that took the place.
    */
    void TestCrashObjects()
    {
        using namespace ue;
        struct Item { const UObject* object; int32_t flags, cluster, serial, pad; };   // FUObjectItem
        static std::vector<Item> first(0x10000), second(0x10);
        static Item* chunks[] = { first.data(), second.data() };
        static struct { Item** chunks; void* preallocated; int32_t maxElements, numElements, maxChunks, numChunks; }
            array{ chunks, nullptr, 0x60000, 0x10010, 6, 2 };                          // FChunkedFixedUObjectArray
        // Only the DLL's scan reads the array, so its address has to escape or the optimizer drops it.
        static const void* volatile used;
        used = &array;

        static void* vtable[2]{};
        static UClass objects[8]{};
        const auto make = [&](int i, int32_t index, const char* name, int number, int cls, int outer)
        {
            objects[i].VTable = vtable;
            objects[i].Index = index;
            objects[i].Name = { static_cast<int32_t>(PutName(0x100 + i * 0x40, name)), number };
            objects[i].Class = &objects[cls];
            objects[i].Outer = outer < 0 ? nullptr : &objects[outer];
            (index < 0x10000 ? first[index] : second[index - 0x10000]).object = &objects[i];
        };
        make(0, 0, "/Game/Rock/STE_Rock", 0, 1, -1);
        make(1, 1, "STE_Rock_C", 0, 1, 0);
        make(2, 2, "Default__STE_Rock_C", 0, 1, 0);
        make(3, 3, "/Game/Maps/Cave", 0, 1, -1);
        make(4, 4, "STE_Rock_C", 8, 1, 3);           // an instance in a level
        make(5, 5, "Mesh", 0, 1, 4);                 // and a component of it
        make(6, 0x10003, "SecondChunk", 0, 1, 0);
        make(7, 6, "Freed", 0, 1, 0);
        first[4].flags = 1 << 28;                    // EInternalObjectFlags::Unreachable
        first[5].flags = 1 << 29;                    // PendingKill
        first[6].object = nullptr;                   // what FreeUObjectIndex leaves of object 7
        // Three more that read like objects: one whose index went to another, and two out of range.
        static UObject stale[] = { objects[2], objects[2], objects[2] };
        stale[1].Index = -1;
        stale[2].Index = 0x10010;

        CHECK(endpoint::TryInit() == endpoint::Progress::NotYet);   // no Blueprint function in here
        CHECK(endpoint::NumObjects() == 0x10010);
        dump::Arm();
        PVOID goOn = ::AddVectoredExceptionHandler(0, &GoOn);

        const auto at = [](const void* p) { return reinterpret_cast<uintptr_t>(p); };
        const std::string title = "--- objects in registers and on the stack ---\n";
        const auto section = [&](const std::string& report)
        {
            const auto from = report.find(title);
            return from == report.npos ? "no such section" : report.substr(from, report.find("\n\n", from) + 1 - from);
        };

        Crash([&](CONTEXT& cx, uintptr_t* sp)
        {
            cx.Rcx = at(&objects[2]);
            cx.Rdx = at(&objects[7]);
            cx.R8 = at(&stale[0]);
            cx.R9 = at(&stale[1]);
            cx.R10 = at(&stale[2]);
            cx.R11 = 0x1234;                         // unreadable
            cx.R13 = at(&objects[4]);
            sp[0] = at(&objects[2]);                 // named already
            sp[3] = at(&objects[5]);
            sp[127] = at(&objects[6]);
            sp[128] = at(&objects[3]);               // one word too far up
        });
        auto report = TakeReport();
        CHECK(section(report) == title +
              "  rcx        Default__STE_Rock_C  (STE_Rock_C, /Game/Rock/STE_Rock)\n"
              "  r13        STE_Rock_C_7  (/Game/Rock/STE_Rock:STE_Rock_C, /Game/Maps/Cave)  [unreachable]\n"
              "  rsp+0x18   Mesh  (/Game/Rock/STE_Rock:STE_Rock_C, /Game/Maps/Cave:STE_Rock_C_7)  [pending kill]\n"
              "  rsp+0x3F8  SecondChunk  (STE_Rock_C, /Game/Rock/STE_Rock)\n");
        char r13[32];
        ::snprintf(r13, sizeof(r13), " r13=0x%p", static_cast<void*>(&objects[4]));
        CHECK(report.find(r13) != report.npos);
        CHECK(report.ends_with("=== end of report ===\n"));
        std::printf("%s", section(report).c_str());

        // More objects than a report lists.
        static UObject many[60];
        Crash([&](CONTEXT&, uintptr_t* sp)
        {
            for (int i = 0; i < 60; ++i)
            {
                many[i] = objects[2];
                many[i].Index = 100 + i;
                first[100 + i].object = &many[i];
                sp[i] = at(&many[i]);
            }
        });
        const auto capped = section(TakeReport());
        CHECK(std::count(capped.begin(), capped.end(), '\n') == 1 + 40);

        // An object array that is gone must cost its own section and nothing after it.
        array.chunks = reinterpret_cast<Item**>(0x10);
        Crash([&](CONTEXT& cx, uintptr_t*) { cx.Rcx = at(&objects[2]); });
        report = TakeReport();
        CHECK(section(report) == title + "  (none)\n");
        CHECK(report.ends_with("=== end of report ===\n"));

        ::RemoveVectoredExceptionHandler(goOn);
        std::printf("objects ok\n");
    }
}

int main()
{
    TestSelftestLogs();
    TestReportPrivacy();
    TestStaticBytecode();
    TestBitfix();
    TestBlueprintRefs();
    TestNames();
    TestPattern();
    TestBytecode();
    TestPendingCall();
    TestSymbols();
    TestSections();
    TestTriage();
    TestMintfixedContext();
    TestPakCompatibility();
    TestCrashObjects();
    if (g_fails) { std::printf("%d CHECK(s) FAILED\n", g_fails); return 1; }
    std::printf("all ok\n");
    return 0;
}
