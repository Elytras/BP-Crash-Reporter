#include "../src/loader/ReportSelection.h"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <stdexcept>

namespace fs = std::filesystem;

int main()
{
    try
    {
        const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
        const auto dir = fs::temp_directory_path() / ("bpcrash-selection-" + std::to_string(nonce));
        if (!fs::create_directory(dir)) throw std::runtime_error("could not create fixture directory");
        struct Cleanup { fs::path dir; ~Cleanup() { std::error_code ec; fs::remove_all(dir, ec); } } cleanup{dir};
        const auto since = fs::file_time_type::clock::now() - std::chrono::seconds(30);
        const auto writeIn = [&](const fs::path& in, const char* name, const char* reason, bool fatal,
                                 bool stale, bool versioned, bool complete)
        {
            const auto path = in / name;
            {
                std::ofstream out(path);
                out << "=== BPCrashHandler report ===\nreason  : " << reason << '\n';
                out << "pid     : 12345   thread: 1\ntime    : 2026-11-27 11:00:00\n";
                if (versioned) out << "version : 1.6.0\n";
                out << '\n';
                if (fatal) out << "assert  : fixture assertion\n";
                if (complete) out << "=== end of report ===\n";
                if (!out) throw std::runtime_error("could not write fixture");
            }
            fs::last_write_time(path, since + std::chrono::seconds(stale ? -10 : 10));
        };
        const auto write = [&](const char* name, const char* reason, bool fatal, bool stale = false, bool versioned = false)
        {
            writeIn(dir, name, reason, fatal, stale, versioned, false);
        };
        const auto expectIn = [&](const fs::path& in, std::optional<fs::file_time_type> cutoff, const char* expected)
        {
            std::error_code ec;
            const auto path = bpc::reports::Select(in, "12345", cutoff, ec);
            if (ec || path.filename() != expected)
                throw std::runtime_error("unexpected selected report: " + path.string() + ", expected: " + expected);
        };
        const auto expect = [&](std::optional<fs::file_time_type> cutoff, const char* expected)
        {
            expectIn(dir, cutoff, expected);
        };
        write("bpcrash_20261127_110000_99999_99_t1.txt", "first-chance exception #99", true);
        write("bpcrash_20261127_110000_12345_98_t1.txt", "startup self-test", true);
        write("bpcrash_20261127_110000_12345_97_t1.txt", "first-chance exception #97", true, true);
        write("bpcrash_20261127_110000_12345_96_t1.txt.bak", "first-chance exception #96", true);
        write("bpcrash_20261127_110000_12345_18446744073709551616_t1.txt", "first-chance exception", true);
        expect(since, "");
        write("bpcrash_20261127_110000_12345_02_t1.txt", "first-chance exception #2", false);
        write("bpcrash_20261127_110000_12345_10_t1.txt", "first-chance exception #10", false);
        expect(since, "bpcrash_20261127_110000_12345_10_t1.txt");
        write("bpcrash_20261127_110000_12345_11_t1.txt", "first-chance exception #11", false, false, true);
        expect(since, "bpcrash_20261127_110000_12345_11_t1.txt");
        write("bpcrash_20261127_110000_12345_03_t1.txt", "first-chance exception #3", true);
        expect(since, "bpcrash_20261127_110000_12345_03_t1.txt");
        write("bpcrash_20261127_110000_12345_04_t1.txt", "first-chance exception #4", true);
        expect(since, "bpcrash_20261127_110000_12345_04_t1.txt");
        write("bpcrash_20261127_110000_12345_99_t1.txt", "startup self-test", true, false, true);
        expect(since, "bpcrash_20261127_110000_12345_04_t1.txt");
        write("bpcrash_20261127_110000_12345_12_t1.txt", "first-chance exception #12", true, false, true);
        expect(since, "bpcrash_20261127_110000_12345_12_t1.txt");
        expect(std::nullopt, "bpcrash_20261127_110000_12345_97_t1.txt");

        /* A fault on a second thread waits for the first thread's report, and once that thread's
           crash path ends the process, the waiter's report is cut short. The finished report it
           waited behind wins, though the cut one has the higher sequence. */
        const auto waits = dir / "waits";
        if (!fs::create_directory(waits)) throw std::runtime_error("could not create fixture directory");
        writeIn(waits, "bpcrash_20261127_110000_12345_05_t1.txt", "first-chance exception #5",
                false, false, true, true);
        writeIn(waits, "bpcrash_20261127_110000_12345_06_t2.txt",
                "first-chance exception #6 (written after thread 1's report)", false, false, true, false);
        expectIn(waits, since, "bpcrash_20261127_110000_12345_05_t1.txt");
        // A waiter that finished is the real crash arriving after a harmless fault: latest wins.
        writeIn(waits, "bpcrash_20261127_110000_12345_07_t3.txt",
                "first-chance exception #7 (written after thread 2's report)", false, false, true, true);
        expectIn(waits, since, "bpcrash_20261127_110000_12345_07_t3.txt");
        // An unfinished report that did not wait keeps the old rule: nothing else cut it short.
        writeIn(waits, "bpcrash_20261127_110000_12345_08_t4.txt", "first-chance exception #8",
                false, false, true, false);
        expectIn(waits, since, "bpcrash_20261127_110000_12345_08_t4.txt");
        // A UE assertion still outranks completeness.
        writeIn(waits, "bpcrash_20261127_110000_12345_04_t5.txt",
                "first-chance exception #4 (written after thread 4's report)", true, false, true, false);
        expectIn(waits, since, "bpcrash_20261127_110000_12345_04_t5.txt");
        // Triage appends after the trailer; an assertion line in its text does not make a report fatal.
        writeIn(waits, "bpcrash_20261127_110000_12345_09_t6.txt", "first-chance exception #9",
                false, false, true, true);
        { std::ofstream(waits / "bpcrash_20261127_110000_12345_09_t6.txt", std::ios::app) << "assert  : quoted by triage\n"; }
        fs::last_write_time(waits / "bpcrash_20261127_110000_12345_09_t6.txt", since + std::chrono::seconds(10));
        expectIn(waits, since, "bpcrash_20261127_110000_12345_04_t5.txt");
        std::error_code ec;
        if (!bpc::reports::Select(dir / "missing", "12345", since, ec).empty() || !ec)
            throw std::runtime_error("missing directory was not rejected");
        std::puts("report selection ok");
        return 0;
    }
    catch (const std::exception& e)
    {
        std::fprintf(stderr, "report selection failed: %s\n", e.what());
        return 1;
    }
}
