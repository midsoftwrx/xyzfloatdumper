#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

// ============================================================
// LOGGER
// ============================================================

class Logger
{
private:
    std::ofstream file;
    std::mutex mutex;

    std::string GetTimestamp()
    {
        auto now =
            std::chrono::system_clock::now();

        std::time_t time =
            std::chrono::system_clock::to_time_t(now);

        std::tm localTime{};

        localtime_s(
            &localTime,
            &time
        );

        std::ostringstream stream;

        stream << std::put_time(
            &localTime,
            "%Y-%m-%d %H:%M:%S"
        );

        return stream.str();
    }

public:

    bool Open(const std::string& filename)
    {
        file.open(
            filename,
            std::ios::out |
            std::ios::app
        );

        return file.is_open();
    }

    void Write(const std::string& message)
    {
        std::lock_guard<std::mutex> lock(mutex);

        std::string line =
            "[" +
            GetTimestamp() +
            "] " +
            message;

        std::cout << line << '\n';

        if (file.is_open())
        {
            file << line << '\n';
            file.flush();
        }
    }

    void Info(const std::string& message)
    {
        Write("[INFO] " + message);
    }

    void Error(const std::string& message)
    {
        Write("[ERROR] " + message);
    }

    void Warning(const std::string& message)
    {
        Write("[WARNING] " + message);
    }
};

Logger g_logger;

// ============================================================
// ADDRESS LOGGER
// ============================================================

class AddressLogger
{
private:
    std::ofstream file;
    std::mutex mutex;

    std::string GetTimestamp()
    {
        auto now =
            std::chrono::system_clock::now();

        std::time_t time =
            std::chrono::system_clock::to_time_t(now);

        std::tm localTime{};

        localtime_s(
            &localTime,
            &time
        );

        std::ostringstream stream;

        stream << std::put_time(
            &localTime,
            "%Y-%m-%d %H:%M:%S"
        );

        return stream.str();
    }

public:

    bool Open(const std::string& filename)
    {
        file.open(
            filename,
            std::ios::out |
            std::ios::app
        );

        return file.is_open();
    }

    void Write(const std::string& message)
    {
        std::lock_guard<std::mutex> lock(mutex);

        if (file.is_open())
        {
            file
                << "["
                << GetTimestamp()
                << "] "
                << message
                << '\n';

            file.flush();
        }
    }
};

AddressLogger g_addressLogger;

// ============================================================
// DATA STRUCTURES
// ============================================================

struct Vector3
{
    float x;
    float y;
    float z;
};

struct Candidate
{
    uintptr_t address;
    Vector3 value;
};

constexpr float MAX_COORDINATE =
    1000000.0f;

constexpr SIZE_T MAX_REGION =
    256ull * 1024ull * 1024ull;

// ============================================================
// PROCESS NAME
// ============================================================

std::string GetProcessName(DWORD pid)
{
    HANDLE snapshot =
        CreateToolhelp32Snapshot(
            TH32CS_SNAPPROCESS,
            0
        );

    if (snapshot == INVALID_HANDLE_VALUE)
    {
        g_logger.Error(
            "CreateToolhelp32Snapshot failed. Error = " +
            std::to_string(GetLastError())
        );

        return {};
    }

    PROCESSENTRY32 entry{};

    entry.dwSize =
        sizeof(PROCESSENTRY32);

    std::string processName;

    if (Process32First(
            snapshot,
            &entry))
    {
        do
        {
            if (entry.th32ProcessID == pid)
            {
                processName.assign(
                    reinterpret_cast<const char*>(
                        entry.szExeFile
                    )
                );

                break;
            }

        } while (
            Process32Next(
                snapshot,
                &entry
            )
        );
    }

    CloseHandle(snapshot);

    return processName;
}

// ============================================================
// ATTACH
// ============================================================

HANDLE AttachToProcess(DWORD pid)
{
    g_logger.Info(
        "Attempting to attach to PID " +
        std::to_string(pid)
    );

    std::string processName =
        GetProcessName(pid);

    if (processName.empty())
    {
        g_logger.Error(
            "Could not locate process with PID " +
            std::to_string(pid)
        );

        return nullptr;
    }

    g_logger.Info(
        "Located process: " +
        processName
    );

    HANDLE process =
        OpenProcess(
            PROCESS_QUERY_INFORMATION |
            PROCESS_VM_READ,
            FALSE,
            pid
        );

    if (!process)
    {
        DWORD error =
            GetLastError();

        g_logger.Error(
            "OpenProcess failed. Error = " +
            std::to_string(error)
        );

        return nullptr;
    }

    std::ostringstream stream;

    stream
        << "Successfully attached to "
        << processName
        << " (PID "
        << pid
        << ")";

    g_logger.Info(
        stream.str()
    );

    stream.str({});
    stream.clear();

    stream
        << "Process handle: 0x"
        << std::hex
        << reinterpret_cast<uintptr_t>(
               process
           );

    g_logger.Info(
        stream.str()
    );

    return process;
}

// ============================================================
// FLOAT VALIDATION
// ============================================================

bool IsValidFloat(float value)
{
    return std::isfinite(value) &&
           std::fabs(value) <=
               MAX_COORDINATE;
}

// ============================================================
// VECTOR VALIDATION
// ============================================================

bool LooksValid(const Vector3& v)
{
    return IsValidFloat(v.x) &&
           IsValidFloat(v.y) &&
           IsValidFloat(v.z);
}

// ============================================================
// READ VECTOR3
// ============================================================

bool ReadVector3(
    HANDLE process,
    uintptr_t address,
    Vector3& result)
{
    SIZE_T bytesRead = 0;

    BOOL success =
        ReadProcessMemory(
            process,
            reinterpret_cast<LPCVOID>(
                address
            ),
            &result,
            sizeof(Vector3),
            &bytesRead
        );

    return success != FALSE &&
           bytesRead == sizeof(Vector3);
}

// ============================================================
// READ REGION
// ============================================================

bool ReadRegion(
    HANDLE process,
    uintptr_t address,
    SIZE_T size,
    std::vector<std::uint8_t>& buffer,
    SIZE_T& bytesRead)
{
    buffer.resize(size);

    bytesRead = 0;

    BOOL success =
        ReadProcessMemory(
            process,
            reinterpret_cast<LPCVOID>(
                address
            ),
            buffer.data(),
            size,
            &bytesRead
        );

    return success != FALSE;
}

// ============================================================
// MEMORY REGION CHECK
// ============================================================

bool IsReadable(
    const MEMORY_BASIC_INFORMATION& mbi)
{
    if (mbi.State != MEM_COMMIT)
        return false;

    if (mbi.Protect & PAGE_GUARD)
        return false;

    if (mbi.Protect & PAGE_NOACCESS)
        return false;

    DWORD protection =
        mbi.Protect & 0xFF;

    switch (protection)
    {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return true;

    default:
        return false;
    }
}

// ============================================================
// LOG VECTOR3 ADDRESS INFORMATION
// ============================================================

void LogCandidate(
    const Candidate& candidate,
    const std::string& label)
{
    uintptr_t base =
        candidate.address;

    uintptr_t xAddress =
        base;

    uintptr_t yAddress =
        base + sizeof(float);

    uintptr_t zAddress =
        base + sizeof(float) * 2;

    std::ostringstream stream;

    stream
        << label
        << "\n"
        << "  Vector3 Base : 0x"
        << std::hex
        << base
        << "\n"
        << "  X Address    : 0x"
        << xAddress
        << "\n"
        << "  Y Address    : 0x"
        << yAddress
        << "\n"
        << "  Z Address    : 0x"
        << zAddress
        << std::dec
        << "\n"
        << std::fixed
        << std::setprecision(6)
        << "  X Value      : "
        << candidate.value.x
        << "\n"
        << "  Y Value      : "
        << candidate.value.y
        << "\n"
        << "  Z Value      : "
        << candidate.value.z;

    g_addressLogger.Write(
        stream.str()
    );
}

// ============================================================
// LOG OLD → NEW VALUES
// ============================================================

void LogCandidateChange(
    const Candidate& oldCandidate,
    const Vector3& newValue,
    const std::string& result)
{
    uintptr_t base =
        oldCandidate.address;

    std::ostringstream stream;

    stream
        << "------------------------------------------\n"
        << "ADDRESS 0x"
        << std::hex
        << base
        << std::dec
        << "\n"
        << std::fixed
        << std::setprecision(6)

        << "X: "
        << oldCandidate.value.x
        << " -> "
        << newValue.x
        << "\n"

        << "Y: "
        << oldCandidate.value.y
        << " -> "
        << newValue.y
        << "\n"

        << "Z: "
        << oldCandidate.value.z
        << " -> "
        << newValue.z
        << "\n"

        << "RESULT: "
        << result
        << "\n"

        << "X ADDRESS: 0x"
        << std::hex
        << base
        << "\n"

        << "Y ADDRESS: 0x"
        << base + sizeof(float)
        << "\n"

        << "Z ADDRESS: 0x"
        << base + sizeof(float) * 2
        << std::dec;

    g_addressLogger.Write(
        stream.str()
    );
}

// ============================================================
// INITIAL MEMORY SCAN
// ============================================================

std::vector<Candidate> InitialScan(
    HANDLE process)
{
    std::vector<Candidate> candidates;

    SYSTEM_INFO systemInfo{};

    GetSystemInfo(
        &systemInfo
    );

    uintptr_t current =
        reinterpret_cast<uintptr_t>(
            systemInfo.lpMinimumApplicationAddress
        );

    uintptr_t maximum =
        reinterpret_cast<uintptr_t>(
            systemInfo.lpMaximumApplicationAddress
        );

    MEMORY_BASIC_INFORMATION mbi{};

    std::vector<std::uint8_t> buffer;

    std::uint64_t regionsScanned = 0;
    std::uint64_t readableRegions = 0;
    std::uint64_t failedReads = 0;

    g_logger.Info(
        "Starting initial memory scan..."
    );

    while (current < maximum)
    {
        SIZE_T queried =
            VirtualQueryEx(
                process,
                reinterpret_cast<LPCVOID>(
                    current
                ),
                &mbi,
                sizeof(mbi)
            );

        if (queried == 0)
        {
            current += 0x1000;
            continue;
        }

        ++regionsScanned;

        if (IsReadable(mbi))
        {
            ++readableRegions;

            uintptr_t base =
                reinterpret_cast<uintptr_t>(
                    mbi.BaseAddress
                );

            SIZE_T size =
                mbi.RegionSize;

            if (size > MAX_REGION)
            {
                size =
                    MAX_REGION;
            }

            SIZE_T bytesRead = 0;

            if (ReadRegion(
                    process,
                    base,
                    size,
                    buffer,
                    bytesRead))
            {
                for (
                    SIZE_T offset = 0;
                    offset +
                        sizeof(Vector3)
                        <= bytesRead;
                    offset += sizeof(float)
                )
                {
                    Vector3 value{};

                    std::memcpy(
                        &value,
                        buffer.data() +
                            offset,
                        sizeof(Vector3)
                    );

                    if (!LooksValid(value))
                        continue;

                    Candidate candidate;

                    candidate.address =
                        base + offset;

                    candidate.value =
                        value;

                    candidates.push_back(
                        candidate
                    );
                }
            }
            else
            {
                ++failedReads;
            }
        }

        if (mbi.RegionSize == 0)
            break;

        uintptr_t next =
            reinterpret_cast<uintptr_t>(
                mbi.BaseAddress
            ) +
            mbi.RegionSize;

        if (next <= current)
            break;

        current = next;
    }

    std::ostringstream summary;

    summary
        << "Initial scan complete. "
        << "Regions="
        << regionsScanned
        << ", readable="
        << readableRegions
        << ", failed="
        << failedReads
        << ", candidates="
        << candidates.size();

    g_logger.Info(
        summary.str()
    );

    // Log every initial candidate to addresses.log.
    for (
        const Candidate& candidate :
        candidates)
    {
        LogCandidate(
            candidate,
            "INITIAL CANDIDATE"
        );
    }

    return candidates;
}

// ============================================================
// COMPARISON
// ============================================================

enum class Comparison
{
    Increased,
    Decreased,
    Changed,
    Unchanged
};

bool Matches(
    float oldValue,
    float newValue,
    Comparison comparison)
{
    constexpr float EPSILON =
        0.00001f;

    switch (comparison)
    {
    case Comparison::Increased:

        return newValue >
               oldValue +
               EPSILON;

    case Comparison::Decreased:

        return newValue <
               oldValue -
               EPSILON;

    case Comparison::Changed:

        return std::fabs(
                   newValue -
                   oldValue
               ) > EPSILON;

    case Comparison::Unchanged:

        return std::fabs(
                   newValue -
                   oldValue
               ) <= EPSILON;
    }

    return false;
}

// ============================================================
// FILTER ONE AXIS
// ============================================================

void FilterCandidates(
    HANDLE process,
    std::vector<Candidate>& candidates,
    char axis,
    Comparison comparison)
{
    std::size_t before =
        candidates.size();

    std::vector<Candidate> remaining;

    remaining.reserve(
        candidates.size()
    );

    std::string resultName;

    switch (comparison)
    {
    case Comparison::Increased:
        resultName = "INCREASED";
        break;

    case Comparison::Decreased:
        resultName = "DECREASED";
        break;

    case Comparison::Changed:
        resultName = "CHANGED";
        break;

    case Comparison::Unchanged:
        resultName = "UNCHANGED";
        break;
    }

    for (
        const Candidate& candidate :
        candidates)
    {
        Vector3 current{};

        if (!ReadVector3(
                process,
                candidate.address,
                current))
        {
            continue;
        }

        if (!LooksValid(current))
            continue;

        float oldValue = 0.0f;
        float newValue = 0.0f;

        switch (axis)
        {
        case 'x':

            oldValue =
                candidate.value.x;

            newValue =
                current.x;

            break;

        case 'y':

            oldValue =
                candidate.value.y;

            newValue =
                current.y;

            break;

        case 'z':

            oldValue =
                candidate.value.z;

            newValue =
                current.z;

            break;

        default:
            continue;
        }

        bool matched =
            Matches(
                oldValue,
                newValue,
                comparison
            );

        if (matched)
        {
            LogCandidateChange(
                candidate,
                current,
                std::string(1, axis) +
                "_" +
                resultName
            );

            Candidate updated =
                candidate;

            updated.value =
                current;

            remaining.push_back(
                updated
            );
        }
    }

    candidates.swap(
        remaining
    );

    std::ostringstream message;

    message
        << "Filter "
        << axis
        << " "
        << resultName
        << ": "
        << before
        << " -> "
        << candidates.size();

    g_logger.Info(
        message.str()
    );
}

// ============================================================
// FILTER ANY AXIS
// ============================================================

void FilterAnyAxis(
    HANDLE process,
    std::vector<Candidate>& candidates,
    Comparison comparison)
{
    std::size_t before =
        candidates.size();

    std::vector<Candidate> remaining;

    remaining.reserve(
        candidates.size()
    );

    for (
        const Candidate& candidate :
        candidates)
    {
        Vector3 current{};

        if (!ReadVector3(
                process,
                candidate.address,
                current))
        {
            continue;
        }

        if (!LooksValid(current))
            continue;

        bool xMatch =
            Matches(
                candidate.value.x,
                current.x,
                comparison
            );

        bool yMatch =
            Matches(
                candidate.value.y,
                current.y,
                comparison
            );

        bool zMatch =
            Matches(
                candidate.value.z,
                current.z,
                comparison
            );

        if (xMatch ||
            yMatch ||
            zMatch)
        {
            LogCandidateChange(
                candidate,
                current,
                "ANY_AXIS_CHANGED"
            );

            Candidate updated =
                candidate;

            updated.value =
                current;

            remaining.push_back(
                updated
            );
        }
    }

    candidates.swap(
        remaining
    );

    std::ostringstream message;

    message
        << "Any-axis filter: "
        << before
        << " -> "
        << candidates.size();

    g_logger.Info(
        message.str()
    );
}

// ============================================================
// PRINT CANDIDATES
// ============================================================

void PrintCandidates(
    HANDLE process,
    const std::vector<Candidate>& candidates,
    std::size_t maximumToPrint = 100)
{
    std::cout
        << "\nCandidates remaining: "
        << candidates.size()
        << "\n\n";

    std::size_t count =
        std::min(
            maximumToPrint,
            candidates.size()
        );

    for (
        std::size_t i = 0;
        i < count;
        ++i)
    {
        Vector3 current{};

        if (!ReadVector3(
                process,
                candidates[i].address,
                current))
        {
            continue;
        }

        std::cout
            << std::setw(4)
            << i
            << "  0x"
            << std::hex
            << std::uppercase
            << candidates[i].address
            << std::dec
            << std::nouppercase

            << "    X="
            << std::fixed
            << std::setprecision(3)
            << current.x

            << "  Y="
            << current.y

            << "  Z="
            << current.z

            << '\n';
    }

    if (
        candidates.size() >
        maximumToPrint)
    {
        std::cout
            << "\nOnly the first "
            << maximumToPrint
            << " are displayed.\n";
    }
}

// ============================================================
// ASK COMPARISON
// ============================================================

Comparison AskComparison()
{
    std::cout << "\n";

    std::cout
        << "1. Increased\n";

    std::cout
        << "2. Decreased\n";

    std::cout
        << "3. Changed\n";

    std::cout
        << "4. Unchanged\n";

    int choice = 0;

    std::cout
        << "\nChoice: ";

    std::cin >> choice;

    switch (choice)
    {
    case 1:
        return Comparison::Increased;

    case 2:
        return Comparison::Decreased;

    case 3:
        return Comparison::Changed;

    case 4:
        return Comparison::Unchanged;

    default:

        std::cout
            << "Invalid choice. "
               "Using Changed.\n";

        return Comparison::Changed;
    }
}

// ============================================================
// MAIN
// ============================================================

int main()
{
    std::cout
        << "=============================================\n"
        << "       X/Y/Z MEMORY VALUE SCANNER\n"
        << "=============================================\n\n";

    // --------------------------------------------------------
    // OPEN LOGS
    // --------------------------------------------------------

    if (!g_logger.Open(
            "scanner.log"))
    {
        std::cerr
            << "WARNING: Could not open "
               "scanner.log\n";
    }

    if (!g_addressLogger.Open(
            "addresses.log"))
    {
        std::cerr
            << "WARNING: Could not open "
               "addresses.log\n";
    }

    g_logger.Info(
        "============================================="
    );

    g_logger.Info(
        "Scanner starting."
    );

    g_addressLogger.Write(
        "============================================="
    );

    g_addressLogger.Write(
        "Address logging session started."
    );

    // --------------------------------------------------------
    // PID
    // --------------------------------------------------------

    DWORD pid = 0;

    std::cout
        << "Game PID: ";

    std::cin >> pid;

    if (pid == 0)
    {
        g_logger.Error(
            "Invalid PID."
        );

        return 1;
    }

    // --------------------------------------------------------
    // ATTACH
    // --------------------------------------------------------

    HANDLE process =
        AttachToProcess(pid);

    if (!process)
    {
        g_logger.Error(
            "Unable to attach to target process."
        );

        return 1;
    }

    std::cout
        << "\nProcess opened successfully.\n";

    // --------------------------------------------------------
    // INITIAL SCAN
    // --------------------------------------------------------

    std::vector<Candidate> candidates =
        InitialScan(
            process
        );

    std::cout
        << "\nInitial candidates: "
        << candidates.size()
        << "\n";

    if (candidates.empty())
    {
        g_logger.Warning(
            "No Vector3 candidates found."
        );

        CloseHandle(process);

        return 0;
    }

    // --------------------------------------------------------
    // FILTER LOOP
    // --------------------------------------------------------

    while (!candidates.empty())
    {
        PrintCandidates(
            process,
            candidates
        );

        std::cout
            << "\n=============================================\n"
            << "FILTER OPTIONS\n"
            << "=============================================\n"
            << "1. X increased\n"
            << "2. X decreased\n"
            << "3. Y increased\n"
            << "4. Y decreased\n"
            << "5. Z increased\n"
            << "6. Z decreased\n"
            << "7. X changed\n"
            << "8. Y changed\n"
            << "9. Z changed\n"
            << "10. Any coordinate changed\n"
            << "11. Any coordinate unchanged\n"
            << "12. Exit\n";

        int choice = 0;

        std::cout
            << "\nMove the player as desired, "
               "then choose an option: ";

        std::cin >> choice;

        if (choice == 12)
        {
            g_logger.Info(
                "User selected Exit."
            );

            break;
        }

        switch (choice)
        {
        case 1:

            FilterCandidates(
                process,
                candidates,
                'x',
                Comparison::Increased
            );

            break;

        case 2:

            FilterCandidates(
                process,
                candidates,
                'x',
                Comparison::Decreased
            );

            break;

        case 3:

            FilterCandidates(
                process,
                candidates,
                'y',
                Comparison::Increased
            );

            break;

        case 4:

            FilterCandidates(
                process,
                candidates,
                'y',
                Comparison::Decreased
            );

            break;

        case 5:

            FilterCandidates(
                process,
                candidates,
                'z',
                Comparison::Increased
            );

            break;

        case 6:

            FilterCandidates(
                process,
                candidates,
                'z',
                Comparison::Decreased
            );

            break;

        case 7:

            FilterCandidates(
                process,
                candidates,
                'x',
                Comparison::Changed
            );

            break;

        case 8:

            FilterCandidates(
                process,
                candidates,
                'y',
                Comparison::Changed
            );

            break;

        case 9:

            FilterCandidates(
                process,
                candidates,
                'z',
                Comparison::Changed
            );

            break;

        case 10:

            FilterAnyAxis(
                process,
                candidates,
                Comparison::Changed
            );

            break;

        case 11:

            FilterAnyAxis(
                process,
                candidates,
                Comparison::Unchanged
            );

            break;

        default:

            g_logger.Warning(
                "Invalid filter option."
            );

            std::cout
                << "Invalid option.\n";

            continue;
        }

        std::cout
            << "\nAfter filtering: "
            << candidates.size()
            << " candidates.\n";

        // ----------------------------------------------------
        // LOG SMALL CANDIDATE SET
        // ----------------------------------------------------

        if (candidates.size() <= 10)
        {
            for (
                const Candidate& candidate :
                candidates)
            {
                LogCandidate(
                    candidate,
                    "REMAINING CANDIDATE"
                );
            }
        }

        // ----------------------------------------------------
        // ONE CANDIDATE
        // ----------------------------------------------------

        if (candidates.size() == 1)
        {
            g_logger.Info(
                "ONE CANDIDATE REMAINS."
            );

            LogCandidate(
                candidates[0],
                "FINAL CANDIDATE"
            );

            std::ostringstream message;

            message
                << "Potential Vector3 base: 0x"
                << std::hex
                << candidates[0].address
                << std::dec;

            g_logger.Info(
                message.str()
            );

            std::cout
                << "\n*** ONE CANDIDATE REMAINS ***\n";

            PrintCandidates(
                process,
                candidates,
                10
            );

            break;
        }
    }

    // --------------------------------------------------------
    // CLEANUP
    // --------------------------------------------------------

    g_logger.Info(
        "Closing process handle."
    );

    CloseHandle(
        process
    );

    g_logger.Info(
        "Scanner finished."
    );

    g_addressLogger.Write(
        "Address logging session finished."
    );

    std::cout
        << "\nScanner finished.\n";

    std::cout
        << "General log: scanner.log\n";

    std::cout
        << "Address log: addresses.log\n";

    std::cout
        << "\nPress Enter to exit...";

    std::cin.ignore(
        std::numeric_limits<
            std::streamsize
        >::max(),
        '\n'
    );

    std::cin.get();

    return 0;
}