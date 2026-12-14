// AgentSec Windows telemetry collector.
//
// Emits one normalized JSON object per line on stdout. Telemetry:
//   * process: image name, full image path, command line, parent PID, owning
//     user, token integrity level, optional Authenticode status
//   * network_connection: IPv4 TCP table with owning PID
//   * authentication: Security log event 4625 (failed logon), optional,
//     requires membership in Event Log Readers or Administrators
//   * detection: distinct-local-port scan heuristic and failed-logon bursts
//
// Every string that an endpoint user or remote attacker can influence (image
// names, paths, command lines, usernames, workstation names) is emitted as-is
// after JSON escaping. The backend treats these values as untrusted evidence.
//
// Flags:
//   --once                   single snapshot
//   --interval N             seconds between snapshots (minimum 5)
//   --verify-signatures      Authenticode-check each distinct image (slower)
//   --auth-events            include failed logons from the Security log
//   --auth-window N          seconds of Security log history per snapshot (default 300)
//   --max-cmdline N          truncate command lines to N characters (default 2048)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <softpub.h>
#include <wintrust.h>
#include <winevt.h>
#include <sddl.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct Options {
    bool once = false;
    unsigned intervalSeconds = 30;
    bool verifySignatures = false;
    bool authEvents = false;
    unsigned authWindowSeconds = 300;
    size_t maxCmdline = 2048;
};

std::string jsonEscape(const std::string& value) {
    std::ostringstream out;
    for (unsigned char c : value) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20) out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << int(c) << std::dec;
                else out << c;
        }
    }
    return out.str();
}

std::string utf8(const wchar_t* text, int length = -1) {
    if (!text) return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, text, length, nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string result(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, length, result.data(), size, nullptr, nullptr);
    if (length == -1 && !result.empty()) result.pop_back();
    return result;
}

std::string utcNow() {
    SYSTEMTIME now{};
    GetSystemTime(&now);
    char result[32];
    std::snprintf(result, sizeof(result), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);
    return result;
}

std::string eventId(const std::string& kind, std::uint64_t discriminator) {
    LARGE_INTEGER counter{};
    QueryPerformanceCounter(&counter);
    std::ostringstream value;
    value << kind << '-' << GetCurrentProcessId() << '-' << counter.QuadPart << '-' << discriminator;
    return value.str();
}

std::string ipv4(DWORD networkOrder) {
    IN_ADDR address{};
    address.S_un.S_addr = networkOrder;
    char buffer[INET_ADDRSTRLEN]{};
    return inet_ntop(AF_INET, &address, buffer, sizeof(buffer)) ? buffer : "0.0.0.0";
}

// ---------------------------------------------------------------- process details

using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
constexpr ULONG kProcessCommandLineInformation = 60;  // Windows 8.1 and later

std::string commandLine(HANDLE process, size_t maxChars) {
    static auto query = reinterpret_cast<NtQueryInformationProcessFn>(reinterpret_cast<void*>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess")));
    if (!query) return {};
    ULONG needed = 0;
    query(process, kProcessCommandLineInformation, nullptr, 0, &needed);
    if (needed == 0 || needed > (1u << 20)) return {};
    std::vector<unsigned char> buffer(needed);
    if (query(process, kProcessCommandLineInformation, buffer.data(), needed, &needed) != 0) return {};
    const auto* text = reinterpret_cast<const UNICODE_STRING*>(buffer.data());
    if (!text->Buffer || text->Length == 0) return {};
    std::string result = utf8(text->Buffer, static_cast<int>(text->Length / sizeof(wchar_t)));
    if (result.size() > maxChars) result.resize(maxChars);
    return result;
}

// Process creation time as Unix epoch milliseconds; with the PID it forms a stable
// process identity, because Windows reuses PIDs.
long long processStartMillis(HANDLE process) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return -1;
    ULARGE_INTEGER value{};
    value.LowPart = created.dwLowDateTime;
    value.HighPart = created.dwHighDateTime;
    constexpr unsigned long long kEpochDifference100ns = 116444736000000000ULL;
    if (value.QuadPart < kEpochDifference100ns) return -1;
    return static_cast<long long>((value.QuadPart - kEpochDifference100ns) / 10000ULL);
}

long long startMillisForPid(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return -1;
    const long long start = processStartMillis(process);
    CloseHandle(process);
    return start;
}

std::string imagePath(HANDLE process) {
    wchar_t path[MAX_PATH * 4]{};
    DWORD size = static_cast<DWORD>(std::size(path));
    return QueryFullProcessImageNameW(process, 0, path, &size) ? utf8(path, static_cast<int>(size)) : std::string{};
}

void tokenDetails(HANDLE process, std::string& user, std::string& integrity) {
    user.clear();
    integrity = "unknown";
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return;
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size) {
        std::vector<unsigned char> buffer(size);
        if (GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
            auto* tokenUser = reinterpret_cast<TOKEN_USER*>(buffer.data());
            wchar_t name[256]{}, domain[256]{};
            DWORD nameSize = 256, domainSize = 256;
            SID_NAME_USE use{};
            if (LookupAccountSidW(nullptr, tokenUser->User.Sid, name, &nameSize, domain, &domainSize, &use)) {
                user = utf8(domain) + "\\" + utf8(name);
            }
        }
    }
    size = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &size);
    if (size) {
        std::vector<unsigned char> buffer(size);
        if (GetTokenInformation(token, TokenIntegrityLevel, buffer.data(), size, &size)) {
            auto* label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer.data());
            DWORD count = *GetSidSubAuthorityCount(label->Label.Sid);
            DWORD level = *GetSidSubAuthority(label->Label.Sid, count - 1);
            if (level >= SECURITY_MANDATORY_SYSTEM_RID) integrity = "system";
            else if (level >= SECURITY_MANDATORY_HIGH_RID) integrity = "high";
            else if (level >= SECURITY_MANDATORY_MEDIUM_RID) integrity = "medium";
            else integrity = "low";
        }
    }
    CloseHandle(token);
}

std::string signatureStatus(const std::string& pathUtf8) {
    static std::map<std::string, std::string> cache;
    if (pathUtf8.empty()) return "unknown";
    auto found = cache.find(pathUtf8);
    if (found != cache.end()) return found->second;
    int size = MultiByteToWideChar(CP_UTF8, 0, pathUtf8.c_str(), -1, nullptr, 0);
    std::wstring path(static_cast<size_t>(std::max(size, 1)), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, pathUtf8.c_str(), -1, path.data(), size);
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &data);
    std::string result = status == ERROR_SUCCESS ? "signed_trusted"
                       : status == TRUST_E_NOSIGNATURE ? "unsigned"
                       : (status == TRUST_E_SUBJECT_FORM_UNKNOWN || status == TRUST_E_PROVIDER_UNKNOWN) ? "unknown"
                       : "signed_untrusted";
    cache.emplace(pathUtf8, result);
    return result;
}

void emitProcessSnapshot(const Options& options) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        std::cerr << "CreateToolhelp32Snapshot failed: " << GetLastError() << '\n';
        return;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            std::string image = utf8(entry.szExeFile);
            std::string path, cmdline, user, integrity = "unknown";
            long long start = -1;
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (process) {
                start = processStartMillis(process);
                path = imagePath(process);
                cmdline = commandLine(process, options.maxCmdline);
                tokenDetails(process, user, integrity);
                CloseHandle(process);
            }
            std::cout << "{\"event_id\":\"" << eventId("proc", entry.th32ProcessID)
                      << "\",\"event_type\":\"process\",\"occurred_at\":\"" << utcNow()
                      << "\",\"severity\":1,\"process_id\":" << entry.th32ProcessID;
            if (!user.empty()) std::cout << ",\"username\":\"" << jsonEscape(user.substr(0, 128)) << "\"";
            std::cout << ",\"description\":\"Process observed\",\"attributes\":{\"image\":\""
                      << jsonEscape(image) << "\",\"image_path\":\"" << jsonEscape(path)
                      << "\",\"command_line\":\"" << jsonEscape(cmdline)
                      << "\",\"parent_process_id\":" << entry.th32ParentProcessID
                      << ",\"thread_count\":" << entry.cntThreads
                      << ",\"integrity_level\":\"" << integrity << "\"";
            if (start >= 0) std::cout << ",\"process_start\":" << start;
            if (options.verifySignatures) std::cout << ",\"signature_status\":\"" << signatureStatus(path) << "\"";
            std::cout << "}}\n";
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
}

// ---------------------------------------------------------------- network

void emitTcpSnapshot() {
    ULONG bytes = 0;
    DWORD sizeResult = GetTcpTable2(nullptr, &bytes, FALSE);
    if (sizeResult != ERROR_INSUFFICIENT_BUFFER) {
        std::cerr << "Unable to size TCP table: " << sizeResult << '\n';
        return;
    }
    std::vector<unsigned char> storage(bytes);
    auto* table = reinterpret_cast<PMIB_TCPTABLE2>(storage.data());
    if (GetTcpTable2(table, &bytes, FALSE) != NO_ERROR) {
        std::cerr << "Unable to read TCP table\n";
        return;
    }
    std::map<std::string, std::set<unsigned short>> inboundPorts;
    for (DWORD index = 0; index < table->dwNumEntries; ++index) {
        const auto& row = table->table[index];
        const std::string local = ipv4(row.dwLocalAddr);
        const std::string remote = ipv4(row.dwRemoteAddr);
        const auto localPort = ntohs(static_cast<u_short>(row.dwLocalPort));
        const auto remotePort = ntohs(static_cast<u_short>(row.dwRemotePort));
        std::cout << "{\"event_id\":\"" << eventId("tcp", index)
                  << "\",\"event_type\":\"network_connection\",\"occurred_at\":\"" << utcNow()
                  << "\",\"severity\":2,\"source_ip\":\"" << jsonEscape(remote)
                  << "\",\"process_id\":" << row.dwOwningPid
                  << ",\"description\":\"TCP endpoint observed\",\"attributes\":{\"local_ip\":\""
                  << jsonEscape(local) << "\",\"local_port\":" << localPort << ",\"remote_port\":"
                  << remotePort << ",\"tcp_state\":" << row.dwState;
        const long long ownerStart = startMillisForPid(row.dwOwningPid);
        if (ownerStart >= 0) std::cout << ",\"process_start\":" << ownerStart;
        std::cout << "}}\n";
        if (remote != "0.0.0.0" && row.dwState != MIB_TCP_STATE_LISTEN) inboundPorts[remote].insert(localPort);
    }
    for (const auto& [remote, ports] : inboundPorts) {
        if (ports.size() < 10) continue;
        std::cout << "{\"event_id\":\"" << eventId("portscan", ports.size())
                  << "\",\"event_type\":\"detection\",\"occurred_at\":\"" << utcNow()
                  << "\",\"severity\":7,\"source_ip\":\"" << jsonEscape(remote)
                  << "\",\"description\":\"Potential port scan: remote endpoint reached multiple local ports\""
                  << ",\"attributes\":{\"detector\":\"distinct_local_ports\",\"port_count\":" << ports.size()
                  << ",\"confirmed_indicator\":false}}\n";
    }
}

// ---------------------------------------------------------------- failed logons (4625)

std::string xmlData(const std::string& xml, const std::string& name) {
    const std::string open = "<Data Name='" + name + "'>";
    size_t start = xml.find(open);
    if (start == std::string::npos) return {};
    start += open.size();
    size_t end = xml.find("</Data>", start);
    if (end == std::string::npos) return {};
    std::string value = xml.substr(start, end - start);
    // Undo the XML escapes EvtRender produces.
    const std::pair<const char*, const char*> entities[] = {
        {"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", "\""}, {"&apos;", "'"}, {"&amp;", "&"}};
    for (const auto& [from, to] : entities) {
        for (size_t at = value.find(from); at != std::string::npos; at = value.find(from, at + 1)) {
            value.replace(at, std::char_traits<char>::length(from), to);
        }
    }
    return value == "-" ? std::string{} : value;
}

std::string xmlTag(const std::string& xml, const std::string& tag) {
    const std::string open = "<" + tag + ">";
    size_t start = xml.find(open);
    if (start == std::string::npos) return {};
    start += open.size();
    size_t end = xml.find("</" + tag + ">", start);
    return end == std::string::npos ? std::string{} : xml.substr(start, end - start);
}

std::uint64_t g_lastAuthRecord = 0;

void emitFailedLogons(const Options& options) {
    std::wstringstream query;
    query << L"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= "
          << static_cast<unsigned long long>(options.authWindowSeconds) * 1000ULL << L"]]]";
    EVT_HANDLE results = EvtQuery(nullptr, L"Security", query.str().c_str(), EvtQueryChannelPath);
    if (!results) {
        std::cerr << "Security log query failed (" << GetLastError()
                  << "); run as a member of Event Log Readers or omit --auth-events\n";
        return;
    }
    std::map<std::string, int> failuresByIp;
    std::uint64_t maxRecord = g_lastAuthRecord;
    EVT_HANDLE events[32];
    DWORD returned = 0;
    while (EvtNext(results, 32, events, 1000, 0, &returned)) {
        for (DWORD i = 0; i < returned; ++i) {
            DWORD used = 0, properties = 0;
            EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &used, &properties);
            std::vector<wchar_t> buffer(used / sizeof(wchar_t) + 1);
            if (EvtRender(nullptr, events[i], EvtRenderEventXml, static_cast<DWORD>(buffer.size() * sizeof(wchar_t)),
                          buffer.data(), &used, &properties)) {
                const std::string xml = utf8(buffer.data());
                const std::uint64_t record = std::strtoull(xmlTag(xml, "EventRecordID").c_str(), nullptr, 10);
                if (record > g_lastAuthRecord) {
                    maxRecord = std::max(maxRecord, record);
                    const std::string domain = xmlData(xml, "TargetDomainName");
                    const std::string name = xmlData(xml, "TargetUserName");
                    const std::string ip = xmlData(xml, "IpAddress");
                    const std::string workstation = xmlData(xml, "WorkstationName");
                    const std::string logonType = xmlData(xml, "LogonType");
                    const std::string user = domain.empty() ? name : domain + "\\" + name;
                    std::cout << "{\"event_id\":\"auth-4625-" << record
                              << "\",\"event_type\":\"authentication\",\"occurred_at\":\"" << utcNow()
                              << "\",\"severity\":3";
                    if (!ip.empty() && ip != "::1" && ip != "127.0.0.1") {
                        std::cout << ",\"source_ip\":\"" << jsonEscape(ip) << "\"";
                        failuresByIp[ip]++;
                    }
                    if (!user.empty()) std::cout << ",\"username\":\"" << jsonEscape(user.substr(0, 128)) << "\"";
                    std::cout << ",\"description\":\"Failed logon\",\"attributes\":{\"event_record_id\":" << record
                              << ",\"logon_type\":" << std::atoi(logonType.c_str())
                              << ",\"workstation\":\"" << jsonEscape(workstation) << "\"}}\n";
                }
            }
            EvtClose(events[i]);
        }
    }
    EvtClose(results);
    g_lastAuthRecord = maxRecord;
    for (const auto& [ip, count] : failuresByIp) {
        if (count < 5) continue;
        std::cout << "{\"event_id\":\"" << eventId("logonburst", static_cast<std::uint64_t>(count))
                  << "\",\"event_type\":\"detection\",\"occurred_at\":\"" << utcNow()
                  << "\",\"severity\":7,\"source_ip\":\"" << jsonEscape(ip)
                  << "\",\"description\":\"Failed logon burst from one source\",\"attributes\":{"
                  << "\"detector\":\"failed_logon_burst\",\"failure_count\":" << count
                  << ",\"confirmed_indicator\":false}}\n";
    }
}

Options parse(int argc, char** argv) {
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&]() -> unsigned long { return i + 1 < argc ? std::stoul(argv[++i]) : 0; };
        if (arg == "--once") options.once = true;
        else if (arg == "--interval") options.intervalSeconds = std::max(5u, static_cast<unsigned>(next()));
        else if (arg == "--verify-signatures") options.verifySignatures = true;
        else if (arg == "--auth-events") options.authEvents = true;
        else if (arg == "--auth-window") options.authWindowSeconds = std::max(30u, static_cast<unsigned>(next()));
        else if (arg == "--max-cmdline") options.maxCmdline = std::max<size_t>(64, next());
        else std::cerr << "ignoring unknown argument " << arg << '\n';
    }
    return options;
}

}  // namespace

int main(int argc, char** argv) {
    const Options options = parse(argc, argv);
    do {
        emitProcessSnapshot(options);
        emitTcpSnapshot();
        if (options.authEvents) emitFailedLogons(options);
        std::cout.flush();
        if (!options.once) Sleep(options.intervalSeconds * 1000);
    } while (!options.once);
    return 0;
}
