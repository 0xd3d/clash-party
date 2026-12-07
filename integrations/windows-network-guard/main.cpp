// Fixed local protocol, dynamic WFP session ownership, and optional opt-in pre-logon boot-leak service.
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <setupapi.h>
#include <devguid.h>
#include <sddl.h>
#include <rpc.h>
#include <objbase.h>
#include <algorithm>
#include <filesystem>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <sstream>
#include <utility>
#include "policy.h"
#include "process-launch.h"

namespace fs = std::filesystem;
namespace ng = network_guard;
namespace {
class Handle {
 public:
  HANDLE value = nullptr;
  Handle() = default;
  explicit Handle(HANDLE handle) : value(handle) {}
  ~Handle() { reset(); }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  Handle(Handle&& other) noexcept : value(std::exchange(other.value, nullptr)) {}
  Handle& operator=(Handle&& other) noexcept {
    if (this != &other) { reset(); value = std::exchange(other.value, nullptr); }
    return *this;
  }
  void reset() {
    if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
    value = nullptr;
  }
  bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
};

void winCheck(DWORD code, const char* operation) {
  if (code != ERROR_SUCCESS) throw std::runtime_error(std::string(operation) + " failed (" + std::to_string(code) + ")");
}
void handleCheck(const Handle& handle, const char* operation) {
  if (!handle.valid()) {
    const DWORD error = GetLastError();
    winCheck(error == ERROR_SUCCESS ? ERROR_INVALID_HANDLE : error, operation);
  }
}
std::string utf8(const std::wstring& value) {
  if (value.empty()) return {};
  const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
  ng::require(size > 0, "Invalid UTF-16 text");
  std::string result(static_cast<std::size_t>(size), '\0');
  ng::require(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), size, nullptr, nullptr) == size,
              "UTF-8 conversion failed");
  return result;
}
std::string json(const std::string& text) {
  std::ostringstream result;
  result << '"';
  constexpr char hex[] = "0123456789abcdef";
  for (const unsigned char character : text) {
    if (character == '"' || character == '\\') result << '\\' << character;
    else if (character < 32) result << "\\u00" << hex[character >> 4] << hex[character & 15];
    else result << character;
  }
  result << '"';
  return result.str();
}
std::wstring widen(const std::u16string& value) { return std::wstring(value.begin(), value.end()); }
std::u16string narrow16(const std::wstring& value) { return std::u16string(value.begin(), value.end()); }
bool equalPath(const std::wstring& left, const std::wstring& right) {
  return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::wstring canonicalHandlePath(HANDLE file) {
  std::wstring result(32768, L'\0');
  const auto size = GetFinalPathNameByHandleW(file, result.data(), static_cast<DWORD>(result.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  ng::require(size > 0 && size < result.size(), "Cannot resolve local file identity");
  result.resize(size);
  ng::require(result.rfind(L"\\\\?\\UNC\\", 0) != 0, "Network executable paths are not allowed");
  if (result.rfind(L"\\\\?\\", 0) == 0) result.erase(0, 4);
  ng::require(result.size() > 3 && result[1] == L':', "Executable must be on a local drive");
  return result;
}
std::wstring canonicalPath(const std::wstring& value) {
  Handle file(CreateFileW(value.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
  handleCheck(file, "Open file identity");
  return canonicalHandlePath(file.value);
}
std::wstring selfPath() {
  std::wstring result(32768, L'\0');
  const auto size = GetModuleFileNameW(nullptr, result.data(), static_cast<DWORD>(result.size()));
  ng::require(size > 0 && size < result.size(), "Cannot resolve helper executable");
  result.resize(size);
  return canonicalPath(result);
}
std::wstring processPath(HANDLE process) {
  std::wstring result(32768, L'\0');
  DWORD size = static_cast<DWORD>(result.size());
  if (!QueryFullProcessImageNameW(process, 0, result.data(), &size)) winCheck(GetLastError(), "Query process image");
  result.resize(size);
  return canonicalPath(result);
}
std::wstring elevatedUser(HANDLE process) {
  Handle token;
  if (!OpenProcessToken(process, TOKEN_QUERY, &token.value)) winCheck(GetLastError(), "Open process token");
  TOKEN_ELEVATION elevation{};
  DWORD size = 0;
  if (!GetTokenInformation(token.value, TokenElevation, &elevation, sizeof(elevation), &size))
    winCheck(GetLastError(), "Read token elevation");
  ng::require(elevation.TokenIsElevated != 0, "An elevated same-user process is required");
  GetTokenInformation(token.value, TokenUser, nullptr, 0, &size);
  ng::require(size > 0 && size <= 65536, "Invalid token identity size");
  std::vector<std::uint8_t> storage(size);
  if (!GetTokenInformation(token.value, TokenUser, storage.data(), size, &size)) winCheck(GetLastError(), "Read token identity");
  LPWSTR text = nullptr;
  if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &text))
    winCheck(GetLastError(), "Convert token identity");
  const std::wstring result(text);
  LocalFree(text);
  return result;
}
class ScHandle {
 public:
  SC_HANDLE value = nullptr;
  ScHandle() = default;
  explicit ScHandle(SC_HANDLE handle) : value(handle) {}
  ~ScHandle() { reset(); }
  ScHandle(const ScHandle&) = delete;
  ScHandle& operator=(const ScHandle&) = delete;
  ScHandle(ScHandle&& other) noexcept : value(std::exchange(other.value, nullptr)) {}
  ScHandle& operator=(ScHandle&& other) noexcept {
    if (this != &other) {
      reset();
      value = std::exchange(other.value, nullptr);
    }
    return *this;
  }
  void reset() {
    if (value) CloseServiceHandle(value);
    value = nullptr;
  }
  bool valid() const { return value != nullptr; }
};

constexpr wchar_t SessionGuardServiceName[] = L"ClashPartyNetworkGuard";
constexpr wchar_t SessionGuardServiceDisplayName[] = L"Clash Party Session Network Guard";

DWORD currentSession() {
  DWORD session = 0;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) winCheck(GetLastError(), "Read logon session");
  return session;
}
std::wstring pipeNameFor(const std::wstring& sid, DWORD session) {
  return L"\\\\.\\pipe\\ClashParty.NetworkGuard.v1." + sid + L"." + std::to_wstring(session);
}
std::wstring pipeName(const std::wstring& sid) {
  return pipeNameFor(sid, currentSession());
}
DWORD parseSessionId(const std::wstring& value) {
  ng::require(!value.empty() && value.size() <= 10 &&
                  value.find_first_not_of(L"0123456789") == std::wstring::npos,
              "Invalid target logon session");
  const auto parsed = std::stoull(value);
  ng::require(parsed <= std::numeric_limits<DWORD>::max(), "Invalid target logon session");
  return static_cast<DWORD>(parsed);
}
void validateTargetSid(const std::wstring& sid) {
  ng::require(!sid.empty() && sid.size() <= 128 && sid != L"S-1-5-18", "Invalid target user SID");
  PSID rawSid = nullptr;
  if (!ConvertStringSidToSidW(sid.c_str(), &rawSid) || !rawSid)
    winCheck(GetLastError(), "Validate target user SID");
  LocalFree(rawSid);
}
bool isVerifiedGuardServiceProcess(DWORD pid, const std::wstring& expectedPath) {
  ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!scm.valid()) return false;
  ScHandle service(OpenServiceW(scm.value, SessionGuardServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
  if (!service.valid()) return false;
  SERVICE_STATUS_PROCESS ssp{};
  DWORD needed = 0;
  if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                            sizeof(ssp), &needed))
    return false;
  if ((ssp.dwCurrentState != SERVICE_RUNNING && ssp.dwCurrentState != SERVICE_START_PENDING) ||
      ssp.dwProcessId != pid)
    return false;
  DWORD configBytes = 0;
  QueryServiceConfigW(service.value, nullptr, 0, &configBytes);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || configBytes < sizeof(QUERY_SERVICE_CONFIGW) ||
      configBytes > 65536)
    return false;
  std::vector<std::uint8_t> buffer(configBytes);
  auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
  if (!QueryServiceConfigW(service.value, config, configBytes, &configBytes) || !config->lpBinaryPathName)
    return false;
  const std::wstring expectedBinary = L"\"" + expectedPath + L"\" --guard-service";
  return equalPath(config->lpBinaryPathName, expectedBinary);
}
bool waitGuardServiceStopped(DWORD timeoutMs) {
  ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (!scm.valid()) return false;
  ScHandle service(OpenServiceW(scm.value, SessionGuardServiceName, SERVICE_QUERY_STATUS));
  if (!service.valid()) return true;
  const auto deadline = GetTickCount64() + timeoutMs;
  for (;;) {
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                              sizeof(ssp), &needed))
      return false;
    if (ssp.dwCurrentState == SERVICE_STOPPED) return true;
    if (GetTickCount64() >= deadline) return false;
    Sleep(50);
  }
}
Handle verifyClientPeer(DWORD pid, const std::wstring& sid, DWORD expectedSession) {
  Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
  handleCheck(process, "Open IPC peer");
  DWORD session = std::numeric_limits<DWORD>::max();
  if (!ProcessIdToSessionId(pid, &session)) winCheck(GetLastError(), "Read IPC peer session");
  ng::require(session == expectedSession && elevatedUser(process.value) == sid &&
                  equalPath(processPath(process.value), selfPath()),
              "IPC peer identity does not match this elevated helper");
  return process;
}
struct VerifiedServer {
  Handle process;
  bool canSynchronize = false;
};
VerifiedServer verifyServerPeer(DWORD pid, const std::wstring& sid) {
  bool canSync = true;
  Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
  if (!process.valid() && GetLastError() == ERROR_ACCESS_DENIED) {
    canSync = false;
    process = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
  }
  handleCheck(process, "Open IPC peer");
  DWORD session = std::numeric_limits<DWORD>::max();
  if (!ProcessIdToSessionId(pid, &session)) winCheck(GetLastError(), "Read IPC peer session");
  const auto expectedPath = selfPath();
  const bool sameImage = equalPath(processPath(process.value), expectedPath);
  if (session == currentSession()) {
    ng::require(sameImage && elevatedUser(process.value) == sid,
                "IPC peer identity does not match this elevated helper");
    return {std::move(process), canSync};
  }
  if (session == 0 && sameImage && isVerifiedGuardServiceProcess(pid, expectedPath)) {
    return {std::move(process), canSync};
  }
  throw std::runtime_error("IPC peer identity does not match this elevated helper");
}

DWORD io(HANDLE pipe, bool write, std::vector<std::uint8_t>& bytes) {
  Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  handleCheck(event, "Create I/O event");
  OVERLAPPED overlapped{};
  overlapped.hEvent = event.value;
  DWORD transferred = 0;
  const auto size = static_cast<DWORD>(bytes.size());
  const BOOL done = write ? WriteFile(pipe, bytes.data(), size, &transferred, &overlapped)
                          : ReadFile(pipe, bytes.data(), size, &transferred, &overlapped);
  if (!done) {
    const DWORD error = GetLastError();
    if (error != ERROR_IO_PENDING) winCheck(error, "Named pipe I/O");
    const DWORD wait = WaitForSingleObject(event.value, ng::IoTimeoutMs);
    if (wait != WAIT_OBJECT_0) {
      CancelIoEx(pipe, &overlapped);
      GetOverlappedResult(pipe, &overlapped, &transferred, TRUE);
      throw std::runtime_error("Named pipe I/O timed out");
    }
    if (!GetOverlappedResult(pipe, &overlapped, &transferred, FALSE)) winCheck(GetLastError(), "Complete named pipe I/O");
  }
  if (write) ng::require(transferred == size, "Incomplete named pipe write");
  return transferred;
}
std::vector<std::uint8_t> readMessage(HANDLE pipe) {
  std::vector<std::uint8_t> bytes(ng::MaxMessage);
  const auto size = io(pipe, false, bytes);
  ng::require(size > 0, "Empty named pipe message");
  bytes.resize(size);
  return bytes;
}
void writeMessage(HANDLE pipe, const std::string& message) {
  ng::require(!message.empty() && message.size() <= ng::MaxMessage, "Invalid response size");
  std::vector<std::uint8_t> bytes(message.begin(), message.end());
  io(pipe, true, bytes);
}

// IF_TYPE_PROP_VIRTUAL alone is insufficient: match the adapter's actual driver service as well.
std::wstring adapterDriverService(const GUID& interfaceGuid) {
  wchar_t guidText[40]{};
  ng::require(StringFromGUID2(interfaceGuid, guidText, 40) > 0, "Cannot format interface GUID");
  HDEVINFO devices = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
  if (devices == INVALID_HANDLE_VALUE) winCheck(GetLastError(), "Enumerate network devices");
  std::wstring matchedService;
  try {
    SP_DEVINFO_DATA device{};
    device.cbSize = sizeof(device);
    for (DWORD index = 0; SetupDiEnumDeviceInfo(devices, index, &device); index++) {
      HKEY key = SetupDiOpenDevRegKey(devices, &device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
      if (key == INVALID_HANDLE_VALUE) continue;
      DWORD type = 0;
      wchar_t instance[256]{};
      DWORD length = sizeof(instance);
      const auto result = RegQueryValueExW(key, L"NetCfgInstanceId", nullptr, &type,
                                           reinterpret_cast<LPBYTE>(instance), &length);
      RegCloseKey(key);
      if (result != ERROR_SUCCESS || type != REG_SZ || length < sizeof(wchar_t) ||
          length > sizeof(instance) || length % sizeof(wchar_t) != 0 ||
          instance[(length / sizeof(wchar_t)) - 1] != L'\0' || _wcsicmp(instance, guidText) != 0)
        continue;
      wchar_t service[256]{};
      DWORD serviceLength = 0;
      if (SetupDiGetDeviceRegistryPropertyW(devices, &device, SPDRP_SERVICE, &type,
                                            reinterpret_cast<PBYTE>(service), sizeof(service), &serviceLength) &&
          type == REG_SZ && serviceLength >= sizeof(wchar_t) && serviceLength <= sizeof(service) &&
          serviceLength % sizeof(wchar_t) == 0 && service[serviceLength / sizeof(wchar_t) - 1] == L'\0') {
        matchedService.assign(service);
      }
      break;
    }
  } catch (...) { SetupDiDestroyDeviceInfoList(devices); throw; }
  SetupDiDestroyDeviceInfoList(devices);
  return matchedService;
}
struct TunIdentity { NET_LUID luid{}; NET_IFINDEX index = 0; };
std::optional<TunIdentity> resolveTun(const std::wstring& name) {
  PMIB_IF_TABLE2 raw = nullptr;
  winCheck(GetIfTable2(&raw), "Enumerate interface aliases");
  std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
  std::optional<NET_LUID> luid;
  for (ULONG index = 0; index < table->NumEntries; index++) {
    const auto& entry = table->Table[index];
    if (_wcsicmp(entry.Alias, name.c_str()) != 0) continue;
    // After a previous core exits, Windows can retain a phantom Wintun entry in GetIfTable2
    // with IfOperStatusNotPresent after WintunCloseAdapter already removed its PnP device node.
    // Ignore non-present ghost entries so arm never rejects a tearing-down/stale TUN alias,
    // while any present non-Wintun interface (e.g. Ethernet/Wi-Fi) is still rejected immediately.
    if (entry.OperStatus == IfOperStatusNotPresent) continue;
    ng::require(!luid.has_value(), "Ambiguous TUN alias");
    luid = entry.InterfaceLuid;
  }
  if (!luid) return std::nullopt;
  MIB_IF_ROW2 row{};
  row.InterfaceLuid = *luid;
  winCheck(GetIfEntry2(&row), "Inspect TUN interface");
  const auto service = adapterDriverService(row.InterfaceGuid);
  const bool isWintun = _wcsicmp(service.c_str(), L"Wintun") == 0;
  const bool valid = row.Type == IF_TYPE_PROP_VIRTUAL && !row.InterfaceAndOperStatusFlags.HardwareInterface &&
                     !row.InterfaceAndOperStatusFlags.ConnectorPresent && isWintun;
  if (!valid) {
    throw std::runtime_error("The configured TUN alias is not a Wintun virtual interface (type=" +
                             std::to_string(row.Type) + ", hw=" +
                             std::to_string(row.InterfaceAndOperStatusFlags.HardwareInterface ? 1 : 0) +
                             ", conn=" + std::to_string(row.InterfaceAndOperStatusFlags.ConnectorPresent ? 1 : 0) +
                             ", oper=" + std::to_string(static_cast<int>(row.OperStatus)) +
                             ", svc=" + (service.empty() ? std::string("none") : utf8(service)) + ")");
  }
  return TunIdentity{row.InterfaceLuid, row.InterfaceIndex};
}

struct Candidate {
  std::wstring corePath;
  std::wstring tunName;
  Handle file;
  Handle process;
  DWORD corePid = 0;
  std::optional<TunIdentity> tun;
};
Candidate prepare(const ng::Request& request, const std::wstring& sid) {
  Candidate candidate;
  candidate.tunName = widen(request.tunName);
  const auto supplied = widen(request.corePath);
  ng::require(fs::path(supplied).is_absolute(), "Core path must be absolute");
  candidate.file = Handle(CreateFileW(supplied.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                     nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
  handleCheck(candidate.file, "Lock core executable identity");
  candidate.corePath = canonicalHandlePath(candidate.file.value);
  const auto core = fs::path(candidate.corePath);
  const auto directory = fs::path(selfPath()).parent_path().parent_path() / L"sidecar";
  const auto filename = core.filename().wstring();
  ng::require(equalPath(core.parent_path().wstring(), directory.wstring()) &&
                  (equalPath(filename, L"mihomo.exe") || equalPath(filename, L"mihomo-alpha.exe") ||
                   equalPath(filename, L"mihomo-smart.exe")),
              "Only bundled sibling sidecar executables may receive a core exception");
  BY_HANDLE_FILE_INFORMATION identity{};
  if (!GetFileInformationByHandle(candidate.file.value, &identity)) winCheck(GetLastError(), "Read core identity");
  ng::require((identity.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0,
              "Invalid core executable identity");
  candidate.tun = resolveTun(candidate.tunName);
  if (request.operation == ng::Operation::Acquire) {
    ng::require(candidate.tun.has_value(), "The actual Wintun interface is not ready");
    candidate.corePid = request.corePid;
    candidate.process = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, request.corePid));
    handleCheck(candidate.process, "Open core process");
    ng::require(WaitForSingleObject(candidate.process.value, 0) == WAIT_TIMEOUT &&
                    equalPath(processPath(candidate.process.value), candidate.corePath) &&
                    elevatedUser(candidate.process.value) == sid,
                "Core PID does not match the elevated bundled executable");
  } else {
    // An existing interface with the requested alias may belong to an unrelated process.
    // Arm is deliberately a closed startup barrier; only verified acquisition opens TUN egress.
    candidate.tun.reset();
  }
  return candidate;
}

FWPM_FILTER_CONDITION0 condition(const GUID& key, FWP_DATA_TYPE type) {
  FWPM_FILTER_CONDITION0 value{};
  value.fieldKey = key;
  value.matchType = FWP_MATCH_EQUAL;
  value.conditionValue.type = type;
  return value;
}
class AppID {
 public:
  FWP_BYTE_BLOB* value = nullptr;
  explicit AppID(const std::wstring& executable) {
    winCheck(FwpmGetAppIdFromFileName0(executable.c_str(), &value), "Resolve executable AppID");
  }
  ~AppID() { if (value) FwpmFreeMemory0(reinterpret_cast<void**>(&value)); }
  AppID(const AppID&) = delete;
  AppID& operator=(const AppID&) = delete;
};
std::wstring dhcpServicePath() {
  std::wstring directory(32768, L'\0');
  const auto size = GetSystemDirectoryW(directory.data(), static_cast<UINT>(directory.size()));
  ng::require(size > 0 && size < directory.size(), "Cannot locate the Windows DHCP service host");
  directory.resize(size);
  return canonicalPath((fs::path(directory) / L"svchost.exe").wstring());
}
class Guard {
  HANDLE engine_ = nullptr;
  GUID provider_{};
  GUID sublayer_{};
  std::vector<UINT64> filters_;
  std::optional<Candidate> active_;

  void verifyFilter(UINT64 id) const {
    FWPM_FILTER0* filter = nullptr;
    winCheck(FwpmFilterGetById0(engine_, id, &filter), "Verify owned WFP filter");
    const bool valid = filter && filter->providerKey && IsEqualGUID(*filter->providerKey, provider_) &&
                       IsEqualGUID(filter->subLayerKey, sublayer_) &&
                       (filter->flags & FWPM_FILTER_FLAG_DISABLED) == 0;
    FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
    ng::require(valid, "An owned WFP filter is no longer active");
  }

  void initialize() {
    if (engine_) return;
    FWPM_SESSION0 session{};
    session.displayData.name = const_cast<wchar_t*>(L"Clash Party network guard session");
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.txnWaitTimeoutInMSec = ng::IoTimeoutMs;
    winCheck(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine_), "Open dynamic WFP session");
    try {
      for (auto* key : {&provider_, &sublayer_}) {
        const auto result = UuidCreate(key);
        if (result != RPC_S_UUID_LOCAL_ONLY) winCheck(result, "Create owned WFP GUID");
      }
      FWPM_PROVIDER0 provider{};
      provider.providerKey = provider_;
      provider.displayData.name = const_cast<wchar_t*>(L"Clash Party session network guard");
      winCheck(FwpmProviderAdd0(engine_, &provider, nullptr), "Add owned WFP provider");
      FWPM_SUBLAYER0 sublayer{};
      sublayer.subLayerKey = sublayer_;
      sublayer.providerKey = &provider_;
      sublayer.displayData.name = const_cast<wchar_t*>(L"Clash Party session guard rules");
      sublayer.weight = 0xFFFE;
      winCheck(FwpmSubLayerAdd0(engine_, &sublayer, nullptr), "Add owned WFP sublayer");
    } catch (...) { FwpmEngineClose0(engine_); engine_ = nullptr; throw; }
  }
  void add(const GUID& layer, FWP_ACTION_TYPE action, UINT8 weight,
           std::vector<FWPM_FILTER_CONDITION0> conditions, std::vector<UINT64>& ids) {
    FWPM_FILTER0 filter{};
    filter.displayData.name = const_cast<wchar_t*>(action == FWP_ACTION_PERMIT ? L"Clash Party scoped exception" : L"Clash Party direct egress block");
    filter.providerKey = &provider_;
    filter.layerKey = layer;
    filter.subLayerKey = sublayer_;
    // Default filter permit is soft; default filter block is hard. Never clear action rights
    // on an exception: another provider's firewall denial must remain able to block it.
    filter.flags = 0;
    filter.action.type = action;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = weight;
    filter.numFilterConditions = static_cast<UINT32>(conditions.size());
    filter.filterCondition = conditions.empty() ? nullptr : conditions.data();
    UINT64 id = 0;
    winCheck(FwpmFilterAdd0(engine_, &filter, nullptr, &id), "Add owned WFP filter");
    ids.push_back(id);
  }
  void layerRules(const GUID& layer, bool ipv6, Candidate& candidate, FWP_BYTE_BLOB* app, FWP_BYTE_BLOB* dhcpApp,
                  std::vector<UINT64>& ids) {
    auto application = condition(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE);
    application.conditionValue.byteBlob = app;
    add(layer, FWP_ACTION_PERMIT, 15, {application}, ids);
    auto loopback = condition(FWPM_CONDITION_FLAGS, FWP_UINT32);
    loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
    loopback.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    add(layer, FWP_ACTION_PERMIT, 15, {loopback}, ids);
    if (ng::allowTun(candidate.corePid, candidate.process.valid(), candidate.tun.has_value())) {
      auto tun = condition(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64);
      tun.conditionValue.uint64 = &candidate.tun->luid.Value;
      add(layer, FWP_ACTION_PERMIT, 14, {tun}, ids);
    }
    // LAN services are preserved, but a physical LAN resolver is not an exception to port 53 or 853 (DoT).
    for (UINT16 dnsPort : {UINT16(53), UINT16(853)}) {
      auto dns = condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16);
      dns.conditionValue.uint16 = dnsPort;
      add(layer, FWP_ACTION_BLOCK, 13, {dns}, ids);
    }
    if (!ipv6) {
      for (const auto& prefix : ng::LocalV4) {
        FWP_V4_ADDR_AND_MASK range{prefix.address, prefix.mask};
        auto local = condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK);
        local.conditionValue.v4AddrMask = &range;
        add(layer, FWP_ACTION_PERMIT, 12, {local}, ids);
      }
    } else {
      for (const auto& prefix : ng::LocalV6) {
        FWP_V6_ADDR_AND_MASK range{};
        std::copy(prefix.address.begin(), prefix.address.end(), range.addr);
        range.prefixLength = prefix.length;
        auto local = condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK);
        local.conditionValue.v6AddrMask = &range;
        add(layer, FWP_ACTION_PERMIT, 12, {local}, ids);
      }
      for (UINT16 type : {UINT16(133), UINT16(135), UINT16(136)}) {
        auto protocol = condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8);
        protocol.conditionValue.uint8 = IPPROTO_ICMPV6;
        auto icmp = condition(FWPM_CONDITION_ICMP_TYPE, FWP_UINT16);
        icmp.conditionValue.uint16 = type;
        auto code = condition(FWPM_CONDITION_ICMP_CODE, FWP_UINT16);
        code.conditionValue.uint16 = 0;
        add(layer, FWP_ACTION_PERMIT, 12, {protocol, icmp, code}, ids);
      }
    }
    // DHCP renewal can use a public server address. Scope this exception to the actual
    // Windows service-host AppID and client/server ports, never all applications on those ports.
    auto service = condition(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE);
    service.conditionValue.byteBlob = dhcpApp;
    auto protocol = condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8);
    protocol.conditionValue.uint8 = IPPROTO_UDP;
    auto localPort = condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16);
    localPort.conditionValue.uint16 = ipv6 ? 546 : 68;
    auto remotePort = condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16);
    remotePort.conditionValue.uint16 = ipv6 ? 547 : 67;
    add(layer, FWP_ACTION_PERMIT, 12, {service, protocol, localPort, remotePort}, ids);
    add(layer, FWP_ACTION_BLOCK, 0, {}, ids);
  }

 private:
  void resetSession() noexcept {
    if (engine_) {
      FwpmEngineClose0(engine_);
      engine_ = nullptr;
    }
    filters_.clear();
    active_.reset();
  }
  void replaceOnce(Candidate& candidate, FWP_BYTE_BLOB* app, FWP_BYTE_BLOB* dhcp) {
    initialize();
    winCheck(FwpmTransactionBegin0(engine_, 0), "Begin WFP replacement");
    try {
      // WFP commits the delete/add set atomically. Any validation/add/commit failure leaves
      // the previous rules and file/process identity alive, including during automatic restart.
      for (const auto id : filters_) {
        verifyFilter(id);
        winCheck(FwpmFilterDeleteById0(engine_, id), "Delete owned filter in transaction");
      }
      std::vector<UINT64> replacement;
      layerRules(FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, candidate, app, dhcp, replacement);
      layerRules(FWPM_LAYER_ALE_AUTH_CONNECT_V6, true, candidate, app, dhcp, replacement);
      layerRules(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false, candidate, app, dhcp, replacement);
      layerRules(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, candidate, app, dhcp, replacement);
      winCheck(FwpmTransactionCommit0(engine_), "Commit WFP replacement");
      filters_ = std::move(replacement);
      active_ = std::move(candidate);
    } catch (...) { FwpmTransactionAbort0(engine_); throw; }
  }

 public:
  ~Guard() { if (engine_) FwpmEngineClose0(engine_); }
  void replace(Candidate candidate) {
    AppID app(candidate.corePath);
    AppID dhcp(dhcpServicePath());
    const bool hadSession = engine_ != nullptr;
    try {
      replaceOnce(candidate, app.value, dhcp.value);
    } catch (...) {
      if (!hadSession) throw;
      // BFE restart or external filter deletion invalidates the dynamic session handle;
      // reset and re-establish a fresh WFP session once instead of permanently wedging.
      resetSession();
      replaceOnce(candidate, app.value, dhcp.value);
    }
  }
  void release() {
    HANDLE engine = engine_;
    engine_ = nullptr;
    filters_.clear();
    active_.reset();
    if (engine) {
      winCheck(FwpmEngineClose0(engine), "Release owned dynamic WFP session");
    }
  }
  std::string status() const {
    // A BFE restart or an administrator removing our rules must not leave a stale active report.
    for (const auto id : filters_) verifyFilter(id);
    std::ostringstream out;
    out << "{\"protocolVersion\":1,\"active\":" << (active_ ? "true" : "false")
        << ",\"guardPid\":" << GetCurrentProcessId() << ",\"corePid\":";
    if (active_ && active_->corePid) out << active_->corePid; else out << "null";
    out << ",\"coreAlive\":" << ((active_ && active_->process.valid() && WaitForSingleObject(active_->process.value, 0) == WAIT_TIMEOUT) ? "true" : "false");
    out << ",\"corePath\":" << (active_ ? json(utf8(active_->corePath)) : "null")
        << ",\"tunName\":" << (active_ ? json(utf8(active_->tunName)) : "null") << ",\"tunLuid\":";
    if (active_ && active_->tun) out << json(std::to_string(active_->tun->luid.Value)); else out << "null";
    out << ",\"tunIndex\":";
    if (active_ && active_->tun) out << active_->tun->index; else out << "null";
    out << ",\"filterCount\":" << filters_.size() << '}';
    return out.str();
  }
};

std::string absentStatus() {
  return "{\"protocolVersion\":1,\"active\":false,\"guardPid\":null,\"corePid\":null,\"coreAlive\":false,\"corePath\":null,\"tunName\":null,\"tunLuid\":null,\"tunIndex\":null,\"filterCount\":0}";
}
std::string errorJson(const std::exception& error) {
  return "{\"protocolVersion\":1,\"error\":" + json(error.what()) + '}';
}
bool connect(HANDLE pipe, HANDLE stopEvent = nullptr) {
  Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  handleCheck(event, "Create connection event");
  OVERLAPPED overlapped{};
  overlapped.hEvent = event.value;
  if (!ConnectNamedPipe(pipe, &overlapped)) {
    const DWORD error = GetLastError();
    if (error == ERROR_PIPE_CONNECTED) return true;
    if (error != ERROR_IO_PENDING) winCheck(error, "Accept local client");
    if (stopEvent) {
      HANDLE waits[2] = {event.value, stopEvent};
      const DWORD waited = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
      if (waited == WAIT_OBJECT_0 + 1) {
        CancelIoEx(pipe, &overlapped);
        DWORD ignored = 0;
        GetOverlappedResult(pipe, &overlapped, &ignored, TRUE);
        return false;
      }
      winCheck(waited == WAIT_OBJECT_0 ? ERROR_SUCCESS : GetLastError(), "Wait for local client");
    } else {
      winCheck(WaitForSingleObject(event.value, INFINITE) == WAIT_OBJECT_0 ? ERROR_SUCCESS : GetLastError(),
               "Wait for local client");
    }
    DWORD transferred = 0;
    if (!GetOverlappedResult(pipe, &overlapped, &transferred, FALSE))
      winCheck(GetLastError(), "Complete local connection");
  }
  return true;
}

SERVICE_STATUS_HANDLE g_guardServiceStatusHandle = nullptr;
HANDLE g_guardStopEvent = nullptr;

void reportGuardServiceState(DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0) {
  if (!g_guardServiceStatusHandle) return;
  SERVICE_STATUS status{};
  status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  status.dwCurrentState = state;
  status.dwControlsAccepted = (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
  status.dwWin32ExitCode = win32ExitCode;
  status.dwWaitHint = waitHint;
  SetServiceStatus(g_guardServiceStatusHandle, &status);
}

DWORD WINAPI guardServiceCtrlHandler(DWORD control, DWORD eventType, LPVOID eventData, LPVOID context) {
  (void)eventType;
  (void)eventData;
  (void)context;
  switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
      reportGuardServiceState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
      if (g_guardStopEvent) SetEvent(g_guardStopEvent);
      return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
      return NO_ERROR;
    default:
      return ERROR_CALL_NOT_IMPLEMENTED;
  }
}

std::wstring guardServiceErrorPath() {
  std::wstring base(MAX_PATH, L'\0');
  const DWORD len = GetEnvironmentVariableW(L"ProgramData", base.data(), static_cast<DWORD>(base.size()));
  if (len > 0 && len < base.size()) {
    base.resize(len);
  } else {
    base = L"C:\\ProgramData";
  }
  return base + L"\\ClashParty\\guard-service-error.txt";
}

void writeGuardServiceError(const std::string& message) {
  try {
    const auto path = guardServiceErrorPath();
    CreateDirectoryW(fs::path(path).parent_path().c_str(), nullptr);
    Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid()) return;
    const auto bounded = message.substr(0, 256);
    DWORD written = 0;
    WriteFile(file.value, bounded.data(), static_cast<DWORD>(bounded.size()), &written, nullptr);
  } catch (...) {}
}

void clearGuardServiceError() {
  DeleteFileW(guardServiceErrorPath().c_str());
}

std::string readGuardServiceError() {
  Handle file(CreateFileW(guardServiceErrorPath().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
  if (!file.valid()) return {};
  std::string out(256, '\0');
  DWORD read = 0;
  if (!ReadFile(file.value, out.data(), static_cast<DWORD>(out.size()), &read, nullptr) || read == 0) return {};
  out.resize(read);
  return out;
}

void serveSession(const std::wstring& sid, DWORD targetSession, bool emitReady, HANDLE stopEvent,
                  bool reportServiceRunning, bool requireNoJob) {
  if (requireNoJob) {
    // A direct child in an inheritable kill-on-close job would not survive an app crash.
    // Windows Services hosted by services.exe are already independent of the app's job tree
    // even when Windows 11 SCM/OS assigns services to a system accounting job.
    BOOL inJob = FALSE;
    if (!IsProcessInJob(GetCurrentProcess(), nullptr, &inJob)) winCheck(GetLastError(), "Inspect process job");
    ng::require(!inJob, "Guard must be launched as an independent process outside an inherited Windows job");
  }
  // Filtering is machine-wide. Refuse a second session/user owner rather than install two
  // incompatible global policies whose respective core exceptions would block each other.
  PSECURITY_DESCRIPTOR ownerSecurity = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1,
                                                            &ownerSecurity, nullptr))
    winCheck(GetLastError(), "Create owner mutex ACL");
  SECURITY_ATTRIBUTES ownerAttributes{sizeof(SECURITY_ATTRIBUTES), ownerSecurity, FALSE};
  SetLastError(ERROR_SUCCESS);
  Handle owner(CreateMutexW(&ownerAttributes, FALSE, L"Global\\ClashParty.NetworkGuard.v1.Owner"));
  const DWORD ownerError = GetLastError();
  LocalFree(ownerSecurity);
  if (!owner.valid()) winCheck(ownerError == ERROR_SUCCESS ? ERROR_INVALID_HANDLE : ownerError,
                              "Reserve machine-wide guard ownership");
  ng::require(ownerError != ERROR_ALREADY_EXISTS, "Another network guard already owns this machine session");
  const std::wstring descriptor = L"D:P(A;;GA;;;SY)(A;;GA;;;" + sid + L")";
  PSECURITY_DESCRIPTOR security = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor.c_str(), SDDL_REVISION_1, &security, nullptr))
    winCheck(GetLastError(), "Create pipe ACL");
  SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), security, FALSE};
  Handle pipe(CreateNamedPipeW(pipeNameFor(sid, targetSession).c_str(),
                               PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                               PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                               1, static_cast<DWORD>(ng::MaxMessage), static_cast<DWORD>(ng::MaxMessage), ng::IoTimeoutMs, &attributes));
  LocalFree(security);
  handleCheck(pipe, "Create private local command pipe");
  Guard guard;
  if (reportServiceRunning) reportGuardServiceState(SERVICE_RUNNING);
  if (emitReady) std::cout << "READY\n" << std::flush;
  for (;;) {
    if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) return;
    try {
      if (!connect(pipe.value, stopEvent)) return;
    } catch (...) {
      // A client connecting and disappearing before authentication must not terminate the
      // rule owner. Keep the existing guard and recover the listener independently.
      DisconnectNamedPipe(pipe.value);
      if (stopEvent && WaitForSingleObject(stopEvent, 50) == WAIT_OBJECT_0) return;
      if (!stopEvent) Sleep(50);
      continue;
    }
    bool shouldExit = false;
    std::string response;
    try {
      const auto bytes = readMessage(pipe.value);
      ULONG clientPid = 0;
      if (!GetNamedPipeClientProcessId(pipe.value, &clientPid)) winCheck(GetLastError(), "Identify local client");
      verifyClientPeer(clientPid, sid, targetSession);
      const auto request = ng::decode(bytes);
      if (request.operation == ng::Operation::Arm || request.operation == ng::Operation::Acquire)
        guard.replace(prepare(request, sid));
      if (request.operation == ng::Operation::Release) {
        shouldExit = true;
        guard.release();
      }
      response = "0" + guard.status();
    } catch (const std::exception& error) {
      response = "1" + errorJson(error);
    }
    try {
      writeMessage(pipe.value, response);
      // A bounded acknowledgement avoids DisconnectNamedPipe discarding a reply before its
      // client has consumed it. FlushFileBuffers could wait forever on an unresponsive peer.
      const auto ack = readMessage(pipe.value);
      ng::require(ack.size() == 1 && ack[0] == 6, "Invalid response acknowledgement");
    } catch (...) {}
    DisconnectNamedPipe(pipe.value);
    if (shouldExit) return;
  }
}

void serve(const std::wstring& sid) {
  serveSession(sid, currentSession(), true, nullptr, false, true);
}

void WINAPI guardServiceMain(DWORD argc, LPWSTR* argv) {
  g_guardServiceStatusHandle = RegisterServiceCtrlHandlerExW(SessionGuardServiceName, guardServiceCtrlHandler, nullptr);
  if (!g_guardServiceStatusHandle) return;

  reportGuardServiceState(SERVICE_START_PENDING, NO_ERROR, 3000);
  clearGuardServiceError();
  DWORD exitCode = NO_ERROR;
  try {
    ng::require(argc == 3 && argv != nullptr && argv[1] != nullptr && argv[2] != nullptr,
                "ClashPartyNetworkGuard service requires target SID and session");
    const std::wstring targetSid(argv[1]);
    validateTargetSid(targetSid);
    const DWORD targetSession = parseSessionId(argv[2]);

    Handle stopEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    handleCheck(stopEvent, "Create guard service stop event");
    g_guardStopEvent = stopEvent.value;
    serveSession(targetSid, targetSession, false, stopEvent.value, true, false);
    g_guardStopEvent = nullptr;
  } catch (const std::exception& error) {
    g_guardStopEvent = nullptr;
    writeGuardServiceError(error.what());
    exitCode = ERROR_GEN_FAILURE;
  } catch (...) {
    g_guardStopEvent = nullptr;
    writeGuardServiceError("Unexpected guard service failure");
    exitCode = ERROR_GEN_FAILURE;
  }
  reportGuardServiceState(SERVICE_STOPPED, exitCode);
}

int runGuardService() {
  SERVICE_TABLE_ENTRYW table[] = {
      {const_cast<LPWSTR>(SessionGuardServiceName), guardServiceMain},
      {nullptr, nullptr},
  };
  if (!StartServiceCtrlDispatcherW(table)) {
    winCheck(GetLastError(), "Start ClashPartyNetworkGuard service dispatcher");
  }
  return 0;
}

int client(const ng::Request& request, const std::wstring& sid) {
  const auto name = pipeName(sid);
  Handle pipe(CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
  if (!pipe.valid()) {
    const auto error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND && (request.operation == ng::Operation::Status || request.operation == ng::Operation::Release)) {
      std::cout << absentStatus() << '\n'; return 0;
    }
    if (error == ERROR_PIPE_BUSY && WaitNamedPipeW(name.c_str(), ng::IoTimeoutMs))
      pipe = Handle(CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
    handleCheck(pipe, "Connect to existing guard");
  }
  ULONG server = 0;
  if (!GetNamedPipeServerProcessId(pipe.value, &server)) winCheck(GetLastError(), "Identify guard server");
  const auto serverPeer = verifyServerPeer(server, sid);
  DWORD mode = PIPE_READMODE_MESSAGE;
  if (!SetNamedPipeHandleState(pipe.value, &mode, nullptr, nullptr)) winCheck(GetLastError(), "Set pipe message mode");
  auto bytes = ng::encode(request);
  io(pipe.value, true, bytes);
  const auto response = readMessage(pipe.value);
  ng::require(response.size() > 1 && (response[0] == '0' || response[0] == '1'), "Invalid helper response");
  std::vector<std::uint8_t> ack{6};
  io(pipe.value, true, ack);
  if (response[0] == '0' && request.operation == ng::Operation::Release) {
    if (serverPeer.canSynchronize) {
      ng::require(WaitForSingleObject(serverPeer.process.value, ng::IoTimeoutMs) == WAIT_OBJECT_0,
                  "Guard released its rules but did not finish exiting");
    } else {
      ng::require(waitGuardServiceStopped(ng::IoTimeoutMs),
                  "Guard released its rules but service did not finish stopping");
    }
  }
  std::cout << std::string(response.begin() + 1, response.end()) << '\n';
  return response[0] == '0' ? 0 : 1;
}

int startViaGuardService(const std::wstring& sid) {
  const std::wstring sessionStr = std::to_wstring(currentSession());
  const std::wstring binaryPath = L"\"" + selfPath() + L"\" --guard-service";
  ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
  if (!scm.valid()) winCheck(GetLastError(), "Open Service Control Manager for session guard");

  ScHandle service(OpenServiceW(scm.value, SessionGuardServiceName, SERVICE_ALL_ACCESS));
  if (!service.valid()) {
    service = ScHandle(CreateServiceW(
        scm.value, SessionGuardServiceName, SessionGuardServiceDisplayName, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, binaryPath.c_str(),
        nullptr, nullptr, L"BFE\0", nullptr, nullptr));
    if (!service.valid()) winCheck(GetLastError(), "Create ClashPartyNetworkGuard service");
  } else {
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                             sizeof(ssp), &needed) &&
        ssp.dwCurrentState == SERVICE_STOP_PENDING) {
      waitGuardServiceStopped(3000);
    }
    if (!ChangeServiceConfigW(service.value, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                              SERVICE_ERROR_NORMAL, binaryPath.c_str(), nullptr, nullptr, L"BFE\0",
                              nullptr, nullptr, SessionGuardServiceDisplayName)) {
      winCheck(GetLastError(), "Update ClashPartyNetworkGuard service config");
    }
  }

  clearGuardServiceError();
  LPCWSTR serviceArgs[2] = {sid.c_str(), sessionStr.c_str()};
  if (!StartServiceW(service.value, 2, serviceArgs)) {
    const DWORD err = GetLastError();
    if (err != ERROR_SERVICE_ALREADY_RUNNING) {
      winCheck(err, "Start ClashPartyNetworkGuard service");
    }
  }

  const auto name = pipeName(sid);
  const auto deadline = GetTickCount64() + 6000;
  for (;;) {
    if (WaitNamedPipeW(name.c_str(), 100)) break;
    const DWORD waitErr = GetLastError();
    if (waitErr == ERROR_SEM_TIMEOUT) break;
    if (waitErr != ERROR_FILE_NOT_FOUND) winCheck(waitErr, "Wait for session guard command pipe");
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                             sizeof(ssp), &needed) &&
        ssp.dwCurrentState == SERVICE_STOPPED) {
      const auto detail = readGuardServiceError();
      if (!detail.empty()) {
        throw std::runtime_error("ClashPartyNetworkGuard service failed: " + detail);
      }
      throw std::runtime_error("ClashPartyNetworkGuard service exited before opening command pipe (" +
                               std::to_string(ssp.dwWin32ExitCode) + ")");
    }
    if (GetTickCount64() >= deadline) {
      throw std::runtime_error("ClashPartyNetworkGuard service did not confirm startup within 6 seconds");
    }
    Sleep(50);
  }
  ng::Request status;
  status.operation = ng::Operation::Status;
  return client(status, sid);
}

int start(const std::wstring& sid) {
  try {
    auto child = ng::launch::independent(selfPath(), L"serve");
    const auto line = ng::launch::startupLine(child);
    if (line != "READY") {
      // This bounded startup message comes only from our canonical executable. Preserve the
      // native error JSON instead of hiding it behind an eventual pipe-not-found error.
      if (line.rfind("{\"protocolVersion\":1,\"error\":", 0) != 0)
        throw std::runtime_error("Invalid independent guard startup response");
      std::cout << line << '\n';
      return 1;
    }
    ng::Request status;
    status.operation = ng::Operation::Status;
    // Reuse authenticated IPC: READY alone is not proof of a working command pipe.
    return client(status, sid);
  } catch (const std::exception& error) {
    const std::string reason = error.what();
    if (reason.find("retained the guard in a parent job") == std::string::npos &&
        reason.find("parent Windows job must permit breakaway") == std::string::npos) {
      throw;
    }
    // Windows 11 UAC / PCA / Task Scheduler / remote launchers often attach a non-breakaway
    // parent job. Fall back to an on-demand SCM service launched by services.exe outside every
    // user-session job while preserving identical dynamic WFP ownership and IPC authentication.
    return startViaGuardService(sid);
  }
}

ng::Request arguments(int argc, wchar_t** argv) {
  ng::require(argc >= 2, "Expected a fixed command: start, serve, status, arm, acquire, release or recover");
  const std::wstring command(argv[1]);
  ng::Request request;
  if (command == L"status") request.operation = ng::Operation::Status;
  else if (command == L"release" || command == L"recover") request.operation = ng::Operation::Release;
  else if (command == L"arm") request.operation = ng::Operation::Arm;
  else if (command == L"acquire") request.operation = ng::Operation::Acquire;
  else throw std::runtime_error("Unknown command");
  bool pathSeen = false, tunSeen = false, pidSeen = false;
  for (int index = 2; index < argc; index += 2) {
    ng::require(index + 1 < argc, "Missing command value");
    const std::wstring flag(argv[index]), value(argv[index + 1]);
    if (flag == L"--core-path" && !pathSeen) { request.corePath = narrow16(value); pathSeen = true; }
    else if (flag == L"--tun-name" && !tunSeen) { request.tunName = narrow16(value); tunSeen = true; }
    else if (flag == L"--core-pid" && !pidSeen) {
      ng::require(!value.empty() && value.size() <= 10 && value.find_first_not_of(L"0123456789") == std::wstring::npos, "Invalid core PID");
      const auto pid = std::stoull(value);
      ng::require(pid > 0 && pid <= std::numeric_limits<DWORD>::max(), "Invalid core PID");
      request.corePid = static_cast<DWORD>(pid); pidSeen = true;
    } else throw std::runtime_error("Unknown or repeated command argument");
  }
  ng::validate(request);
  return request;
}

// ============================================================================
// Pre-logon boot-leak guard service (opt-in, boot-time + dynamic WFP handoff)
// ============================================================================
// Phase A: FWPM_FILTER_FLAG_BOOTTIME filters under BootProviderKey block direct
//          public egress & port 53/853 from kernel boot until BFE finishes init
//          (WFP automatically deactivates BOOTTIME filters once BFE starts).
// Phase B: ClashPartyBootGuard Windows Service (--service, depends on BFE) holds
//          a FWPM_SESSION_FLAG_DYNAMIC WFP session before user logon and releases
//          it automatically once the user-session runtime guard mutex appears,
//          or whenever boot-disable / service stop is triggered (zero lockout).

// Shared ScHandle is defined near the top of this file.

constexpr GUID BootProviderKey = {
    0xe9a1b7c4, 0x8d52, 0x4f31, {0x9b, 0x18, 0x7c, 0x64, 0xe2, 0xd0, 0xa1, 0x01}};
constexpr GUID BootSubLayerKey = {
    0xe9a1b7c4, 0x8d52, 0x4f31, {0x9b, 0x18, 0x7c, 0x64, 0xe2, 0xd0, 0xa1, 0x02}};
constexpr wchar_t BootServiceName[] = L"ClashPartyBootGuard";
constexpr wchar_t BootServiceDisplayName[] = L"Clash Party Boot-Leak Guard";

std::wstring bootDataDir() {
  std::wstring base(MAX_PATH, L'\0');
  const DWORD len = GetEnvironmentVariableW(L"ProgramData", base.data(), static_cast<DWORD>(base.size()));
  if (len > 0 && len < base.size()) {
    base.resize(len);
  } else {
    base = L"C:\\ProgramData";
  }
  return base + L"\\ClashParty";
}

std::wstring bootDisabledFlagPath() {
  return bootDataDir() + L"\\boot-guard-disabled";
}

bool isBootDisabled() {
  const DWORD attrs = GetFileAttributesW(bootDisabledFlagPath().c_str());
  return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

void setBootDisabled(bool disabled) {
  const auto dir = bootDataDir();
  const auto flag = bootDisabledFlagPath();
  if (disabled) {
    CreateDirectoryW(dir.c_str(), nullptr);
    Handle file(CreateFileW(flag.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    handleCheck(file, "Write boot-guard disabled sentinel");
  } else {
    if (!DeleteFileW(flag.c_str())) {
      const DWORD err = GetLastError();
      if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
        winCheck(err, "Remove boot-guard disabled sentinel");
      }
    }
  }
}

bool runtimeGuardOwnerPresent() {
  Handle mutex(OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\ClashParty.NetworkGuard.v1.Owner"));
  if (mutex.valid()) return true;
  return GetLastError() == ERROR_ACCESS_DENIED;
}

void addPreLogonFilter(HANDLE engine, const GUID& providerKey, const GUID& sublayerKey, UINT32 flags,
                       const GUID& layer, FWP_ACTION_TYPE action, UINT8 weight,
                       std::vector<FWPM_FILTER_CONDITION0> conditions, std::vector<UINT64>* ids) {
  FWPM_FILTER0 filter{};
  filter.displayData.name = const_cast<wchar_t*>(
      action == FWP_ACTION_PERMIT ? L"Clash Party boot-guard exception" : L"Clash Party boot-guard egress block");
  filter.providerKey = const_cast<GUID*>(&providerKey);
  filter.layerKey = layer;
  filter.subLayerKey = sublayerKey;
  filter.flags = flags;
  filter.action.type = action;
  filter.weight.type = FWP_UINT8;
  filter.weight.uint8 = weight;
  filter.numFilterConditions = static_cast<UINT32>(conditions.size());
  filter.filterCondition = conditions.empty() ? nullptr : conditions.data();
  UINT64 id = 0;
  winCheck(FwpmFilterAdd0(engine, &filter, nullptr, &id), "Add boot-guard WFP filter");
  if (ids) ids->push_back(id);
}

void addPreLogonLayerRules(HANDLE engine, const GUID& providerKey, const GUID& sublayerKey, UINT32 flags,
                           const GUID& layer, bool ipv6, FWP_BYTE_BLOB* dhcpApp, std::vector<UINT64>* ids) {
  auto makeCond = [](const GUID& key, FWP_DATA_TYPE type) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey = key;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = type;
    return c;
  };
  auto loopback = makeCond(FWPM_CONDITION_FLAGS, FWP_UINT32);
  loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
  loopback.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
  addPreLogonFilter(engine, providerKey, sublayerKey, flags, layer, FWP_ACTION_PERMIT, 15, {loopback}, ids);

  for (UINT16 dnsPort : {UINT16(53), UINT16(853)}) {
    auto dns = makeCond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16);
    dns.conditionValue.uint16 = dnsPort;
    addPreLogonFilter(engine, providerKey, sublayerKey, flags, layer, FWP_ACTION_BLOCK, 13, {dns}, ids);
  }

  if (!ipv6) {
    for (const auto& prefix : ng::LocalV4) {
      FWP_V4_ADDR_AND_MASK range{prefix.address, prefix.mask};
      auto local = makeCond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK);
      local.conditionValue.v4AddrMask = &range;
      addPreLogonFilter(engine, providerKey, sublayerKey, flags, layer, FWP_ACTION_PERMIT, 12, {local}, ids);
    }
  } else {
    for (const auto& prefix : ng::LocalV6) {
      FWP_V6_ADDR_AND_MASK range{};
      std::copy(prefix.address.begin(), prefix.address.end(), range.addr);
      range.prefixLength = prefix.length;
      auto local = makeCond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK);
      local.conditionValue.v6AddrMask = &range;
      addPreLogonFilter(engine, providerKey, sublayerKey, flags, layer, FWP_ACTION_PERMIT, 12, {local}, ids);
    }
    for (UINT16 type : {UINT16(133), UINT16(135), UINT16(136)}) {
      auto protocol = makeCond(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8);
      protocol.conditionValue.uint8 = IPPROTO_ICMPV6;
      auto icmp = makeCond(FWPM_CONDITION_ICMP_TYPE, FWP_UINT16);
      icmp.conditionValue.uint16 = type;
      auto code = makeCond(FWPM_CONDITION_ICMP_CODE, FWP_UINT16);
      code.conditionValue.uint16 = 0;
      addPreLogonFilter(engine, providerKey, sublayerKey, flags, layer, FWP_ACTION_PERMIT, 12,
                        {protocol, icmp, code}, ids);
    }
  }

  auto protocol = makeCond(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8);
  protocol.conditionValue.uint8 = IPPROTO_UDP;
  auto localPort = makeCond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16);
  localPort.conditionValue.uint16 = ipv6 ? 546 : 68;
  auto remotePort = makeCond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16);
  remotePort.conditionValue.uint16 = ipv6 ? 547 : 67;
  if (dhcpApp) {
    auto service = makeCond(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE);
    service.conditionValue.byteBlob = dhcpApp;
    addPreLogonFilter(engine, providerKey, sublayerKey, flags, layer, FWP_ACTION_PERMIT, 12,
                      {service, protocol, localPort, remotePort}, ids);
  } else {
    addPreLogonFilter(engine, providerKey, sublayerKey, flags, layer, FWP_ACTION_PERMIT, 12,
                      {protocol, localPort, remotePort}, ids);
  }

  addPreLogonFilter(engine, providerKey, sublayerKey, flags, layer, FWP_ACTION_BLOCK, 0, {}, ids);
}

const GUID BootLayers[] = {
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
};

void removeOwnedBootFiltersOnEngine(HANDLE engine) {
  for (const auto& layer : BootLayers) {
    FWPM_FILTER_ENUM_TEMPLATE0 tmpl{};
    tmpl.providerKey = const_cast<GUID*>(&BootProviderKey);
    tmpl.layerKey = layer;
    tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
    tmpl.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
    tmpl.actionMask = 0xFFFFFFFF;
    HANDLE enumHandle = nullptr;
    winCheck(FwpmFilterCreateEnumHandle0(engine, &tmpl, &enumHandle), "Enumerate owned boot-guard filters");
    try {
      for (;;) {
        FWPM_FILTER0** entries = nullptr;
        UINT32 returned = 0;
        winCheck(FwpmFilterEnum0(engine, enumHandle, 128, &entries, &returned), "Read owned boot-guard filters");
        if (returned == 0) {
          if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
          break;
        }
        for (UINT32 i = 0; i < returned; ++i) {
          if (entries[i] && entries[i]->providerKey && IsEqualGUID(*entries[i]->providerKey, BootProviderKey)) {
            const DWORD delErr = FwpmFilterDeleteById0(engine, entries[i]->filterId);
            if (delErr != ERROR_SUCCESS && delErr != FWP_E_FILTER_NOT_FOUND) {
              FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
              winCheck(delErr, "Delete owned boot-guard filter");
            }
          }
        }
        FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
      }
      FwpmFilterDestroyEnumHandle0(engine, enumHandle);
    } catch (...) {
      FwpmFilterDestroyEnumHandle0(engine, enumHandle);
      throw;
    }
  }

  const DWORD subErr = FwpmSubLayerDeleteByKey0(engine, &BootSubLayerKey);
  if (subErr != ERROR_SUCCESS && subErr != FWP_E_SUBLAYER_NOT_FOUND) {
    winCheck(subErr, "Delete boot-guard sublayer");
  }
  const DWORD provErr = FwpmProviderDeleteByKey0(engine, &BootProviderKey);
  if (provErr != ERROR_SUCCESS && provErr != FWP_E_PROVIDER_NOT_FOUND) {
    winCheck(provErr, "Delete boot-guard provider");
  }
}

void removeBootTimeFilters() {
  FWPM_SESSION0 session{};
  session.displayData.name = const_cast<wchar_t*>(L"Clash Party boot-guard cleanup");
  session.txnWaitTimeoutInMSec = ng::IoTimeoutMs;
  HANDLE engine = nullptr;
  winCheck(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), "Open WFP engine for boot cleanup");
  try {
    winCheck(FwpmTransactionBegin0(engine, 0), "Begin boot-guard cleanup transaction");
    try {
      removeOwnedBootFiltersOnEngine(engine);
      winCheck(FwpmTransactionCommit0(engine), "Commit boot-guard cleanup transaction");
    } catch (...) {
      FwpmTransactionAbort0(engine);
      throw;
    }
    FwpmEngineClose0(engine);
  } catch (...) {
    FwpmEngineClose0(engine);
    throw;
  }
}

void installBootTimeFilters() {
  FWPM_SESSION0 session{};
  session.displayData.name = const_cast<wchar_t*>(L"Clash Party boot-guard setup");
  session.txnWaitTimeoutInMSec = ng::IoTimeoutMs;
  HANDLE engine = nullptr;
  winCheck(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), "Open WFP engine for boot setup");
  try {
    winCheck(FwpmTransactionBegin0(engine, 0), "Begin boot-guard setup transaction");
    try {
      removeOwnedBootFiltersOnEngine(engine);

      FWPM_PROVIDER0 provider{};
      provider.providerKey = BootProviderKey;
      provider.displayData.name = const_cast<wchar_t*>(L"Clash Party boot-leak guard");
      provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
      winCheck(FwpmProviderAdd0(engine, &provider, nullptr), "Add boot-guard provider");

      FWPM_SUBLAYER0 sublayer{};
      sublayer.subLayerKey = BootSubLayerKey;
      sublayer.providerKey = const_cast<GUID*>(&BootProviderKey);
      sublayer.displayData.name = const_cast<wchar_t*>(L"Clash Party boot-leak guard rules");
      sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
      sublayer.weight = 0xFFFD;
      winCheck(FwpmSubLayerAdd0(engine, &sublayer, nullptr), "Add boot-guard sublayer");

      // Only FWPM_FILTER_FLAG_BOOTTIME is written to the store: Windows automatically
      // stops enforcing boot-time filters once BFE finishes starting, so they cannot
      // cause permanent post-boot network lockout.
      addPreLogonLayerRules(engine, BootProviderKey, BootSubLayerKey, FWPM_FILTER_FLAG_BOOTTIME,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, nullptr, nullptr);
      addPreLogonLayerRules(engine, BootProviderKey, BootSubLayerKey, FWPM_FILTER_FLAG_BOOTTIME,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6, true, nullptr, nullptr);
      addPreLogonLayerRules(engine, BootProviderKey, BootSubLayerKey, FWPM_FILTER_FLAG_BOOTTIME,
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false, nullptr, nullptr);
      addPreLogonLayerRules(engine, BootProviderKey, BootSubLayerKey, FWPM_FILTER_FLAG_BOOTTIME,
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, nullptr, nullptr);

      winCheck(FwpmTransactionCommit0(engine), "Commit boot-guard setup transaction");
    } catch (...) {
      FwpmTransactionAbort0(engine);
      throw;
    }
    FwpmEngineClose0(engine);
  } catch (...) {
    FwpmEngineClose0(engine);
    throw;
  }
}

std::size_t countBootTimeFilters() {
  FWPM_SESSION0 session{};
  session.txnWaitTimeoutInMSec = ng::IoTimeoutMs;
  HANDLE engine = nullptr;
  if (FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine) != ERROR_SUCCESS) {
    return 0;
  }
  std::size_t count = 0;
  for (const auto& layer : BootLayers) {
    FWPM_FILTER_ENUM_TEMPLATE0 tmpl{};
    tmpl.providerKey = const_cast<GUID*>(&BootProviderKey);
    tmpl.layerKey = layer;
    tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
    tmpl.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
    tmpl.actionMask = 0xFFFFFFFF;
    HANDLE enumHandle = nullptr;
    if (FwpmFilterCreateEnumHandle0(engine, &tmpl, &enumHandle) == ERROR_SUCCESS) {
      for (;;) {
        FWPM_FILTER0** entries = nullptr;
        UINT32 returned = 0;
        if (FwpmFilterEnum0(engine, enumHandle, 128, &entries, &returned) != ERROR_SUCCESS) break;
        if (returned == 0) {
          if (entries) FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
          break;
        }
        for (UINT32 i = 0; i < returned; ++i) {
          if (entries[i] && entries[i]->providerKey && IsEqualGUID(*entries[i]->providerKey, BootProviderKey)) {
            ++count;
          }
        }
        FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
      }
      FwpmFilterDestroyEnumHandle0(engine, enumHandle);
    }
  }
  FwpmEngineClose0(engine);
  return count;
}

class PreLogonDynamicGuard {
  HANDLE engine_ = nullptr;
  GUID provider_{};
  GUID sublayer_{};
  std::vector<UINT64> filters_;

  bool isHealthy() const {
    if (!engine_ || filters_.empty()) return false;
    FWPM_FILTER0* filter = nullptr;
    if (FwpmFilterGetById0(engine_, filters_.front(), &filter) != ERROR_SUCCESS || !filter) {
      return false;
    }
    const bool valid = filter->providerKey && IsEqualGUID(*filter->providerKey, provider_) &&
                       IsEqualGUID(filter->subLayerKey, sublayer_) &&
                       (filter->flags & FWPM_FILTER_FLAG_DISABLED) == 0;
    FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
    return valid;
  }

 public:
  ~PreLogonDynamicGuard() { release(); }

  void release() noexcept {
    if (engine_) {
      FwpmEngineClose0(engine_);
      engine_ = nullptr;
    }
    filters_.clear();
  }

  void ensureArmed() {
    if (isHealthy()) return;
    release();

    AppID dhcp(dhcpServicePath());
    FWPM_SESSION0 session{};
    session.displayData.name = const_cast<wchar_t*>(L"Clash Party pre-logon dynamic guard");
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.txnWaitTimeoutInMSec = ng::IoTimeoutMs;
    winCheck(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine_),
             "Open pre-logon dynamic WFP session");
    try {
      for (auto* key : {&provider_, &sublayer_}) {
        const auto res = UuidCreate(key);
        if (res != RPC_S_UUID_LOCAL_ONLY) winCheck(res, "Create pre-logon WFP GUID");
      }
      winCheck(FwpmTransactionBegin0(engine_, 0), "Begin pre-logon WFP transaction");
      try {
        FWPM_PROVIDER0 provider{};
        provider.providerKey = provider_;
        provider.displayData.name = const_cast<wchar_t*>(L"Clash Party pre-logon service guard");
        winCheck(FwpmProviderAdd0(engine_, &provider, nullptr), "Add pre-logon WFP provider");

        FWPM_SUBLAYER0 sublayer{};
        sublayer.subLayerKey = sublayer_;
        sublayer.providerKey = &provider_;
        sublayer.displayData.name = const_cast<wchar_t*>(L"Clash Party pre-logon service rules");
        sublayer.weight = 0xFFFD;
        winCheck(FwpmSubLayerAdd0(engine_, &sublayer, nullptr), "Add pre-logon WFP sublayer");

        std::vector<UINT64> ids;
        addPreLogonLayerRules(engine_, provider_, sublayer_, 0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, dhcp.value, &ids);
        addPreLogonLayerRules(engine_, provider_, sublayer_, 0, FWPM_LAYER_ALE_AUTH_CONNECT_V6, true, dhcp.value, &ids);
        addPreLogonLayerRules(engine_, provider_, sublayer_, 0, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false, dhcp.value, &ids);
        addPreLogonLayerRules(engine_, provider_, sublayer_, 0, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, dhcp.value, &ids);
        winCheck(FwpmTransactionCommit0(engine_), "Commit pre-logon WFP transaction");
        filters_ = std::move(ids);
      } catch (...) {
        FwpmTransactionAbort0(engine_);
        throw;
      }
    } catch (...) {
      release();
      throw;
    }
  }
};

SERVICE_STATUS_HANDLE g_bootServiceStatusHandle = nullptr;
HANDLE g_bootStopEvent = nullptr;

void reportBootServiceState(DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0) {
  if (!g_bootServiceStatusHandle) return;
  SERVICE_STATUS status{};
  status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  status.dwCurrentState = state;
  status.dwControlsAccepted = (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
  status.dwWin32ExitCode = win32ExitCode;
  status.dwWaitHint = waitHint;
  SetServiceStatus(g_bootServiceStatusHandle, &status);
}

DWORD WINAPI bootServiceCtrlHandler(DWORD control, DWORD eventType, LPVOID eventData, LPVOID context) {
  (void)eventType;
  (void)eventData;
  (void)context;
  switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
      reportBootServiceState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
      if (g_bootStopEvent) SetEvent(g_bootStopEvent);
      return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
      return NO_ERROR;
    default:
      return ERROR_CALL_NOT_IMPLEMENTED;
  }
}

void WINAPI bootServiceMain(DWORD argc, LPWSTR* argv) {
  (void)argc;
  (void)argv;
  g_bootServiceStatusHandle = RegisterServiceCtrlHandlerExW(BootServiceName, bootServiceCtrlHandler, nullptr);
  if (!g_bootServiceStatusHandle) return;

  reportBootServiceState(SERVICE_START_PENDING, NO_ERROR, 3000);
  Handle stopEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!stopEvent.valid()) {
    reportBootServiceState(SERVICE_STOPPED, GetLastError());
    return;
  }
  g_bootStopEvent = stopEvent.value;
  reportBootServiceState(SERVICE_RUNNING);

  PreLogonDynamicGuard guard;
  while (WaitForSingleObject(stopEvent.value, 500) == WAIT_TIMEOUT) {
    if (isBootDisabled() || runtimeGuardOwnerPresent()) {
      guard.release();
      continue;
    }
    try {
      guard.ensureArmed();
    } catch (...) {
      // BFE may be restarting; retry on the next tick.
      guard.release();
    }
  }

  guard.release();
  g_bootStopEvent = nullptr;
  reportBootServiceState(SERVICE_STOPPED);
}

int runBootService() {
  SERVICE_TABLE_ENTRYW table[] = {
      {const_cast<LPWSTR>(BootServiceName), bootServiceMain},
      {nullptr, nullptr},
  };
  if (!StartServiceCtrlDispatcherW(table)) {
    winCheck(GetLastError(), "Start ClashPartyBootGuard service dispatcher");
  }
  return 0;
}

void stopServiceIfRunning(SC_HANDLE service) {
  SERVICE_STATUS status{};
  if (ControlService(service, SERVICE_CONTROL_STOP, &status)) {
    for (int i = 0; i < 30; ++i) {
      if (!QueryServiceStatus(service, &status) || status.dwCurrentState == SERVICE_STOPPED) break;
      Sleep(200);
    }
  }
}

std::string bootStatusJson() {
  bool installed = false;
  bool running = false;
  ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (scm.valid()) {
    ScHandle service(OpenServiceW(scm.value, BootServiceName, SERVICE_QUERY_STATUS));
    if (service.valid()) {
      installed = true;
      SERVICE_STATUS status{};
      if (QueryServiceStatus(service.value, &status)) {
        running = (status.dwCurrentState == SERVICE_RUNNING || status.dwCurrentState == SERVICE_START_PENDING);
      }
    }
  }
  const std::size_t filterCount = countBootTimeFilters();
  const bool disabled = isBootDisabled();
  std::ostringstream out;
  out << "{\"protocolVersion\":1,\"serviceInstalled\":" << (installed ? "true" : "false")
      << ",\"serviceRunning\":" << (running ? "true" : "false")
      << ",\"bootFiltersInstalled\":" << (filterCount > 0 ? "true" : "false")
      << ",\"bootFilterCount\":" << filterCount
      << ",\"disabled\":" << (disabled ? "true" : "false") << '}';
  return out.str();
}

int installBootGuardService() {
  setBootDisabled(false);
  installBootTimeFilters();

  const std::wstring binaryPath = L"\"" + selfPath() + L"\" --service";
  ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
  if (!scm.valid()) winCheck(GetLastError(), "Open Service Control Manager");

  ScHandle service(OpenServiceW(scm.value, BootServiceName, SERVICE_ALL_ACCESS));
  if (!service.valid()) {
    service = ScHandle(CreateServiceW(
        scm.value, BootServiceName, BootServiceDisplayName, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, binaryPath.c_str(),
        nullptr, nullptr, L"BFE\0", nullptr, nullptr));
    if (!service.valid()) winCheck(GetLastError(), "Create ClashPartyBootGuard service");
  } else {
    if (!ChangeServiceConfigW(service.value, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                              SERVICE_ERROR_NORMAL, binaryPath.c_str(), nullptr, nullptr, L"BFE\0",
                              nullptr, nullptr, BootServiceDisplayName)) {
      winCheck(GetLastError(), "Update ClashPartyBootGuard service config");
    }
  }

  SC_ACTION actions[3] = {
      {SC_ACTION_RESTART, 5000},
      {SC_ACTION_RESTART, 5000},
      {SC_ACTION_NONE, 0},
  };
  SERVICE_FAILURE_ACTIONSW failureActions{};
  failureActions.dwResetPeriod = 86400;
  failureActions.cActions = 3;
  failureActions.lpsaActions = actions;
  ChangeServiceConfig2W(service.value, SERVICE_CONFIG_FAILURE_ACTIONS, &failureActions);

  if (!StartServiceW(service.value, 0, nullptr)) {
    const DWORD err = GetLastError();
    if (err != ERROR_SERVICE_ALREADY_RUNNING) {
      winCheck(err, "Start ClashPartyBootGuard service");
    }
  }
  std::cout << bootStatusJson() << '\n';
  return 0;
}

int disableBootGuard() {
  setBootDisabled(true);
  removeBootTimeFilters();
  ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (scm.valid()) {
    ScHandle service(OpenServiceW(scm.value, BootServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (service.valid()) stopServiceIfRunning(service.value);
  }
  std::cout << bootStatusJson() << '\n';
  return 0;
}

int uninstallBootGuardService() {
  ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
  if (scm.valid()) {
    ScHandle service(OpenServiceW(scm.value, BootServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE));
    if (service.valid()) {
      stopServiceIfRunning(service.value);
      if (!DeleteService(service.value)) {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_MARKED_FOR_DELETE) {
          winCheck(err, "Delete ClashPartyBootGuard service");
        }
      }
    }
  }
  removeBootTimeFilters();
  setBootDisabled(false);
  std::cout << bootStatusJson() << '\n';
  return 0;
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  try {
    // This path does not open BFE, inspect interfaces, start IPC or request elevation.
    if (argc == 2 && std::wstring(argv[1]) == L"--self-test") {
      std::cout << "{\"protocolVersion\":1,\"selfTest\":\"passed\",\"cases\":" << ng::selfTest() << "}\n";
      return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--service") {
      return runBootService();
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--guard-service") {
      return runGuardService();
    }
    const auto sid = elevatedUser(GetCurrentProcess());
    if (argc == 2 && std::wstring(argv[1]) == L"start") return start(sid);
    if (argc == 2 && std::wstring(argv[1]) == L"serve") { serve(sid); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"boot-status") {
      std::cout << bootStatusJson() << '\n';
      return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"install-boot-guard") return installBootGuardService();
    if (argc == 2 && std::wstring(argv[1]) == L"boot-disable") return disableBootGuard();
    if (argc == 2 && std::wstring(argv[1]) == L"uninstall-boot-guard") return uninstallBootGuardService();
    return client(arguments(argc, argv), sid);
  } catch (const std::exception& error) {
    std::cout << errorJson(error) << '\n';
    return 1;
  }
}
