// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import Darwin

private let installedTool = "/Library/PrivilegedHelperTools/party.mihomo.boot-guard"
private let stateDirectory = "/private/var/db/party.mihomo.boot-guard"
private let anchorName = "com.apple/000.ClashPartyBootLeak"
private let pfctl = "/sbin/pfctl"
private let lsof = "/usr/sbin/lsof"
private let usersRoot = "/Users"
private let policyRelative = "Library/Application Support/mihomo-party/boot-leak-policy.json"

private struct GuardState: Codable {
  var armed = false
  var boot = ""
  var token: String?
  var rules: String?
}

private struct CommandResult { let code: Int32; let output: String; let errors: String }

private func bootIdentifier() -> String {
  var size = 0
  guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1, size < 128 else {
    return "unknown"
  }
  var bytes = [CChar](repeating: 0, count: size)
  guard sysctlbyname("kern.bootsessionuuid", &bytes, &size, nil, 0) == 0 else { return "unknown" }
  return String(cString: bytes)
}

private func run(_ executable: String, _ arguments: [String], input: String? = nil) throws -> CommandResult {
  guard [pfctl, lsof, "/usr/sbin/networksetup"].contains(executable) else {
    throw NSError(domain: "BootLeak", code: 1, userInfo: [NSLocalizedDescriptionKey: "Blocked executable"])
  }
  var out = [Int32](repeating: 0, count: 2), err = out, stdinPipe = out
  guard pipe(&out) == 0, pipe(&err) == 0, pipe(&stdinPipe) == 0 else {
    throw NSError(domain: "BootLeak", code: 1, userInfo: [NSLocalizedDescriptionKey: "Cannot create pipes"])
  }
  defer { for fd in out + err + stdinPipe where fd >= 0 { close(fd) } }
  var actions: posix_spawn_file_actions_t?
  posix_spawn_file_actions_init(&actions)
  defer { posix_spawn_file_actions_destroy(&actions) }
  posix_spawn_file_actions_adddup2(&actions, stdinPipe[0], STDIN_FILENO)
  posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO)
  posix_spawn_file_actions_adddup2(&actions, err[1], STDERR_FILENO)
  for fd in out + err + stdinPipe { posix_spawn_file_actions_addclose(&actions, fd) }
  var argv = ([executable] + arguments).map { strdup($0) } + [nil]
  var environment: [UnsafeMutablePointer<CChar>?] = (["PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"] as [String]).map { strdup($0) } + [nil]
  defer { for pointer in argv + environment { if let pointer { free(pointer) } } }
  var pid: pid_t = 0
  guard posix_spawn(&pid, executable, &actions, nil, &argv, &environment) == 0 else {
    throw NSError(domain: "BootLeak", code: 1, userInfo: [NSLocalizedDescriptionKey: "Cannot spawn utility"])
  }
  close(stdinPipe[0]); stdinPipe[0] = -1
  if let input {
    let bytes = Array(input.utf8)
    _ = write(stdinPipe[1], bytes, bytes.count)
  }
  close(stdinPipe[1]); stdinPipe[1] = -1
  close(out[1]); out[1] = -1
  close(err[1]); err[1] = -1
  var outData = Data(), errData = Data(), status: Int32 = 0
  var openOut = out[0], openErr = err[0]
  var chunk = [UInt8](repeating: 0, count: 8192)
  while openOut >= 0 || openErr >= 0 {
    var pfds = [pollfd]()
    if openOut >= 0 { pfds.append(pollfd(fd: openOut, events: Int16(POLLIN), revents: 0)) }
    if openErr >= 0 { pfds.append(pollfd(fd: openErr, events: Int16(POLLIN), revents: 0)) }
    let ready = poll(&pfds, nfds_t(pfds.count), 5_000)
    if ready < 0 {
      if errno == EINTR { continue }
      break
    }
    if ready == 0 { continue }
    for pfd in pfds {
      if (pfd.revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
        let count = read(pfd.fd, &chunk, chunk.count)
        if count > 0 {
          if pfd.fd == openOut { outData.append(contentsOf: chunk.prefix(count)) }
          else { errData.append(contentsOf: chunk.prefix(count)) }
        } else {
          if pfd.fd == openOut { openOut = -1 }
          else { openErr = -1 }
        }
      }
    }
  }
  while true {
    let waited = waitpid(pid, &status, 0)
    if waited == pid { break }
    if waited < 0 && errno != EINTR { break }
  }
  let code = (status >> 8) & 0xff
  return CommandResult(
    code: (status & 0x7f) == 0 ? code : 128 + (status & 0x7f),
    output: String(decoding: outData, as: UTF8.self),
    errors: String(decoding: errData, as: UTF8.self)
  )
}

private func pfChecked(_ arguments: [String], input: String? = nil) throws -> String {
  let result = try run(pfctl, arguments, input: input)
  guard result.code == 0 else {
    throw NSError(domain: "BootLeak", code: 1, userInfo: [NSLocalizedDescriptionKey: String(result.errors.prefix(300))])
  }
  return result.output
}

private func loadState() -> GuardState {
  let path = stateDirectory + "/state.json"
  guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
        let state = try? JSONDecoder().decode(GuardState.self, from: data) else {
    return GuardState(boot: bootIdentifier())
  }
  return state
}

private func saveState(_ state: GuardState) {
  try? FileManager.default.createDirectory(atPath: stateDirectory, withIntermediateDirectories: true)
  if let data = try? JSONEncoder().encode(state) {
    try? data.write(to: URL(fileURLWithPath: stateDirectory + "/state.json"), options: .atomic)
  }
}

private func discoverPolicies() -> BootLeakPolicy {
  var policies = [(path: String, policy: BootLeakPolicy)]()
  if let entries = try? FileManager.default.contentsOfDirectory(atPath: usersRoot) {
    for user in entries where user != "Shared" && !user.hasPrefix(".") {
      let path = "\(usersRoot)/\(user)/\(policyRelative)"
      guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
            let policy = try? parseBootLeakPolicyData(data) else { continue }
      policies.append((path, policy))
    }
  }
  return policies.isEmpty ? BootLeakPolicy() : mergedBootLeakPolicy(from: policies)
}

private func listNetworkServices() throws -> [String] {
  let result = try run("/usr/sbin/networksetup", ["-listnetworkserviceorder"])
  guard result.code == 0 else { throw NSError(domain: "BootLeak", code: 1, userInfo: [NSLocalizedDescriptionKey: "Cannot list network services"]) }
  var services = [String]()
  for line in result.output.split(separator: "\n") {
    let text = String(line)
    if text.hasPrefix("(") && text.contains(")") && !text.contains("Hardware Port:") {
      if text.hasPrefix("(*)") { continue }
      guard let close = text.range(of: ") ") else { continue }
      let service = String(text[close.upperBound...]).trimmingCharacters(in: .whitespaces)
      if !service.isEmpty && !service.hasPrefix("*") {
        services.append(service)
      }
    }
  }
  return services
}

private func applyLoopbackDNS() {
  guard let services = try? listNetworkServices() else { return }
  for service in services {
    if let current = try? run("/usr/sbin/networksetup", ["-getdnsservers", service]),
       current.code == 0,
       isLoopbackOnlyDNS(current.output) {
      continue
    }
    _ = try? run("/usr/sbin/networksetup", ["-setdnsservers", service, "127.0.0.1"])
  }
}

private func coreListenerPids(_ policy: BootLeakPolicy) -> [Int32] {
  let ports: Set<UInt16> = [UInt16(policy.mixedPort), UInt16(policy.dnsListenPort)]
  guard let tcp = try? run(lsof, ["-nP", "-Fpn", "-a", "-iTCP", "-sTCP:LISTEN"]),
        let udp = try? run(lsof, ["-nP", "-Fpn", "-a", "-iUDP"]) else { return [] }
  var seen = Set<Int32>()
  var pids = [Int32]()
  for pid in loopbackListenerPids(from: tcp.output, ports: ports) + loopbackListenerPids(from: udp.output, ports: ports) {
    if seen.insert(pid).inserted {
      pids.append(pid)
    }
  }
  return pids
}

private func waitForCoreExitOrTimeout(_ pids: [Int32], timeoutMs: Int) {
  let clampedMs = max(50, timeoutMs)
  if pids.isEmpty {
    usleep(useconds_t(clampedMs * 1000))
    return
  }
  let kq = kqueue()
  guard kq >= 0 else {
    usleep(useconds_t(clampedMs * 1000))
    return
  }
  defer { close(kq) }
  var registered = 0
  for pid in pids {
    var change = kevent(
      ident: UInt(pid),
      filter: Int16(EVFILT_PROC),
      flags: UInt16(EV_ADD | EV_ENABLE | EV_ONESHOT),
      fflags: UInt32(NOTE_EXIT),
      data: 0,
      udata: nil
    )
    if kevent(kq, &change, 1, nil, 0, nil) == 0 {
      registered += 1
    } else if errno == ESRCH {
      // Core already exited before registration completed; wake immediately to re-arm.
      return
    }
  }
  if registered == 0 {
    usleep(useconds_t(clampedMs * 1000))
    return
  }
  var event = kevent()
  var timeout = timespec(tv_sec: clampedMs / 1000, tv_nsec: (clampedMs % 1000) * 1_000_000)
  _ = kevent(kq, nil, 0, &event, 1, &timeout)
}

private func arm(_ policy: BootLeakPolicy) throws {
  let currentBoot = bootIdentifier()
  var state = loadState()
  if state.boot != currentBoot {
    state.armed = false
    state.token = nil
    state.rules = nil
    state.boot = currentBoot
  }
  let source = bootLeakRuleSource(policy: policy)
  _ = try pfChecked(["-a", anchorName, "-f", "-"], input: source)
  if state.token == nil {
    let enableResult = try run(pfctl, ["-E"])
    guard enableResult.code == 0 else {
      throw NSError(domain: "BootLeak", code: 1, userInfo: [NSLocalizedDescriptionKey: String(enableResult.errors.prefix(300))])
    }
    state.token = parsePfEnableToken(enableResult.output) ?? parsePfEnableToken(enableResult.errors)
  }
  applyLoopbackDNS()
  state.armed = true
  state.boot = currentBoot
  state.rules = source
  saveState(state)
}

private func disarmEgressDeny() throws {
  let currentBoot = bootIdentifier()
  var state = loadState()
  _ = try? pfChecked(["-a", anchorName, "-F", "rules"])
  if state.boot == currentBoot, let token = state.token, !token.isEmpty {
    _ = try? run(pfctl, ["-X", token])
  }
  state.armed = false
  state.boot = currentBoot
  state.token = nil
  state.rules = nil
  saveState(state)
}

private struct TickResult {
  var watchedPids: [Int32]
  var armed: Bool
}

private func tick() -> TickResult {
  let policy = discoverPolicies()
  let pids = coreListenerPids(policy)
  let listening = !pids.isEmpty
  let armNow = shouldArmBootLeak(disabled: policy.disabled, coreListening: listening)
  let currentBoot = bootIdentifier()
  let state = loadState()
  let effectivelyArmed = state.armed && state.boot == currentBoot && state.token != nil
  do {
    if armNow {
      let desiredRules = bootLeakRuleSource(policy: policy)
      if !effectivelyArmed || state.rules != desiredRules {
        try arm(policy)
      } else {
        applyLoopbackDNS()
      }
      return TickResult(watchedPids: [], armed: true)
    } else if state.armed || state.token != nil {
      try disarmEgressDeny()
    }
  } catch {
    fputs("Boot leak guard tick failed: \(error)\n", stderr)
  }
  return TickResult(watchedPids: policy.disabled ? [] : pids, armed: false)
}

private func serve() {
  _ = umask(0o077)
  while true {
    let result = tick()
    // When the core is running, block in kqueue EVFILT_PROC NOTE_EXIT so an
    // unexpected core crash wakes and re-arms the pure L3/L4 PF deny rules in
    // milliseconds instead of waiting for a 2s poll interval. When already
    // armed, poll every 500ms for prompt recovery once the core comes back.
    let timeoutMs = result.armed ? 500 : 2_000
    waitForCoreExitOrTimeout(result.watchedPids, timeoutMs: timeoutMs)
  }
}

private func main() -> Int32 {
  let args = Array(CommandLine.arguments.dropFirst())
  if args == ["--self-test"] {
    do { try policySelfTest(); return 0 } catch {
      fputs("Self-test failed: \(error)\n", stderr)
      return 1
    }
  }
  guard geteuid() == 0 else {
    fputs("Boot leak guard requires root\n", stderr)
    return 1
  }
  if args == ["serve"] || args.isEmpty {
    serve()
    return 0
  }
  fputs("Expected serve or --self-test\n", stderr)
  return 1
}

exit(main())