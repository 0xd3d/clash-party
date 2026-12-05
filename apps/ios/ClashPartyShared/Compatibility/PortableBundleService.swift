import CommonCrypto
import CryptoKit
import Foundation

public struct PortableBundlePrivacyPreferences: Equatable {
  public var dohNameservers: [String]
  public var ipv6: Bool
  public var strictLeakGuard: Bool

  public init(
    dohNameservers: [String] = ["https://1.1.1.1/dns-query"],
    ipv6: Bool = false,
    strictLeakGuard: Bool = true
  ) {
    self.dohNameservers = dohNameservers
    self.ipv6 = ipv6
    self.strictLeakGuard = strictLeakGuard
  }
}

public struct PortableBundlePayload {
  public var exportedAt: String
  public var sourcePlatform: String
  public var profileName: String
  public var proxies: [[String: Any]]
  public var proxyGroups: [[String: Any]]
  public var customRules: [String]
  public var privacyPreferences: PortableBundlePrivacyPreferences

  public init(
    exportedAt: String,
    sourcePlatform: String,
    profileName: String,
    proxies: [[String: Any]],
    proxyGroups: [[String: Any]],
    customRules: [String],
    privacyPreferences: PortableBundlePrivacyPreferences = PortableBundlePrivacyPreferences()
  ) {
    self.exportedAt = exportedAt
    self.sourcePlatform = sourcePlatform
    self.profileName = profileName
    self.proxies = proxies
    self.proxyGroups = proxyGroups
    self.customRules = customRules
    self.privacyPreferences = privacyPreferences
  }
}

public struct PortableBundleMergeSummary: Equatable {
  public var mergedProfileYaml: String
  public var addedProxies: [String]
  public var updatedProxies: [String]
  public var addedGroups: [String]
  public var updatedGroups: [String]
  public var addedRules: [String]
  public var skippedRules: [String]
}

public struct LanSyncQRDescriptor: Equatable {
  public var url: URL
  public var token: String
  public var keyData: Data
  public var requiresPassphrase: Bool
}

public enum PortableBundleError: LocalizedError {
  case invalidJSON
  case unsupportedFormat
  case emptyBundle
  case passphraseRequired
  case decryptionFailed
  case invalidEncryptionParameters
  case invalidSyncURI(String)
  case nonPrivateLanHost(String)
  case httpStatus(Int)

  public var errorDescription: String? {
    switch self {
    case .invalidJSON:
      return "便携配置包格式错误：不是有效的 JSON 文件。"
    case .unsupportedFormat:
      return "不支持的便携配置包格式或版本。"
    case .emptyBundle:
      return "便携配置包中不包含任何节点、策略组或自定义规则。"
    case .passphraseRequired:
      return "该便携配置包已加密，请输入解密口令。"
    case .decryptionFailed:
      return "便携配置包解密失败（口令错误或文件已损坏）。"
    case .invalidEncryptionParameters:
      return "便携配置包加密参数无效。"
    case .invalidSyncURI(let reason):
      return "无效的局域网同步二维码：\(reason)"
    case .nonPrivateLanHost(let host):
      return "已拒绝非局域网地址：\(host)"
    case .httpStatus(let code):
      return code == 410
        ? "该一次性同步二维码已被使用或已过期，请在桌面端重新生成。"
        : "局域网拉取便携配置包失败（HTTP \(code)）。"
    }
  }
}

public enum PortableBundleService {
  public static let bundleFormat = "clash-party-portable-bundle"
  public static let encryptedFormat = "clash-party-portable-bundle-encrypted"
  public static let formatVersion = 1
  public static let pbkdf2Iterations = 200_000

  private static let skipRulePrefixes = [
    "PROCESS-NAME,", "PROCESS-PATH,", "RULE-SET,", "GEOSITE,", "GEOIP,",
    "MATCH,", "NETWORK,", "DST-PORT,53,", "DST-PORT,853,", "DST-PORT,3478,",
    "DST-PORT,5349,", "AND,", "OR,", "NOT,"
  ]

  private static let allowedCustomRulePrefixes = [
    "DOMAIN,", "DOMAIN-SUFFIX,", "DOMAIN-KEYWORD,", "DOMAIN-REGEX,", "IP-CIDR,", "IP-CIDR6,"
  ]

  private static let builtinDohDomains: Set<String> = [
    "cloudflare-dns.com", "one.one.one.one", "dns.google", "dns.quad9.net",
    "dns.adguard.com", "dns.adguard-dns.com", "dns.alidns.com", "doh.pub",
    "dot.pub", "dns.nextdns.io", "dns.controld.com", "dns.mullvad.net", "dns.opendns.com"
  ]

  // MARK: - Encryption / Decryption (Node crypto PBKDF2-SHA256 + AES-256-GCM compatible)

  public static func isEncryptedEnvelopeData(_ data: Data) -> Bool {
    guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      return false
    }
    return (obj["format"] as? String) == encryptedFormat
      && (obj["version"] as? Int) == formatVersion
  }

  public static func derivePBKDF2Key(
    passphrase: String,
    salt: Data,
    iterations: Int
  ) throws -> SymmetricKey {
    guard iterations >= 10_000, salt.count >= 8 else {
      throw PortableBundleError.invalidEncryptionParameters
    }
    let passwordData = Data(passphrase.utf8)
    var derived = Data(count: 32)
    let status = derived.withUnsafeMutableBytes { derivedPtr in
      salt.withUnsafeBytes { saltPtr in
        passwordData.withUnsafeBytes { passPtr in
          CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2),
            passPtr.baseAddress?.assumingMemoryBound(to: Int8.self),
            passwordData.count,
            saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
            salt.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
            UInt32(iterations),
            derivedPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
            32
          )
        }
      }
    }
    guard status == kCCSuccess else {
      throw PortableBundleError.decryptionFailed
    }
    return SymmetricKey(data: derived)
  }

  public static func encryptJSONObject(
    _ object: [String: Any],
    passphrase: String
  ) throws -> Data {
    let trimmed = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.count >= 4 else {
      throw PortableBundleError.invalidEncryptionParameters
    }
    let plaintext = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    var salt = Data(count: 16)
    _ = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
    let key = try derivePBKDF2Key(passphrase: trimmed, salt: salt, iterations: pbkdf2Iterations)
    let nonce = AES.GCM.Nonce()
    let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce)

    let envelope: [String: Any] = [
      "format": encryptedFormat,
      "version": formatVersion,
      "kdf": "pbkdf2-sha256",
      "iterations": pbkdf2Iterations,
      "salt": salt.base64EncodedString(),
      "cipher": "aes-256-gcm",
      "nonce": Data(nonce).base64EncodedString(),
      "ciphertext": sealed.ciphertext.base64EncodedString(),
      "tag": sealed.tag.base64EncodedString()
    ]
    return try JSONSerialization.data(withJSONObject: envelope, options: [.prettyPrinted, .sortedKeys])
  }

  public static func decodeBundle(
    from data: Data,
    passphrase: String? = nil,
    rawTransportKey: Data? = nil
  ) throws -> PortableBundlePayload {
    guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw PortableBundleError.invalidJSON
    }
    let format = obj["format"] as? String
    let version = obj["version"] as? Int

    if format == encryptedFormat && version == formatVersion {
      let decrypted = try decryptEnvelope(obj, passphrase: passphrase, rawTransportKey: rawTransportKey)
      return try decodeBundle(from: decrypted, passphrase: passphrase, rawTransportKey: nil)
    }

    guard format == bundleFormat && version == formatVersion,
          let shared = obj["shared"] as? [String: Any] else {
      throw PortableBundleError.unsupportedFormat
    }

    let proxies = (shared["proxies"] as? [[String: Any]]) ?? []
    let proxyGroups = (shared["proxyGroups"] as? [[String: Any]]) ?? []
    let customRules = (shared["customRules"] as? [String]) ?? []
    guard !proxies.isEmpty || !proxyGroups.isEmpty || !customRules.isEmpty else {
      throw PortableBundleError.emptyBundle
    }

    let privacyDict = shared["privacyPreferences"] as? [String: Any]
    let privacy = PortableBundlePrivacyPreferences(
      dohNameservers: (privacyDict?["dohNameservers"] as? [String]) ?? ["https://1.1.1.1/dns-query"],
      ipv6: (privacyDict?["ipv6"] as? Bool) ?? false,
      strictLeakGuard: (privacyDict?["strictLeakGuard"] as? Bool) ?? true
    )

    return PortableBundlePayload(
      exportedAt: (obj["exportedAt"] as? String) ?? ISO8601DateFormatter().string(from: .now),
      sourcePlatform: (obj["sourcePlatform"] as? String) ?? "macos",
      profileName: (obj["profileName"] as? String) ?? "Imported-Bundle",
      proxies: proxies,
      proxyGroups: proxyGroups,
      customRules: customRules,
      privacyPreferences: privacy
    )
  }

  private static func decryptEnvelope(
    _ envelope: [String: Any],
    passphrase: String?,
    rawTransportKey: Data?
  ) throws -> Data {
    guard (envelope["cipher"] as? String) == "aes-256-gcm",
          let nonceB64 = envelope["nonce"] as? String,
          let cipherB64 = envelope["ciphertext"] as? String,
          let tagB64 = envelope["tag"] as? String,
          let nonceData = Data(base64Encoded: nonceB64),
          let cipherData = Data(base64Encoded: cipherB64),
          let tagData = Data(base64Encoded: tagB64),
          nonceData.count == 12,
          tagData.count == 16 else {
      throw PortableBundleError.invalidEncryptionParameters
    }

    let kdf = (envelope["kdf"] as? String) ?? "pbkdf2-sha256"
    let key: SymmetricKey
    if kdf == "raw-key" {
      guard let rawTransportKey, rawTransportKey.count == 32 else {
        throw PortableBundleError.invalidEncryptionParameters
      }
      key = SymmetricKey(data: rawTransportKey)
    } else {
      let trimmed = passphrase?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
      guard !trimmed.isEmpty else {
        throw PortableBundleError.passphraseRequired
      }
      guard let saltB64 = envelope["salt"] as? String,
            let saltData = Data(base64Encoded: saltB64),
            let iterations = envelope["iterations"] as? Int else {
        throw PortableBundleError.invalidEncryptionParameters
      }
      key = try derivePBKDF2Key(passphrase: trimmed, salt: saltData, iterations: iterations)
    }

    do {
      let nonce = try AES.GCM.Nonce(data: nonceData)
      let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: cipherData, tag: tagData)
      return try AES.GCM.open(box, using: key)
    } catch {
      throw PortableBundleError.decryptionFailed
    }
  }

  // MARK: - LAN One-Time QR Sync

  public static func parseLanSyncURI(_ raw: String) throws -> LanSyncQRDescriptor {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let components = URLComponents(string: trimmed),
          components.scheme?.lowercased() == "clashparty-sync",
          components.host?.lowercased() == "v1" else {
      throw PortableBundleError.invalidSyncURI("不是 Clash Party 局域网同步二维码")
    }
    let queryMap = Dictionary(
      uniqueKeysWithValues: (components.queryItems ?? []).compactMap { item in
        item.value.map { (item.name, $0) }
      }
    )
    guard let urlString = queryMap["u"],
          let targetURL = URL(string: urlString),
          targetURL.scheme?.lowercased() == "http",
          let host = targetURL.host,
          let token = queryMap["t"], !token.isEmpty,
          let keyB64Url = queryMap["k"],
          let keyData = decodeBase64URL(keyB64Url),
          keyData.count == 32 else {
      throw PortableBundleError.invalidSyncURI("参数不完整或密钥无效")
    }
    guard isPrivateLanHost(host) else {
      throw PortableBundleError.nonPrivateLanHost(host)
    }
    return LanSyncQRDescriptor(
      url: targetURL,
      token: token,
      keyData: keyData,
      requiresPassphrase: queryMap["e"] == "1"
    )
  }

  public static func fetchLanSyncBundle(
    descriptor: LanSyncQRDescriptor,
    passphrase: String?
  ) async throws -> PortableBundlePayload {
    var comps = URLComponents(url: descriptor.url, resolvingAgainstBaseURL: false)
    comps?.queryItems = [URLQueryItem(name: "t", value: descriptor.token)]
    guard let requestURL = comps?.url else {
      throw PortableBundleError.invalidSyncURI("无法构造局域网同步 URL")
    }

    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 10
    config.timeoutIntervalForResource = 15
    config.waitsForConnectivity = false
    let session = URLSession(configuration: config)
    defer { session.invalidateAndCancel() }

    let (data, response) = try await session.data(from: requestURL)
    if let http = response as? HTTPURLResponse, http.statusCode != 200 {
      throw PortableBundleError.httpStatus(http.statusCode)
    }
    return try decodeBundle(from: data, passphrase: passphrase, rawTransportKey: descriptor.keyData)
  }

  private static func decodeBase64URL(_ input: String) -> Data? {
    var base64 = input
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    let rem = base64.count % 4
    if rem > 0 {
      base64 += String(repeating: "=", count: 4 - rem)
    }
    return Data(base64Encoded: base64)
  }

  public static func isPrivateLanHost(_ host: String) -> Bool {
    if host == "127.0.0.1" || host == "localhost" { return true }
    let parts = host.split(separator: ".").compactMap { Int($0) }
    guard parts.count == 4, parts.allSatisfy({ (0...255).contains($0) }) else {
      return false
    }
    if parts[0] == 10 { return true }
    if parts[0] == 172 && (16...31).contains(parts[1]) { return true }
    if parts[0] == 192 && parts[1] == 168 { return true }
    return false
  }

  // MARK: - Incremental Merge into iOS Profile YAML (preserves iOS leak-guard rules & empty-fallback)

  public static func isSafePortableCustomRule(_ rule: String) -> Bool {
    let trimmed = rule.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return false }
    let upper = trimmed.uppercased()
    if skipRulePrefixes.contains(where: { upper.hasPrefix($0) }) { return false }
    guard allowedCustomRulePrefixes.contains(where: { upper.hasPrefix($0) }) else { return false }
    let parts = trimmed.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    guard parts.count >= 3 else { return false }
    let target = parts[2].uppercased()
    if target == "REJECT" || target == "REJECT-DROP" { return false }
    if builtinDohDomains.contains(parts[1].lowercased()) { return false }
    return true
  }

  public static func mergeIntoIOSProfileYAML(
    existingYaml: String,
    bundle: PortableBundlePayload
  ) -> PortableBundleMergeSummary {
    let sections = splitTopLevelSections(existingYaml)

    // 1. Merge proxies by name
    var existingProxyBlocks = parseNamedListBlocks(sections.lines(for: "proxies"))
    var addedProxies: [String] = []
    var updatedProxies: [String] = []
    var prependedBlocks: [NamedYAMLBlock] = []

    for proxy in bundle.proxies {
      guard let rawName = proxy["name"] as? String else { continue }
      let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !name.isEmpty else { continue }
      let rendered = renderYAMLListItemDictionary(proxy)
      if let idx = existingProxyBlocks.firstIndex(where: { $0.name == name }) {
        existingProxyBlocks[idx] = NamedYAMLBlock(name: name, lines: rendered)
        updatedProxies.append(name)
      } else {
        prependedBlocks.append(NamedYAMLBlock(name: name, lines: rendered))
        addedProxies.append(name)
      }
    }
    let finalProxyLines = (prependedBlocks + existingProxyBlocks).flatMap(\.lines)

    // 2. Merge proxy-groups by name while preserving iOS fail-closed empty-fallback: REJECT
    var existingGroupBlocks = parseNamedListBlocks(sections.lines(for: "proxy-groups"))
    var addedGroups: [String] = []
    var updatedGroups: [String] = []

    for group in bundle.proxyGroups {
      guard let rawName = group["name"] as? String else { continue }
      let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !name.isEmpty else { continue }
      var adjusted = group
      let groupType = (adjusted["type"] as? String)?.lowercased() ?? ""
      let requiresFailClosedFallback =
        groupType == "select" ||
        groupType == "fallback" ||
        groupType == "url-test" ||
        groupType == "load-balance"
      if let idx = existingGroupBlocks.firstIndex(where: { $0.name == name }) {
        let hadEmptyFallback = existingGroupBlocks[idx].lines.contains {
          $0.trimmingCharacters(in: .whitespaces).hasPrefix("empty-fallback:")
        }
        if (hadEmptyFallback || requiresFailClosedFallback) && adjusted["empty-fallback"] == nil {
          adjusted["empty-fallback"] = "REJECT"
        }
        existingGroupBlocks[idx] = NamedYAMLBlock(
          name: name,
          lines: renderYAMLListItemDictionary(adjusted)
        )
        updatedGroups.append(name)
      } else {
        if requiresFailClosedFallback && adjusted["empty-fallback"] == nil {
          adjusted["empty-fallback"] = "REJECT"
        }
        existingGroupBlocks.append(
          NamedYAMLBlock(name: name, lines: renderYAMLListItemDictionary(adjusted))
        )
        addedGroups.append(name)
      }
    }
    let finalGroupLines = existingGroupBlocks.flatMap(\.lines)

    // 3. Incrementally insert safe custom rules before GEOSITE / GEOIP / MATCH without touching leak-guard rules
    var existingRuleLines = sections.lines(for: "rules").filter {
      !$0.trimmingCharacters(in: .whitespaces).isEmpty
    }
    let existingRuleSet = Set(existingRuleLines.map { stripLeadingDash($0) })
    var addedRules: [String] = []
    var skippedRules: [String] = []
    var toInsert: [String] = []

    for rule in bundle.customRules {
      let trimmed = rule.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !trimmed.isEmpty else { continue }
      guard isSafePortableCustomRule(trimmed) else {
        skippedRules.append(trimmed)
        continue
      }
      if !existingRuleSet.contains(trimmed) {
        toInsert.append("- \(trimmed)")
        addedRules.append(trimmed)
      }
    }

    if !toInsert.isEmpty {
      if let insertIdx = existingRuleLines.firstIndex(where: { line in
        let body = stripLeadingDash(line).uppercased()
        return body.hasPrefix("GEOSITE,") || body.hasPrefix("GEOIP,") || body.hasPrefix("MATCH,")
      }) {
        existingRuleLines.insert(contentsOf: toInsert, at: insertIdx)
      } else {
        existingRuleLines.append(contentsOf: toInsert)
      }
    }

    let rebuilt = sections.replacing(
      proxies: finalProxyLines,
      proxyGroups: finalGroupLines,
      rules: existingRuleLines
    )
    return PortableBundleMergeSummary(
      mergedProfileYaml: rebuilt,
      addedProxies: addedProxies,
      updatedProxies: updatedProxies,
      addedGroups: addedGroups,
      updatedGroups: updatedGroups,
      addedRules: addedRules,
      skippedRules: skippedRules
    )
  }

  // MARK: - Export Portable Bundle from iOS Workspace

  public static func exportBundleData(
    from input: CompatibilityInput,
    profileName: String,
    passphrase: String? = nil
  ) throws -> Data {
    let sections = splitTopLevelSections(input.profileYaml)
    let proxies = parseNamedListBlocks(sections.lines(for: "proxies")).map {
      parseFlatOrNestedYAMLItem($0.lines)
    }
    let groups = parseNamedListBlocks(sections.lines(for: "proxy-groups")).map {
      parseFlatOrNestedYAMLItem($0.lines)
    }
    let rules = sections.lines(for: "rules")
      .map { stripLeadingDash($0) }
      .filter { isSafePortableCustomRule($0) }

    let bundleObj: [String: Any] = [
      "format": bundleFormat,
      "version": formatVersion,
      "exportedAt": ISO8601DateFormatter().string(from: .now),
      "sourcePlatform": "ios",
      "profileName": profileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        ? "ClashParty-iOS"
        : profileName.trimmingCharacters(in: .whitespacesAndNewlines),
      "shared": [
        "proxies": proxies,
        "proxyGroups": groups,
        "customRules": rules,
        "privacyPreferences": [
          "dohNameservers": ["https://1.1.1.1/dns-query"],
          "ipv6": false,
          "strictLeakGuard": true
        ]
      ]
    ]

    if let passphrase, !passphrase.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      return try encryptJSONObject(bundleObj, passphrase: passphrase)
    }
    return try JSONSerialization.data(withJSONObject: bundleObj, options: [.prettyPrinted, .sortedKeys])
  }

  // MARK: - Lightweight YAML Helpers

  private struct NamedYAMLBlock {
    var name: String
    var lines: [String]
  }

  private struct TopLevelYAMLSections {
    var order: [String]
    var headerComments: [String]
    var map: [String: [String]]

    func lines(for key: String) -> [String] {
      map[key] ?? []
    }

    func replacing(proxies: [String], proxyGroups: [String], rules: [String]) -> String {
      var updatedOrder = order
      var updatedMap = map
      for (key, body) in [("proxies", proxies), ("proxy-groups", proxyGroups), ("rules", rules)] {
        if !body.isEmpty || updatedMap[key] != nil {
          updatedMap[key] = body
          if !updatedOrder.contains(key) {
            updatedOrder.append(key)
          }
        }
      }

      var output: [String] = headerComments
      for key in updatedOrder {
        guard let body = updatedMap[key] else { continue }
        if body.isEmpty {
          output.append("\(key): []")
        } else if body.count == 1 && !body[0].hasPrefix(" ") && !body[0].hasPrefix("-") {
          output.append("\(key): \(body[0])")
        } else {
          output.append("\(key):")
          output.append(contentsOf: body)
        }
      }
      return output.joined(separator: "\n") + "\n"
    }
  }

  private static func splitTopLevelSections(_ yaml: String) -> TopLevelYAMLSections {
    let lines = yaml.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n")
    var order: [String] = []
    var headerComments: [String] = []
    var map: [String: [String]] = [:]
    var currentKey: String?

    for line in lines {
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      if currentKey == nil && (trimmed.isEmpty || trimmed.hasPrefix("#")) {
        if !trimmed.isEmpty { headerComments.append(line) }
        continue
      }
      let isTopLevelKey = !line.hasPrefix(" ") && !line.hasPrefix("\t") && !line.hasPrefix("-") && line.contains(":")
      if isTopLevelKey, let colon = line.firstIndex(of: ":") {
        let key = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
        let rest = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        currentKey = key
        if !order.contains(key) { order.append(key) }
        if rest.isEmpty || rest == "[]" {
          map[key] = []
        } else {
          map[key] = [rest]
        }
      } else if let key = currentKey {
        if trimmed.isEmpty { continue }
        map[key, default: []].append(line)
      }
    }

    return TopLevelYAMLSections(order: order, headerComments: headerComments, map: map)
  }

  private static func parseNamedListBlocks(_ lines: [String]) -> [NamedYAMLBlock] {
    var blocks: [NamedYAMLBlock] = []
    var currentLines: [String] = []

    func flush() {
      guard !currentLines.isEmpty else { return }
      let name = extractName(from: currentLines) ?? ""
      if !name.isEmpty {
        blocks.append(NamedYAMLBlock(name: name, lines: currentLines))
      }
      currentLines = []
    }

    for line in lines {
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      if trimmed.isEmpty { continue }
      let leadingSpaces = line.prefix(while: { $0 == " " }).count
      if (leadingSpaces == 0 || leadingSpaces == 2) && trimmed.hasPrefix("- ") {
        flush()
        currentLines = [line]
      } else if !currentLines.isEmpty {
        currentLines.append(line)
      }
    }
    flush()
    return blocks
  }

  private static func extractName(from lines: [String]) -> String? {
    for line in lines {
      var trimmed = line.trimmingCharacters(in: .whitespaces)
      if trimmed.hasPrefix("- ") {
        trimmed = String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces)
      }
      if trimmed.hasPrefix("name:") {
        let raw = String(trimmed.dropFirst(5)).trimmingCharacters(in: .whitespaces)
        return unquoteYAMLScalar(raw)
      }
    }
    return nil
  }

  private static func stripLeadingDash(_ line: String) -> String {
    var trimmed = line.trimmingCharacters(in: .whitespaces)
    if trimmed.hasPrefix("- ") {
      trimmed = String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces)
    }
    return unquoteYAMLScalar(trimmed)
  }

  private static func unquoteYAMLScalar(_ s: String) -> String {
    if (s.hasPrefix("\"") && s.hasSuffix("\"")) || (s.hasPrefix("'") && s.hasSuffix("'")) {
      if s.count >= 2 {
        return String(s.dropFirst().dropLast())
      }
    }
    return s
  }

  private static func renderYAMLListItemDictionary(_ dict: [String: Any]) -> [String] {
    let preferredOrder = [
      "name", "type", "server", "port", "password", "uuid", "flow", "tls", "udp",
      "servername", "sni", "fingerprint", "client-fingerprint", "skip-cert-verify",
      "up", "down", "alpn", "proxies", "url", "interval", "timeout", "empty-fallback"
    ]
    let sortedKeys = dict.keys.sorted { lhs, rhs in
      let lIdx = preferredOrder.firstIndex(of: lhs) ?? Int.max
      let rIdx = preferredOrder.firstIndex(of: rhs) ?? Int.max
      if lIdx != rIdx { return lIdx < rIdx }
      return lhs < rhs
    }

    var lines: [String] = []
    for (index, key) in sortedKeys.enumerated() {
      guard let value = dict[key], !(value is NSNull) else { continue }
      let prefix = index == 0 ? "- " : "  "
      lines.append(contentsOf: renderKeyValue(prefix: prefix, key: key, value: value, childIndent: 2))
    }
    return lines
  }

  private static func renderKeyValue(
    prefix: String,
    key: String,
    value: Any,
    childIndent: Int
  ) -> [String] {
    let pad = String(repeating: " ", count: childIndent)
    if let subDict = value as? [String: Any] {
      if subDict.isEmpty { return ["\(prefix)\(key): {}"] }
      var result = ["\(prefix)\(key):"]
      for subKey in subDict.keys.sorted() {
        guard let subVal = subDict[subKey], !(subVal is NSNull) else { continue }
        result.append(
          contentsOf: renderKeyValue(
            prefix: pad + "  ",
            key: subKey,
            value: subVal,
            childIndent: childIndent + 2
          )
        )
      }
      return result
    }
    if let array = value as? [Any] {
      if array.isEmpty { return ["\(prefix)\(key): []"] }
      var result = ["\(prefix)\(key):"]
      for elem in array {
        if let elemDict = elem as? [String: Any] {
          let nested = renderYAMLListItemDictionary(elemDict)
          result.append(contentsOf: nested.map { pad + "  " + $0 })
        } else {
          result.append("\(pad)- \(formatYAMLScalar(elem))")
        }
      }
      return result
    }
    return ["\(prefix)\(key): \(formatYAMLScalar(value))"]
  }

  private static func formatYAMLScalar(_ value: Any) -> String {
    if let num = value as? NSNumber {
      // Distinguish Bool from numeric NSNumber in Foundation JSONSerialization
      if CFGetTypeID(num) == CFBooleanGetTypeID() {
        return num.boolValue ? "true" : "false"
      }
      return num.stringValue
    }
    if let str = value as? String {
      if str.isEmpty { return "\"\"" }
      let needsQuotes =
        str.contains(":") || str.contains("#") || str.contains("\"") || str.contains("'")
        || str.contains("\n") || str.hasPrefix("-") || str.hasPrefix("[") || str.hasPrefix("{")
        || str.hasPrefix("*") || str.hasPrefix("&") || str.hasPrefix("!") || str.hasPrefix(" ")
        || str.hasSuffix(" ")
        || ["true", "false", "null", "yes", "no", "on", "off"].contains(str.lowercased())
      if needsQuotes {
        let escaped = str
          .replacingOccurrences(of: "\\", with: "\\\\")
          .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
      }
      return str
    }
    return String(describing: value)
  }

  private static func parseFlatOrNestedYAMLItem(_ lines: [String]) -> [String: Any] {
    var result: [String: Any] = [:]
    var currentArrayKey: String?
    var currentArray: [String] = []
    var currentDictKey: String?
    var currentDict: [String: Any] = [:]

    func flushPending() {
      if let k = currentArrayKey {
        result[k] = currentArray
        currentArrayKey = nil
        currentArray = []
      }
      if let k = currentDictKey {
        result[k] = currentDict
        currentDictKey = nil
        currentDict = [:]
      }
    }

    for (idx, rawLine) in lines.enumerated() {
      let leading = rawLine.prefix(while: { $0 == " " }).count
      var trimmed = rawLine.trimmingCharacters(in: .whitespaces)
      if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
      if idx == 0 && trimmed.hasPrefix("- ") {
        trimmed = String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces)
      }

      if currentArrayKey != nil && trimmed.hasPrefix("- ") {
        let item = unquoteYAMLScalar(String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces))
        currentArray.append(item)
        continue
      }

      if let dictKey = currentDictKey, leading >= 4, let colon = trimmed.firstIndex(of: ":") {
        let k = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
        let v = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        currentDict[k] = parseYAMLScalar(v)
        _ = dictKey
        continue
      }

      flushPending()
      guard let colon = trimmed.firstIndex(of: ":") else { continue }
      let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
      let val = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
      if val.isEmpty {
        // Peek next non-empty line to distinguish array vs nested dictionary
        let nextLine = lines.dropFirst(idx + 1).first {
          !$0.trimmingCharacters(in: .whitespaces).isEmpty
        }
        if let nextTrimmed = nextLine?.trimmingCharacters(in: .whitespaces),
           nextTrimmed.hasPrefix("- ") {
          currentArrayKey = key
          currentArray = []
        } else {
          currentDictKey = key
          currentDict = [:]
        }
      } else if val.hasPrefix("[") && val.hasSuffix("]") {
        let inner = String(val.dropFirst().dropLast())
        result[key] = inner
          .split(separator: ",")
          .map { unquoteYAMLScalar($0.trimmingCharacters(in: .whitespaces)) }
          .filter { !$0.isEmpty }
      } else {
        result[key] = parseYAMLScalar(val)
      }
    }
    flushPending()
    return result
  }

  private static func parseYAMLScalar(_ raw: String) -> Any {
    let trimmed = raw.trimmingCharacters(in: .whitespaces)
    if (trimmed.hasPrefix("\"") && trimmed.hasSuffix("\""))
      || (trimmed.hasPrefix("'") && trimmed.hasSuffix("'")) {
      return unquoteYAMLScalar(trimmed)
    }
    if trimmed == "true" { return true }
    if trimmed == "false" { return false }
    if let intVal = Int(trimmed) { return intVal }
    return trimmed
  }
}
