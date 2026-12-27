// Phase 0B v3 simulator qualification. Exact fictional fixture bytes only.
// The four XCTest identities from v2 are unchanged. Use the isolated empty host.
#if !os(iOS) || !targetEnvironment(simulator)
#error("BCSL qualification requires an iOS Simulator.")
#endif
import Foundation
import CoreFoundation
import XCTest
import CryptoKit
import ImageIO
import CoreGraphics
import CoreData
import Contacts
import Vision

private enum ProbeError: Error {
    case wrongFixture, badDimensions, badStore, badBinding, missingFile, mismatchedContent, unsupportedLanguage
}

private func digest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

private struct Sample: Sendable {
    let key: String
    let expectedHash: String
    func read() throws -> Data {
        let bundle = Bundle(for: QualificationTests.self)
        let url = try XCTUnwrap(bundle.url(forResource: key, withExtension: "bin"))
        let data = try Data(contentsOf: url)
        guard digest(data) == expectedHash else { throw ProbeError.wrongFixture }
        return data
    }
}

private let first = Sample(key: "D01", expectedHash: "29a2d9b85f8c5468f2cc8d287abc49424c7c63b741029a4499b3cc39097d0d2a")
// A second independent byte sentinel. Never attach Kian's D08 back to Mira's D01.
private let second = Sample(key: "D08-back", expectedHash: "bdb239f1b5583ce802110af5d3fc1e1a78e4688dfd127f213e4215a154aaa01d")

// BEGIN FOUNDATION DIAGNOSTICS
private func protection(_ value: Any?) -> (String, String) {
    guard let value else { return ("missing", "unavailable") }
    let name: String
    if let typed = value as? FileProtectionType { name = typed.rawValue }
    else if let string = value as? String { name = string }
    else { return ("unsupported", "unavailable") }
    switch name {
    case FileProtectionType.complete.rawValue: return ("recognized", "complete")
    case FileProtectionType.completeUntilFirstUserAuthentication.rawValue: return ("recognized", "firstUnlock")
    case FileProtectionType.completeUnlessOpen.rawValue: return ("recognized", "unlessOpen")
    case FileProtectionType.none.rawValue: return ("recognized", "none")
    // The Swift property spelling varies across Foundation implementations.
    case "NSFileProtectionCompleteWhenUserInactive": return ("recognized", "whenInactive")
    default: return ("unknown", "unavailable")
    }
}

private func observeAttributes(_ url: URL, listed: Bool) -> (String, String, String) {
    guard listed else { return ("fileAbsent", "unavailable", "unreported") }
    do {
        let fields = try FileManager.default.attributesOfItem(atPath: url.path)
        let (state, level) = protection(fields[.protectionKey])
        do {
            let flag = try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
            return (state, level, flag.map { $0 ? "excluded" : "eligible" } ?? "unreported")
        } catch { return (state, level, "error") }
    } catch { return ("accessError", "unavailable", "error") }
}

private func verifyPlacement(_ url: URL, expected: Data) throws {
    let fields = try FileManager.default.attributesOfItem(atPath: url.path)
    guard fields[.type] as? FileAttributeType == .typeRegular,
          (fields[.referenceCount] as? NSNumber)?.intValue == 1,
          (fields[.size] as? NSNumber)?.intValue == expected.count else { throw ProbeError.badBinding }
    guard try Data(contentsOf: url) == expected else { throw ProbeError.mismatchedContent }
}
// END FOUNDATION DIAGNOSTICS

final class QualificationTests: XCTestCase {
    private var rows: [String] = []
    private func failure(_ reason: String, line: UInt = #line) {
        XCTFail("QualificationSignal " + reason, file: #filePath, line: line)
    }
    private func record(_ line: String) { rows.append(line) }
    // Non-secret, guest-bound coverage witnesses. Never output raw environment data.
    private func mark(_ signature: String, closing receipt: Data? = nil) {
        guard let guest = ProcessInfo.processInfo.environment["SIMULATOR_UDID"],
              UUID(uuidString: guest) != nil else { return } // Missing markers block host verification.
        let name = String(signature.prefix { $0 != "(" })
        let edge = receipt == nil ? "open" : "close"
        let binding = receipt.map { digest($0) } ?? ""
        for (lane, handle) in [("o", FileHandle.standardOutput), ("e", FileHandle.standardError)] {
            let key = ["QTrace6", guest.lowercased(), name, lane, edge, binding].joined(separator: "|")
            let token = digest(Data(key.utf8))
            let line = "QTrace6/\(name)/\(lane)/\(edge)/\(token)\n"
            do { try handle.write(contentsOf: Data(line.utf8)) }
            catch { return } // Never publish an exception. A partial stream cannot qualify.
        }
    }

    private func seal(_ signature: String) {
        let name = String(signature.prefix { $0 != "(" })
        let text = (["BCSL2 " + name] + rows).joined(separator: "\n") + "\n"
        let evidence = XCTAttachment(data: Data(text.utf8), uniformTypeIdentifier: "public.plain-text")
        evidence.lifetime = .keepAlways
        evidence.name = "BCSL-" + name + ".txt"
        add(evidence)
        mark(signature, closing: Data(text.utf8))
        rows.removeAll()
    }

    func testSelectedFixtureAndDerivative() throws {
        mark(#function)
        defer { seal(#function) }
        let value = try first.read()
        let image = try XCTUnwrap(CGImageSourceCreateWithData(value as CFData, nil))
        XCTAssertEqual(CGImageSourceGetCount(image), 1)
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: 300]
        let small = try XCTUnwrap(CGImageSourceCreateThumbnailAtIndex(image, 0, options as CFDictionary))
        XCTAssertLessThanOrEqual(max(small.width, small.height), 300)
        XCTAssertGreaterThan(small.width, small.height)
        XCTAssertEqual(value, try first.read())
        record("B14 D01 bytes=\(value.count) w=\(small.width) h=\(small.height) hash=\(digest(value))")

        // Read without allowing PNG/JPEG resource optimization. Compare content, not just aspect.
        let orientations: [Sample] = [
            Sample(key: "orientation-1", expectedHash: "cf0daa155ff7335cda47b7f356592529ccda31396a71a5cbe23761329bde90e3"),
            Sample(key: "orientation-2", expectedHash: "cf33a97a5d9e4d48db6fdfa164ca1725b1af2578f34b6e3c79cdd3fdb61d232e"),
            Sample(key: "orientation-3", expectedHash: "c485ab58682ffaff3ac77f35a1096caaa2c6f3efceeabe7f6d10e67db0297720"),
            Sample(key: "orientation-4", expectedHash: "22ce74874a872947e15c6147231a9b000bdba3920853cc3a35c372bf1b3cb776"),
            Sample(key: "orientation-5", expectedHash: "8dda84d51f0e0a8f301761f5318ea632eb35bf5d277627eb7bb42c9fa4d920af"),
            Sample(key: "orientation-6", expectedHash: "4f782fec07aef32b4929ec82e206c424a42a2a71d2d26016f9e73af696ff62db"),
            Sample(key: "orientation-7", expectedHash: "8319115814cacf54f2ddaa60eb33ddc6300f01b5ee851c16fecdedbd9b98b3fc"),
            Sample(key: "orientation-8", expectedHash: "c67acda9735774e8d5187fd7bb974eecb65c34dcbeb965f99aa3a4d891cec10b"),
        ]
        let reference = try grayPixels(small)
        for (index, input) in orientations.enumerated() {
            let bytes = try input.read()
            let src = try XCTUnwrap(CGImageSourceCreateWithData(bytes as CFData, nil))
            XCTAssertEqual(CGImageSourceGetCount(src), 1)
            let properties = try XCTUnwrap(CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any])
            XCTAssertEqual((properties[kCGImagePropertyOrientation] as? NSNumber)?.intValue, index + 1)
            let thumb = try XCTUnwrap(CGImageSourceCreateThumbnailAtIndex(src, 0, options as CFDictionary))
            guard thumb.width > thumb.height, max(thumb.width, thumb.height) <= 300 else {
                throw ProbeError.badDimensions
            }
            let pixels = try grayPixels(thumb)
            let sum = zip(reference, pixels).reduce(0) { n, pair in n + abs(Int(pair.0) - Int(pair.1)) }
            let mae = Double(sum) / Double(reference.count)
            record("B14 exif=\(index + 1) w=\(thumb.width) h=\(thumb.height) mae=\(mae)")
            XCTAssertLessThan(mae, 10.0, "Inspect EXIF \(index + 1) preview in the isolated test report")
            XCTAssertEqual(try input.read(), bytes)
        }
    }

    private func grayPixels(_ image: CGImage) throws -> [UInt8] {
        let w = 140, h = 80
        var bytes = [UInt8](repeating: 0, count: w*h)
        try bytes.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
            let ctx = try XCTUnwrap(CGContext(data: buffer.baseAddress, width: w, height: h, bitsPerComponent: 8,
                bytesPerRow: w, space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue))
            ctx.interpolationQuality = .high
            ctx.draw(image, in: CGRect(x: 0, y: 0, width: CGFloat(w), height: CGFloat(h)))
        }
        return bytes
    }

    func testDetachedVCardCountAndLabelsSmoke() throws {
        mark(#function)
        defer { seal(#function) }
        let before = CNContactStore.authorizationStatus(for: .contacts)
        defer {
            let after = CNContactStore.authorizationStatus(for: .contacts)
            record("B37 authBefore=\(before.rawValue) authAfter=\(after.rawValue)")
            XCTAssertEqual(after, before)
        }
        // Same display name and organization. Only the frozen title/alias pair identifies each row.
        let source: [CNContact] = ["Project Lead", "Studio Lead"].enumerated().map { index, title in
            let c = CNMutableContact()
            c.givenName = "Mira"
            c.familyName = "Vale"
            c.organizationName = "Cypress Example Works"
            c.jobTitle = title
            c.emailAddresses = [CNLabeledValue(label: CNLabelWork, value: "alias\(index + 1)@example.org" as NSString)]
            return c
        }
        let data = try CNContactVCardSerialization.data(with: source)
        // Inert synthetic bytes for a separate structural check. Never open an attachment in Contacts by default.
        let attached = XCTAttachment(data: data)
        attached.name = "B37-synthetic-pair.bin"
        attached.lifetime = .keepAlways
        add(attached)
        record("B37 bytes=\(data.count) SHA256=\(digest(data))")
        let plain = try XCTUnwrap(String(data: data, encoding: .utf8))
        let lines = plain.components(separatedBy: .newlines)
        XCTAssertEqual(lines.filter { $0.uppercased() == "BEGIN:VCARD" }.count, 2)
        XCTAssertEqual(lines.filter { $0.uppercased() == "END:VCARD" }.count, 2)
        let versions = lines.filter { $0.uppercased().hasPrefix("VERSION:") }
        XCTAssertEqual(versions.count, 2)
        XCTAssertEqual(Set(versions).count, 1)
        XCTAssertTrue(versions.allSatisfy { ["VERSION:3.0", "VERSION:4.0"].contains($0) })
        record("B37 version3=\(versions.filter { $0 == "VERSION:3.0" }.count) version4=\(versions.filter { $0 == "VERSION:4.0" }.count)")
        let result = try CNContactVCardSerialization.contacts(with: data)
        XCTAssertEqual(result.count, 2)
        var pairs: [String] = []
        let keys = [CNContactGivenNameKey, CNContactFamilyNameKey, CNContactOrganizationNameKey,
                    CNContactJobTitleKey, CNContactEmailAddressesKey]
        for c in result {
            guard keys.allSatisfy({ c.isKeyAvailable($0) }) else {
                XCTFail("B37 detached decoder did not supply all requested comparison keys")
                continue
            }
            XCTAssertEqual(c.givenName, "Mira")
            XCTAssertEqual(c.familyName, "Vale")
            XCTAssertEqual(c.organizationName, "Cypress Example Works")
            XCTAssertEqual(c.emailAddresses.count, 1)
            let method = try XCTUnwrap(c.emailAddresses.first)
            XCTAssertEqual(method.label, CNLabelWork)
            pairs.append(c.jobTitle + "|" + (method.value as String))
        }
        XCTAssertEqual(pairs.sorted(), ["Project Lead|alias1@example.org", "Studio Lead|alias2@example.org"])
        // Same-framework results need an independent byte check, then a separately approved isolated recipient.
    }

    func testCoreDataInlineOrExternalRoundTrip() throws {
        mark(#function)
        defer { seal(#function) }
        for inline in [true, false] {
            do { try roundTrip(inline: inline) }
            catch {
                failure(storeSignal(error) + (inline ? " inline" : " external"))
            }
        }
    }

    private func storeSignal(_ error: Error) -> String {
        guard let probe = error as? ProbeError else { return "storeOperation" }
        switch probe {
        case .badBinding, .mismatchedContent, .missingFile: return "binding"
        case .badStore: return "storeInvariant"
        default: return "storeOperation"
        }
    }

    private func roundTrip(inline: Bool) throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: false,
                               attributes: [.protectionKey: FileProtectionType.complete])
        let url = root.appendingPathComponent("Model.sqlite")
        let samples = [first, second]
        let assetNames = ["D01": "a.bin", "D08-back": "b.bin"]
        let owners = ["D01": "P1", "D08-back": "P3"]
        var safeToRemove = true
        defer {
            if safeToRemove {
                do { try fm.removeItem(at: root) }
                catch { XCTFail("B28 fixture cleanup failed. Inspect this isolated sandbox privately.") }
            } else { XCTFail("B28 close failed. Retained the synthetic scratch directory.") }
        }
        let entity = NSEntityDescription()
        entity.name = "Fixture"
        entity.managedObjectClassName = NSStringFromClass(NSManagedObject.self)
        let attributes = ["fixtureKey", "personAlias", "fileToken", "expectedDigest"].map { name in
            let a = NSAttributeDescription()
            a.name = name
            a.attributeType = .stringAttributeType
            a.isOptional = false
            return a
        }
        let body = NSAttributeDescription()
        body.name = "fixtureBytes"
        body.attributeType = .binaryDataAttributeType
        body.allowsExternalBinaryDataStorage = false
        body.isOptional = true
        entity.properties = attributes + [body]
        let model = NSManagedObjectModel()
        model.entities = [entity]

        if !inline {
            for sample in samples {
                let named = try XCTUnwrap(assetNames[sample.key])
                let file = root.appendingPathComponent(named)
                let bytes = try sample.read()
                try bytes.write(to: file, options: [.withoutOverwriting, .completeFileProtection])
                XCTAssertEqual(try Data(contentsOf: file), bytes)
            }
        }
        // Reopen with a different coordinator and prohibit creation of an absent database.
        for writing in [true, false] {
            guard safeToRemove else { throw ProbeError.badStore }
            let coordinator = NSPersistentStoreCoordinator(managedObjectModel: model)
            var options: [AnyHashable: Any] = [
                NSPersistentStoreFileProtectionKey: FileProtectionType.complete.rawValue]
            if !writing {
                guard fm.fileExists(atPath: url.path) else { throw ProbeError.badStore }
                options[NSReadOnlyPersistentStoreOption] = true
            }
            let store = try coordinator.addPersistentStore(ofType: NSSQLiteStoreType,
                configurationName: nil, at: url, options: options)
            safeToRemove = false
            defer {
                do {
                    try coordinator.remove(store)
                    safeToRemove = true
                }
                catch { XCTFail("B28 removing the scratch store failed") }
            }
            guard store.isReadOnly == !writing else { throw ProbeError.badStore }
            let context = NSManagedObjectContext(concurrencyType: .privateQueueConcurrencyType)
            context.persistentStoreCoordinator = coordinator
            let lines: [String] = try context.performAndWait {
                var observations: [String] = []
                defer { context.reset() }
                if writing {
                    for sample in samples {
                        let row = NSEntityDescription.insertNewObject(forEntityName: "Fixture", into: context)
                        row.setValue(sample.key, forKey: "fixtureKey")
                        row.setValue(try XCTUnwrap(owners[sample.key]), forKey: "personAlias")
                        let token = try XCTUnwrap(assetNames[sample.key])
                        row.setValue(inline ? "inline" : token, forKey: "fileToken")
                        row.setValue(sample.expectedHash, forKey: "expectedDigest")
                        if inline { row.setValue(try sample.read(), forKey: "fixtureBytes") }
                    }
                    try context.save()
                } else {
                    let rows = try context.fetch(NSFetchRequest<NSManagedObject>(entityName: "Fixture"))
                    var seen = Set<String>()
                    guard rows.count == samples.count else { throw ProbeError.badStore }
                    for row in rows {
                        guard let key = row.value(forKey: "fixtureKey") as? String,
                              seen.insert(key).inserted,
                              let sample = samples.first(where: { $0.key == key }),
                              let owner = row.value(forKey: "personAlias") as? String,
                              owner == owners[key],
                              let sha = row.value(forKey: "expectedDigest") as? String,
                              sha == sample.expectedHash,
                              let token = row.value(forKey: "fileToken") as? String else {
                            throw ProbeError.badBinding
                        }
                        let restored: Data
                        if inline {
                            guard token == "inline" else { throw ProbeError.badBinding }
                            restored = try XCTUnwrap(row.value(forKey: "fixtureBytes") as? Data)
                        } else {
                            // Resolve only the exact per-subject opaque token in this private fixture directory.
                            guard token == assetNames[key], row.value(forKey: "fixtureBytes") == nil else {
                                throw ProbeError.badBinding
                            }
                            let file = root.appendingPathComponent(token)
                            let attrs = try fm.attributesOfItem(atPath: file.path)
                            guard (attrs[.type] as? FileAttributeType) == .typeRegular else { throw ProbeError.missingFile }
                            restored = try Data(contentsOf: file)
                        }
                        let original = try sample.read()
                        guard digest(restored) == sha, restored == original else { throw ProbeError.mismatchedContent }
                        observations.append("B28 inline=\(inline) alias=\(owner) fixture=\(key) bytes=\(restored.count) hash=\(sha)")
                    }
                    XCTAssertEqual(seen, Set(samples.map(\.key)))
                }
                return observations
            }
            rows.append(contentsOf: lines)
            var inventory = ["Model.sqlite": "db", "Model.sqlite-wal": "wal", "Model.sqlite-shm": "shm"]
            if !inline { inventory["a.bin"] = "assetA"; inventory["b.bin"] = "assetB" }
            let names = Set(try fm.contentsOfDirectory(atPath: root.path))
            guard names.isSubset(of: Set(inventory.keys)) else { throw ProbeError.badStore }
            for name in inventory.keys.sorted() {
                let kind = try XCTUnwrap(inventory[name])
                let (state, level, backup) = observeAttributes(root.appendingPathComponent(name), listed: names.contains(name))
                record("B41 inline=\(inline) writing=\(writing) kind=\(kind) state=\(state) class=\(level) backup=\(backup)")
            }
        }
    }

    // D01 printed line bounds, from the frozen synthetic fixture manifest. Coordinates from top left.
    // The rectangles are guides. A geometric match is required in addition to exact text.
    private struct Target {
        let field: String
        let allowed: [String]
        let expected: CGRect
    }
    private var targets: [Target] {
        [
            Target(field: "work", allowed: ["Work: +1 225 555 0101", "+1 225 555 0101"],
                   expected: CGRect(x: 48, y: 286, width: 479, height: 30)),
            Target(field: "mobile", allowed: ["Mobile: +1 225 555 0102", "+1 225 555 0102"],
                   expected: CGRect(x: 48, y: 346, width: 509, height: 30)),
            Target(field: "email", allowed: ["mira@example.org"],
                   expected: CGRect(x: 48, y: 406, width: 382, height: 38))
        ]
    }

    private func topLeft(_ b: CGRect) -> CGRect? {
        guard b.origin.x.isFinite, b.origin.y.isFinite, b.size.width.isFinite, b.size.height.isFinite,
              b.size.width > 0, b.size.height > 0, b.minX >= 0, b.minY >= 0,
              b.maxX <= 1, b.maxY <= 1 else { return nil }
        return CGRect(x: 1050 * b.minX, y: 600 * (1 - b.maxY), width: 1050 * b.width, height: 600 * b.height)
    }

    private func overlap(_ r: CGRect, _ expected: CGRect) -> CGFloat {
        let cut = r.intersection(expected)
        guard !cut.isNull, !cut.isEmpty else { return 0 }
        let intersection = cut.width * cut.height
        return intersection / (r.width*r.height + expected.width*expected.height - intersection)
    }

    // Fixed categories only. Never stringify source properties or dictionary keys.
    private func imageCategories(_ source: CGImageSource, _ image: CGImage,
                                 _ profile: String) -> String {
        guard CGImageSourceGetCount(source) == 1,
              CGImageSourceGetStatus(source) == .statusComplete,
              let p = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
        else { return "unavailable" }
        let ex = p[kCGImagePropertyExifDictionary] as? [CFString: Any]
        let tf = p[kCGImagePropertyTIFFDictionary] as? [CFString: Any]
        if (p[kCGImagePropertyExifDictionary] != nil && ex == nil) ||
           (p[kCGImagePropertyTIFFDictionary] != nil && tf == nil) { return "unavailable" }
        let ef = ex ?? [:], ti = tf ?? [:]
        let ek: Set<CFString> = [kCGImagePropertyExifPixelXDimension, kCGImagePropertyExifPixelYDimension,
            kCGImagePropertyExifColorSpace, kCGImagePropertyExifVersion]
        let tk: Set<CFString> = [kCGImagePropertyTIFFOrientation, kCGImagePropertyTIFFXResolution,
            kCGImagePropertyTIFFYResolution, kCGImagePropertyTIFFResolutionUnit]
        let extra = p[kCGImagePropertyGPSDictionary] != nil || p[kCGImagePropertyIPTCDictionary] != nil ||
            !ef.keys.allSatisfy { ek.contains($0) } || !ti.keys.allSatisfy { tk.contains($0) }
        let replay = (image.colorSpace?.copyICCData() as Data?).map(digest)
        let shape = image.width == 1050 && image.height == 600 && image.bitsPerComponent == 8 &&
            image.colorSpace?.model == .rgb
        let fields: [Any?] = [
            p[kCGImagePropertyPixelWidth], p[kCGImagePropertyPixelHeight], p[kCGImagePropertyDepth],
            p[kCGImagePropertyOrientation], ti[kCGImagePropertyTIFFOrientation],
            ef[kCGImagePropertyExifColorSpace], ef[kCGImagePropertyExifPixelXDimension],
            ef[kCGImagePropertyExifPixelYDimension], ti[kCGImagePropertyTIFFXResolution],
            ti[kCGImagePropertyTIFFYResolution], ti[kCGImagePropertyTIFFResolutionUnit]]
        return classifyProperties(fields, shape, replay, profile, ex != nil, tf != nil, extra)
    }

    private func classifyProperties(_ fields: [Any?], _ shape: Bool, _ replay: String?,
                                    _ profile: String, _ exif: Bool, _ tiff: Bool,
                                    _ extra: Bool) -> String {
        guard fields.count == 11 else { return "unavailable" }
        func number(_ index: Int) -> Double? {
            guard let n = fields[index] as? NSNumber,
                  CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue.isFinite else { return nil }
            return n.doubleValue
        }
        func one(_ index: Int) -> String {
            if fields[index] == nil { return "absent" }
            return number(index) == 1 ? "one" : "other"
        }
        let bounds = shape && number(0) == 1050 && number(1) == 600 && number(2) == 8
        let pixels = (fields[6] == nil && fields[7] == nil) ? "absent" :
            (number(6) == 1050 && number(7) == 600 ? "match" : "other")
        let density: String
        if fields[8...10].allSatisfy({ $0 == nil }) { density = "absent" }
        else if let x = number(8), let y = number(9), let u = number(10),
                x > 0 && x == y && [1.0, 2.0, 3.0].contains(u) { density = "square" }
        else { density = "other" }
        let scope = exif ? (tiff ? "both" : "exif") : (tiff ? "tiff" : "plain")
        return [bounds ? "match" : "other",
                replay == nil ? "absent" : (replay == profile ? "same" : "other"),
                one(3), one(4), one(5), pixels, density, scope, extra ? "extra" : "clear"]
            .joined(separator: ".")
    }

    private func attachOverlay(_ bytes: Data, _ found: [CGRect], _ label: String) throws {
        let input = try XCTUnwrap(CGImageSourceCreateWithData(bytes as CFData, nil))
        let base = try XCTUnwrap(CGImageSourceCreateImageAtIndex(input, 0, nil))
        guard base.width == 1050, base.height == 600 else { throw ProbeError.badDimensions }
        // Opaque sRGB. Integer bands avoid antialiasing ambiguity for independent byte checks.
        let w = 1050, h = 600
        let space = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
        let flags = CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
        var rgba = [UInt8](repeating: 0, count: w*h*4)
        try rgba.withUnsafeMutableBytes { (raw: UnsafeMutableRawBufferPointer) in
            let context = try XCTUnwrap(CGContext(data: raw.baseAddress, width: w, height: h,
                bitsPerComponent: 8, bytesPerRow: w*4, space: space, bitmapInfo: flags))
            context.draw(base, in: CGRect(x: 0, y: 0, width: 1050, height: 600))
            context.flush()
        }
        let baseDigest = digest(Data(rgba))
        let profile = (space.copyICCData() as Data?).map(digest) ?? "none"
        func frame(_ box: CGRect, _ pad: Int, _ thickness: Int, _ color: (UInt8,UInt8,UInt8)) {
            let x0 = max(0, Int(floor(box.minX))-pad), y0 = max(0, Int(floor(box.minY))-pad)
            let x1 = min(w, Int(ceil(box.maxX))+pad), y1 = min(h, Int(ceil(box.maxY))+pad)
            for y in y0..<y1 {
                for x in x0..<x1 where min(x-x0, y-y0, x1-1-x, y1-1-y) < thickness {
                    let i = (y*w+x)*4
                    rgba[i] = color.0
                    rgba[i+1] = color.1
                    rgba[i+2] = color.2
                    rgba[i+3] = 255
                }
            }
        }
        for item in targets { frame(item.expected, 3, 3, (0,128,230)) }
        for box in found { frame(box, 0, 2, (230,64,0)) }
        // Independent pre-encoding reference only. Original PNG checks remain mandatory.
        let frameHash = digest(Data(rgba))
        record("\(label) annotatedRGBA=\(frameHash)")
        let data = try XCTUnwrap(CalibrationPNG.firstEncoding(rgba))
        // Check Apple interpretation independently of the host's bounded PNG reader.
        let encoded = try XCTUnwrap(CGImageSourceCreateWithData(data as CFData, nil))
        let replay = try XCTUnwrap(CGImageSourceCreateImageAtIndex(encoded, 0, nil))
        guard replay.width == w, replay.height == h else { throw ProbeError.badDimensions }
        var decoded = [UInt8](repeating: 0, count: w*h*4)
        try decoded.withUnsafeMutableBytes { (raw: UnsafeMutableRawBufferPointer) in
            let context = try XCTUnwrap(CGContext(data: raw.baseAddress, width: w, height: h,
                bitsPerComponent: 8, bytesPerRow: w*4, space: space, bitmapInfo: flags))
            context.draw(replay, in: CGRect(x: 0, y: 0, width: 1050, height: 600))
            context.flush()
        }
        let same = decoded == rgba
        record("\(label) baseRGBA=\(baseDigest) profile=\(profile) roundtrip=\(same)")
        if !same { failure("overlayReplay") }
        let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.png")
        attachment.name = label + ".png"
        attachment.lifetime = .keepAlways
        add(attachment)
        let pngHash = digest(data)
        record("\(label) overlaySHA256=\(pngHash)")
        let properties = imageCategories(encoded, replay, profile)
        let key = ["PNG8", "testVisionCleanD01Smoke", label, pngHash, frameHash, properties]
            .joined(separator: "|")
        record("\(label) imageIO=\(properties) binding=\(digest(Data(key.utf8)))")
    }

    // Six attempts on the same calibration side. No across-card tuning or accuracy estimate.
    func testVisionCleanD01Smoke() throws {
        mark(#function)
        defer { seal(#function) }
        let bytes = try first.read()
        let revision = VNRecognizeTextRequestRevision3
        guard VNRecognizeTextRequest.supportedRevisions.contains(revision) else {
            failure("visionRevision")
            return
        }
        var repeated = [Bool]()
        for correction in [false, true] {
            var hits = 0
            for repeatIndex in 1...3 {
                let label = "B17-D01-v\(revision)-correction-\(correction)-r\(repeatIndex)"
                do {
                    try autoreleasepool {
                        let r = VNRecognizeTextRequest()
                        r.revision = revision
                        r.recognitionLevel = .accurate
                        r.recognitionLanguages = ["en-US"]
                        r.usesLanguageCorrection = correction
                        guard try r.supportedRecognitionLanguages().contains("en-US") else {
                            throw ProbeError.unsupportedLanguage
                        }
                        let h = VNImageRequestHandler(data: bytes, options: [:])
                        let start = ProcessInfo.processInfo.systemUptime
                        try h.perform([r])
                        let elapsed = ProcessInfo.processInfo.systemUptime - start
                        let results = r.results ?? []
                        record("\(label) observations=\(results.count) requestSeconds=\(elapsed)")
                        var clean = true
                        var rectangles = [CGRect]()
                        for target in targets {
                            let matches = results.filter { result in
                                guard let candidate = result.topCandidates(1).first else { return false }
                                return target.allowed.contains(candidate.string)
                            }
                            let boxes = matches.compactMap { topLeft($0.boundingBox) }
                            rectangles.append(contentsOf: boxes)
                            for box in boxes {
                                record("\(label) field=\(target.field) box=\(box.minX),\(box.minY),\(box.width),\(box.height)")
                            }
                            let iou = boxes.first.map { overlap($0, target.expected) } ?? 0
                            let ok = matches.count == 1 && boxes.count == 1 && iou >= 0.50
                            if !ok { clean = false }
                            record("\(label) field=\(target.field) exactCount=\(matches.count) validBoxes=\(boxes.count) iou=\(iou) match=\(ok)")
                        }
                        try attachOverlay(bytes, rectangles, label)
                        if clean { hits += 1 }
                    }
                } catch ProbeError.unsupportedLanguage {
                    failure("visionLanguage")
                } catch {
                    failure("visionOperation")
                }
            }
            repeated.append(hits == 3)
            record("B17 correction=\(correction) completeTrials=\(hits)/3")
        }
        if !repeated.contains(true) { failure("visionTriple") }
    }

    // Transaction boundaries in one process. A process death is a separate experiment.
    func testReceiptReopenBoundaries() throws {
        mark(#function)
        defer { seal(#function) }
        for inline in [true, false] {
            for boundary in ["beforeSave", "afterSave", "reassign", "delete"] {
                do { try exerciseReopen(inline, boundary) }
                catch { failure(storeSignal(error) + (inline ? " inline " : " external ") + boundary) }
            }
        }
    }

    private func exerciseReopen(_ inline: Bool, _ boundary: String) throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: false,
                               attributes: [.protectionKey: FileProtectionType.complete])
        var detached = true
        var storeID: String?
        defer {
            if detached {
                do { try fm.removeItem(at: root) } catch { failure("cleanup") }
            } else { failure("detach") }
        }
        let url = root.appendingPathComponent("Receipt.sqlite")
        let model = NSManagedObjectModel()
        func entity(_ name: String, _ keys: [String]) -> NSEntityDescription {
            let e = NSEntityDescription()
            e.name = name
            e.managedObjectClassName = NSStringFromClass(NSManagedObject.self)
            e.properties = keys.map { key -> NSPropertyDescription in
                let attribute = NSAttributeDescription()
                attribute.name = key
                attribute.attributeType = key == "payload" ? .binaryDataAttributeType : .stringAttributeType
                attribute.isOptional = key == "payload"
                if key == "payload" { attribute.allowsExternalBinaryDataStorage = false }
                return attribute
            }
            return e
        }
        model.entities = [entity("Asset", ["ownerAlias","revisionTag","fileToken","sourceDigest","payload"]),
                          entity("Receipt", ["revisionTag","eventTag"])]
        func session(_ readOnly: Bool, _ work: @Sendable (NSManagedObjectContext) throws -> Void) throws {
            guard detached else { throw ProbeError.badStore }
            let c = NSPersistentStoreCoordinator(managedObjectModel: model)
            guard fm.fileExists(atPath: url.path) == (storeID != nil),
                  !readOnly || storeID != nil else { throw ProbeError.badStore }
            let db = try c.addPersistentStore(ofType: NSSQLiteStoreType, configurationName: nil,
                at: url, options: [NSReadOnlyPersistentStoreOption: readOnly,
                                  NSPersistentStoreFileProtectionKey: FileProtectionType.complete.rawValue] as [AnyHashable:Any])
            detached = false
            defer {
                do { try c.remove(db); detached = true } catch { failure("detach") }
            }
            guard db.isReadOnly == readOnly,
                  let uuid = c.metadata(for: db)[NSStoreUUIDKey] as? String,
                  !uuid.isEmpty, storeID == nil || storeID == uuid else { throw ProbeError.badStore }
            storeID = uuid
            let context = NSManagedObjectContext(concurrencyType: .privateQueueConcurrencyType)
            context.persistentStoreCoordinator = c
            try context.performAndWait {
                defer { context.reset() }
                try work(context)
            }
        }
        let original = try first.read()
        let alternate = try Sample(key: "orientation-1", expectedHash: "cf0daa155ff7335cda47b7f356592529ccda31396a71a5cbe23761329bde90e3").read()
        @Sendable func file(_ n: Int) -> URL { root.appendingPathComponent("rev\(n).bin") }
        func save(_ n: Int) throws {
            let bytes = n == 1 || boundary == "reassign" ? original : alternate
            if !inline && !(n == 2 && boundary == "delete") {
                try bytes.write(to: file(n), options: [.withoutOverwriting, .completeFileProtection])
            }
            try session(false) { context in
                let assets = try context.fetch(NSFetchRequest<NSManagedObject>(entityName: "Asset"))
                let previous = try context.fetch(NSFetchRequest<NSManagedObject>(entityName: "Receipt"))
                guard assets.count == n-1, previous.count == n-1 else { throw ProbeError.badStore }
                if let old = assets.first {
                    guard previous.first?.value(forKey: "eventTag") as? String == "seed",
                          previous.first?.value(forKey: "revisionTag") as? String == "1",
                          old.value(forKey: "ownerAlias") as? String == "R1",
                          old.value(forKey: "revisionTag") as? String == "1",
                          old.value(forKey: "sourceDigest") as? String == digest(original),
                          old.value(forKey: "fileToken") as? String == (inline ? "inline" : file(1).lastPathComponent)
                    else { throw ProbeError.badBinding }
                    if inline {
                        guard old.value(forKey: "payload") as? Data == original else { throw ProbeError.mismatchedContent }
                    } else {
                        guard old.value(forKey: "payload") == nil else { throw ProbeError.badBinding }
                        try verifyPlacement(file(1), expected: original)
                    }
                    context.delete(old)
                }
                if n == 1 || boundary != "delete" {
                    let asset = NSEntityDescription.insertNewObject(forEntityName: "Asset", into: context)
                    asset.setValue(String(n), forKey: "revisionTag")
                    asset.setValue(n == 2 && boundary == "reassign" ? "R2" : "R1", forKey: "ownerAlias")
                    asset.setValue(inline ? "inline" : file(n).lastPathComponent, forKey: "fileToken")
                    asset.setValue(digest(bytes), forKey: "sourceDigest")
                    if inline { asset.setValue(bytes, forKey: "payload") }
                }
                let receipt = NSEntityDescription.insertNewObject(forEntityName: "Receipt", into: context)
                receipt.setValue(String(n), forKey: "revisionTag")
                receipt.setValue(n == 1 ? "seed" : boundary, forKey: "eventTag")
                if n == 2 && boundary == "beforeSave" { context.rollback(); return }
                try context.save()
                // Deliberately no completion message or automatic retry.
            }
        }
        try save(1)
        try save(2)
        guard detached else { throw ProbeError.badStore }
        // Check every placed byte, including uncommitted and retired files, before reclamation.
        let placed: Set<Int> = inline ? [] : (boundary == "delete" ? [1] : [1,2])
        let names = Set(try fm.contentsOfDirectory(atPath: root.path))
        let allowed = Set(["Receipt.sqlite","Receipt.sqlite-wal","Receipt.sqlite-shm"])
            .union(placed.map { file($0).lastPathComponent })
        guard names.isSubset(of: allowed) else { throw ProbeError.badStore }
        for n in placed.sorted() {
            let expectedBytes = n == 1 || boundary == "reassign" ? original : alternate
            try verifyPlacement(file(n), expected: expectedBytes)
        }
        let generation = boundary == "beforeSave" ? 1 : 2
        let owner = boundary == "reassign" ? "R2" : (boundary == "delete" ? "absent" : "R1")
        try session(true) { context in
            let receipts = try context.fetch(NSFetchRequest<NSManagedObject>(entityName: "Receipt"))
            let expected = generation == 1 ? ["1:seed"] : ["1:seed", "2:" + boundary]
            let actual = receipts.map {
                (($0.value(forKey: "revisionTag") as? String) ?? "") + ":" +
                (($0.value(forKey: "eventTag") as? String) ?? "")
            }.sorted()
            guard actual == expected else { throw ProbeError.badStore }
            let found = try context.fetch(NSFetchRequest<NSManagedObject>(entityName: "Asset"))
            guard found.count == (owner == "absent" ? 0 : 1) else { throw ProbeError.badBinding }
            if let asset = found.first {
                let expectedBytes = boundary == "afterSave" ? alternate : original
                guard asset.value(forKey: "ownerAlias") as? String == owner,
                      asset.value(forKey: "revisionTag") as? String == String(generation),
                      asset.value(forKey: "sourceDigest") as? String == digest(expectedBytes),
                      asset.value(forKey: "fileToken") as? String == (inline ? "inline" : file(generation).lastPathComponent)
                else { throw ProbeError.badBinding }
                let blob = asset.value(forKey: "payload") as? Data
                guard inline == (blob != nil) else { throw ProbeError.badBinding }
                let restored = try blob ?? Data(contentsOf: file(generation))
                guard restored == expectedBytes else { throw ProbeError.mismatchedContent }
            }
        }
        // No other readers exist in this isolated trial. Remove only this trial's known retired files.
        guard detached else { throw ProbeError.badStore }
        if !inline {
            for n in placed where n != generation || owner == "absent" {
                try fm.removeItem(at: file(n))
            }
            for n in [1,2] {
                guard fm.fileExists(atPath: file(n).path) == (n == generation && owner != "absent")
                else { throw ProbeError.badBinding }
            }
        }
        record("B29 inline=\(inline) boundary=\(boundary) generation=\(generation) receipts=\(generation) owner=\(owner) exact=true sameStore=true checkedFiles=\(placed.count)")
    }

    func testImageInputRefusals() throws {
        mark(#function)
        defer { seal(#function) }
        func permitted(_ w: Int, _ h: Int) -> Bool {
            w > 0 && h > 0 && w <= 16_384 && h <= 16_384 && w <= 64_000_000 / h
        }
        func admissible(_ data: Data) -> Bool {
            guard !data.isEmpty, data.count <= 26_214_400,
                  let image = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache:false] as CFDictionary),
                  CGImageSourceGetStatus(image) == .statusComplete,
                  CGImageSourceGetCount(image) == 1,
                  let properties = CGImageSourceCopyPropertiesAtIndex(image, 0, nil) as? [CFString:Any],
                  let w = properties[kCGImagePropertyPixelWidth] as? NSNumber,
                  let h = properties[kCGImagePropertyPixelHeight] as? NSNumber else { return false }
            return permitted(w.intValue,h.intValue)
        }
        let d = try first.read()
        let checks = [("valid",admissible(d)), ("empty",admissible(Data())),
                      ("truncated",admissible(Data(d.prefix(12)))),
                      ("garbage",admissible(Data([0,1,2,3]))), ("oversized",permitted(Int.max,Int.max))]
        for (name, accepted) in checks {
            if accepted != (name == "valid") { failure("inputDecision") }
            record("B14 case=\(name) decision=\(accepted ? "allow" : "refuse")")
        }
        XCTAssertTrue(permitted(8000,6000))
        XCTAssertTrue(permitted(8000,8000))
        XCTAssertFalse(permitted(8001,8000))
        XCTAssertFalse(permitted(16385,1))
    }
}

// Disposable D01 evidence writer. No import or transcoding.
// Input is a fresh, opaque D01 calibration frame from the known sRGB renderer.

private enum CalibrationPNG {
    static func firstEncoding(_ pixels: [UInt8]) -> Data? {
        let width = 1050, height = 600, row = 4 * width
        guard pixels.count == row * height,
              stride(from: 3, to: pixels.count, by: 4).allSatisfy({ pixels[$0] == 255 })
        else { return nil }
        func word(_ v: UInt32) -> [UInt8] {
            [UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16),
             UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)]
        }
        let lookup = (0..<256).map { index -> UInt32 in
            var c = UInt32(index)
            for _ in 0..<8 {
                c = (c >> 1) ^ ((c & 1) == 1 ? 0xedb88320 : 0)
            }
            return c
        }
        var png = Data([137,80,78,71,13,10,26,10])
        func emit(_ id: String, _ payload: [UInt8]) {
            let tag = Array(id.utf8)
            var crc: UInt32 = .max
            for b in tag { crc = (crc >> 8) ^ lookup[Int((crc ^ UInt32(b)) & 255)] }
            for b in payload { crc = (crc >> 8) ^ lookup[Int((crc ^ UInt32(b)) & 255)] }
            png.append(contentsOf: word(UInt32(payload.count)))
            png.append(contentsOf: tag)
            png.append(contentsOf: payload)
            png.append(contentsOf: word(~crc))
        }

        // No filtering, timestamps, path, input metadata or platform encoder defaults.
        var raw = [UInt8]()
        raw.reserveCapacity((row + 1) * height)
        for y in 0..<height {
            raw.append(0)
            raw.append(contentsOf: pixels[(y*row)..<((y+1)*row)])
        }
        // RFC 1950 with byte-aligned RFC 1951 stored blocks. No optional dictionaries.
        var stream: [UInt8] = [0x78, 0x01]
        stream.reserveCapacity(raw.count + 256)
        var a: UInt32 = 1, b: UInt32 = 0
        for start in stride(from: 0, to: raw.count, by: 65535) {
            let end = min(start + 65535, raw.count)
            let n = UInt16(end-start)
            let lo = UInt8(truncatingIfNeeded: n), hi = UInt8(n >> 8)
            stream.append(contentsOf: [end == raw.count ? 1 : 0, lo, hi, ~lo, ~hi])
            stream.append(contentsOf: raw[start..<end])
            for value in raw[start..<end] {
                a = (a + UInt32(value)) % 65521
                b = (b + a) % 65521
            }
        }
        stream.append(contentsOf: word((b << 16) | a))
        emit("IHDR", word(UInt32(width)) + word(UInt32(height)) + [8,6,0,0,0])
        emit("sRGB", [0])
        emit("IDAT", stream)
        emit("IEND", [])
        guard png.count == 2_520_871 else { return nil }
        return png
    }
}
