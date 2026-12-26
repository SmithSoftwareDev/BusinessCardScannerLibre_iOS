// Phase 0B v3 simulator qualification. Exact fictional fixture bytes only.
// The four XCTest identities from v2 are unchanged. Use the isolated empty host.
#if !os(iOS) || !targetEnvironment(simulator)
#error("BCSL qualification requires an iOS Simulator.")
#endif
import Foundation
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

final class QualificationTests: XCTestCase {
    func testSelectedFixtureAndDerivative() throws {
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
        print("B14 D01 bytes=\(value.count) w=\(small.width) h=\(small.height) hash=\(digest(value))")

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
            print("B14 exif=\(index + 1) w=\(thumb.width) h=\(thumb.height) mae=\(mae)")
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
        let before = CNContactStore.authorizationStatus(for: .contacts)
        defer {
            let after = CNContactStore.authorizationStatus(for: .contacts)
            print("B37 authBefore=\(before.rawValue) authAfter=\(after.rawValue)")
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
        print("B37 bytes=\(data.count) SHA256=\(digest(data))")
        let plain = try XCTUnwrap(String(data: data, encoding: .utf8))
        let lines = plain.components(separatedBy: .newlines)
        XCTAssertEqual(lines.filter { $0.uppercased() == "BEGIN:VCARD" }.count, 2)
        XCTAssertEqual(lines.filter { $0.uppercased() == "END:VCARD" }.count, 2)
        let versions = lines.filter { $0.uppercased().hasPrefix("VERSION:") }
        XCTAssertEqual(versions.count, 2)
        XCTAssertEqual(Set(versions).count, 1)
        XCTAssertTrue(versions.allSatisfy { ["VERSION:3.0", "VERSION:4.0"].contains($0) })
        print("B37 version3=\(versions.filter { $0 == "VERSION:3.0" }.count) version4=\(versions.filter { $0 == "VERSION:4.0" }.count)")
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
        for inline in [true, false] {
            do { try roundTrip(inline: inline) }
            catch {
                let e = error as NSError
                XCTFail("B28 inline=\(inline) failed. Domain \(e.domain), code \(e.code)")
            }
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
            try context.performAndWait {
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
                        print("B28 inline=\(inline) alias=\(owner) fixture=\(key) bytes=\(restored.count) hash=\(sha)")
                    }
                    XCTAssertEqual(seen, Set(samples.map(\.key)))
                }
            }
            for file in try fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) {
                let attrs = try fm.attributesOfItem(atPath: file.path)
                let cls = attrs[.protectionKey] as? FileProtectionType
                let name = file.lastPathComponent
                let kind = name.hasSuffix("-wal") ? "wal" : (name.hasSuffix("-shm") ? "shm" :
                    (name == "Model.sqlite" ? "db" : (assetNames.values.contains(name) ? "asset" : "other")))
                print("B41 inline=\(inline) writing=\(writing) kind=\(kind) observed=\(cls != nil) complete=\(cls == .complete)")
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

    private func attachOverlay(_ bytes: Data, _ found: [CGRect], _ label: String) throws {
        let input = try XCTUnwrap(CGImageSourceCreateWithData(bytes as CFData, nil))
        let base = try XCTUnwrap(CGImageSourceCreateImageAtIndex(input, 0, nil))
        guard base.width == 1050, base.height == 600 else { throw ProbeError.badDimensions }
        let canvas = try XCTUnwrap(CGContext(data: nil, width: 1050, height: 600, bitsPerComponent: 8,
            bytesPerRow: 0, space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        canvas.draw(base, in: CGRect(x: 0, y: 0, width: 1050, height: 600))
        canvas.setLineWidth(3)
        canvas.setStrokeColor(red: 0, green: 0.5, blue: 0.9, alpha: 1)
        for item in targets {
            let b = item.expected
            canvas.stroke(CGRect(x: b.minX, y: 600 - b.maxY, width: b.width, height: b.height))
        }
        canvas.setLineWidth(2)
        canvas.setStrokeColor(red: 0.9, green: 0.25, blue: 0, alpha: 1)
        for b in found {
            canvas.stroke(CGRect(x: b.minX, y: 600 - b.maxY, width: b.width, height: b.height))
        }
        let data = NSMutableData()
        let image = try XCTUnwrap(canvas.makeImage())
        let output = try XCTUnwrap(CGImageDestinationCreateWithData(data as CFMutableData, "public.png" as CFString, 1, nil))
        CGImageDestinationAddImage(output, image, nil)
        guard CGImageDestinationFinalize(output) else { throw ProbeError.badDimensions }
        let attachment = XCTAttachment(data: data as Data, uniformTypeIdentifier: "public.png")
        attachment.name = label + ".png"
        attachment.lifetime = .keepAlways
        add(attachment)
        print("\(label) overlaySHA256=\(digest(data as Data))")
    }

    // Six attempts on the same calibration side. No across-card tuning or accuracy estimate.
    func testVisionCleanD01Smoke() throws {
        let bytes = try first.read()
        let revision = VNRecognizeTextRequest.defaultRevision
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
                        print("\(label) observations=\(results.count) requestSeconds=\(elapsed)")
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
                                print("\(label) field=\(target.field) box=\(box.minX),\(box.minY),\(box.width),\(box.height)")
                            }
                            let iou = boxes.first.map { overlap($0, target.expected) } ?? 0
                            let ok = matches.count == 1 && boxes.count == 1 && iou >= 0.50
                            if !ok { clean = false }
                            print("\(label) field=\(target.field) exactCount=\(matches.count) validBoxes=\(boxes.count) iou=\(iou) match=\(ok)")
                        }
                        try attachOverlay(bytes, rectangles, label)
                        if clean { hits += 1 }
                    }
                } catch {
                    let e = error as NSError
                    XCTFail("\(label) execution error. Domain \(e.domain), code \(e.code)")
                }
            }
            repeated.append(hits == 3)
            print("B17 correction=\(correction) completeTrials=\(hits)/3")
        }
        XCTAssertTrue(repeated.contains(true), "No fixed configuration met all three D01 repeats. Inspect the six traces.")
    }
}
