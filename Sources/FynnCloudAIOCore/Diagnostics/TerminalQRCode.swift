import Foundation

/// Compact ISO/IEC 18004 Byte-Mode Level-L QR Code renderer using Unicode half-blocks (`▀`, `▄`, `█`, ` `).
/// Supports payloads up to 134 UTF-8 bytes (Versions 2–6), ideal for `https://<domain>/setup#token=...`.
public enum TerminalQRCode {
    private struct VersionSpec {
        let version: Int
        let size: Int
        let dataCodewords: Int
        let ecCodewordsPerBlock: Int
        let numBlocks: Int
        let alignmentCenters: [Int]
    }

    private static let specs: [VersionSpec] = [
        .init(version: 2, size: 25, dataCodewords: 34, ecCodewordsPerBlock: 10, numBlocks: 1, alignmentCenters: [6, 18]),
        .init(version: 3, size: 29, dataCodewords: 55, ecCodewordsPerBlock: 15, numBlocks: 1, alignmentCenters: [6, 22]),
        .init(version: 4, size: 33, dataCodewords: 80, ecCodewordsPerBlock: 20, numBlocks: 1, alignmentCenters: [6, 26]),
        .init(version: 5, size: 37, dataCodewords: 108, ecCodewordsPerBlock: 26, numBlocks: 1, alignmentCenters: [6, 30]),
        .init(version: 6, size: 41, dataCodewords: 136, ecCodewordsPerBlock: 18, numBlocks: 2, alignmentCenters: [6, 34]),
    ]

    public static func renderUnicode(_ text: String) -> String? {
        let payload = Array(text.utf8)
        guard let spec = specs.first(where: { payload.count + 3 <= $0.dataCodewords }) else {
            return nil
        }

        let dataBytes = encodeDataCodewords(payload: payload, totalDataCodewords: spec.dataCodewords)
        let finalMessage = interleaveWithECC(data: dataBytes, spec: spec)
        let matrix = buildMatrix(message: finalMessage, spec: spec)
        return renderHalfBlocks(matrix: matrix, quietZone: 2)
    }

    private static func encodeDataCodewords(payload: [UInt8], totalDataCodewords: Int) -> [UInt8] {
        var bits: [Bool] = []
        func appendBits(_ val: Int, count: Int) {
            for i in stride(from: count - 1, through: 0, by: -1) {
                bits.append(((val >> i) & 1) == 1)
            }
        }

        // Byte mode indicator (0100) + 8-bit character count (Versions 1..9)
        appendBits(0b0100, count: 4)
        appendBits(payload.count, count: 8)
        for byte in payload {
            appendBits(Int(byte), count: 8)
        }

        let maxBits = totalDataCodewords * 8
        let terminator = min(4, maxBits - bits.count)
        appendBits(0, count: terminator)
        while bits.count % 8 != 0 {
            bits.append(false)
        }

        var codewords: [UInt8] = []
        for idx in stride(from: 0, to: bits.count, by: 8) {
            var byte: UInt8 = 0
            for b in 0..<8 where bits[idx + b] {
                byte |= (1 << (7 - b))
            }
            codewords.append(byte)
        }

        let padBytes: [UInt8] = [0xEC, 0x11]
        var padIdx = 0
        while codewords.count < totalDataCodewords {
            codewords.append(padBytes[padIdx % 2])
            padIdx += 1
        }
        return codewords
    }

    private static func interleaveWithECC(data: [UInt8], spec: VersionSpec) -> [UInt8] {
        let blockSize = spec.dataCodewords / spec.numBlocks
        var dataBlocks: [[UInt8]] = []
        var ecBlocks: [[UInt8]] = []

        for b in 0..<spec.numBlocks {
            let start = b * blockSize
            let slice = Array(data[start..<(start + blockSize)])
            dataBlocks.append(slice)
            ecBlocks.append(reedSolomonRemainder(data: slice, degree: spec.ecCodewordsPerBlock))
        }

        var result: [UInt8] = []
        for i in 0..<blockSize {
            for b in 0..<spec.numBlocks {
                result.append(dataBlocks[b][i])
            }
        }
        for i in 0..<spec.ecCodewordsPerBlock {
            for b in 0..<spec.numBlocks {
                result.append(ecBlocks[b][i])
            }
        }
        return result
    }

    private static func buildMatrix(message: [UInt8], spec: VersionSpec) -> [[Bool]] {
        let n = spec.size
        var modules = Array(repeating: Array(repeating: false, count: n), count: n)
        var isFunction = Array(repeating: Array(repeating: false, count: n), count: n)

        func setFunctionModule(_ r: Int, _ c: Int, _ dark: Bool) {
            guard r >= 0, r < n, c >= 0, c < n else { return }
            modules[r][c] = dark
            isFunction[r][c] = true
        }

        func drawFinder(_ top: Int, _ left: Int) {
            for dr in -1...7 {
                for dc in -1...7 {
                    let r = top + dr, c = left + dc
                    guard r >= 0, r < n, c >= 0, c < n else { continue }
                    let inOuter = (0...6).contains(dr) && (0...6).contains(dc)
                    let onOuterBorder = dr == 0 || dr == 6 || dc == 0 || dc == 6
                    let inInner = (2...4).contains(dr) && (2...4).contains(dc)
                    setFunctionModule(r, c, inOuter && (onOuterBorder || inInner))
                }
            }
        }

        drawFinder(0, 0)
        drawFinder(0, n - 7)
        drawFinder(n - 7, 0)

        // Timing patterns
        for i in 8..<(n - 8) {
            setFunctionModule(6, i, i % 2 == 0)
            setFunctionModule(i, 6, i % 2 == 0)
        }

        // Alignment patterns
        for r in spec.alignmentCenters {
            for c in spec.alignmentCenters {
                if (r == 6 && c == 6) || (r == 6 && c == spec.alignmentCenters.last) || (r == spec.alignmentCenters.last && c == 6) {
                    continue
                }
                for dr in -2...2 {
                    for dc in -2...2 {
                        let dark = abs(dr) == 2 || abs(dc) == 2 || (dr == 0 && dc == 0)
                        setFunctionModule(r + dr, c + dc, dark)
                    }
                }
            }
        }

        // Dark module + reserve format areas
        setFunctionModule(4 * spec.version + 9, 8, true)
        for i in 0..<9 {
            if !isFunction[8][i] { setFunctionModule(8, i, false) }
            if !isFunction[i][8] { setFunctionModule(i, 8, false) }
        }
        for i in 0..<8 {
            setFunctionModule(8, n - 1 - i, false)
            setFunctionModule(n - 1 - i, 8, false)
        }

        // Place data bits in upward/downward 2-column zigzags + mask 0 `(r + c) % 2 == 0`
        var bitIndex = 0
        let totalBits = message.count * 8
        var upward = true
        var col = n - 1
        while col > 0 {
            if col == 6 { col -= 1 }
            for step in 0..<n {
                let r = upward ? (n - 1 - step) : step
                for dc in 0...1 {
                    let c = col - dc
                    if !isFunction[r][c] {
                        var dark = false
                        if bitIndex < totalBits {
                            let byte = message[bitIndex / 8]
                            dark = ((byte >> (7 - (bitIndex % 8))) & 1) == 1
                            bitIndex += 1
                        }
                        if (r + c) % 2 == 0 {
                            dark.toggle()
                        }
                        modules[r][c] = dark
                    }
                }
            }
            upward.toggle()
            col -= 2
        }

        // Format info for Level L (01) + Mask 0 (000) -> precomputed BCH + XOR 0x5412 = 0x77C4
        let formatBits = 0x77C4
        func fBit(_ i: Int) -> Bool { ((formatBits >> i) & 1) == 1 }

        for i in 0...5 { modules[8][i] = fBit(14 - i) }
        modules[8][7] = fBit(8)
        modules[8][8] = fBit(7)
        modules[7][8] = fBit(6)
        for i in 0...5 { modules[5 - i][8] = fBit(5 - i) }

        for i in 0...6 { modules[n - 1 - i][8] = fBit(14 - i) }
        for i in 0...7 { modules[8][n - 8 + i] = fBit(7 - i) }

        return modules
    }

    private static func renderHalfBlocks(matrix: [[Bool]], quietZone: Int) -> String {
        let n = matrix.count
        let total = n + quietZone * 2
        func isDark(_ r: Int, _ c: Int) -> Bool {
            let mr = r - quietZone, mc = c - quietZone
            guard mr >= 0, mr < n, mc >= 0, mc < n else { return false }
            return matrix[mr][mc]
        }

        var lines: [String] = []
        for row in stride(from: 0, to: total, by: 2) {
            var line = ""
            for col in 0..<total {
                let top = isDark(row, col)
                let bottom = (row + 1 < total) ? isDark(row + 1, col) : false
                switch (top, bottom) {
                case (true, true): line.append("█")
                case (true, false): line.append("▀")
                case (false, true): line.append("▄")
                case (false, false): line.append(" ")
                }
            }
            lines.append(line)
        }
        return lines.joined(separator: "\n")
    }

    // MARK: - GF(256) Reed-Solomon (primitive polynomial 0x11D)

    private static func gfMul(_ x: UInt8, _ y: UInt8) -> UInt8 {
        var a = Int(x), b = Int(y), res = 0
        for _ in 0..<8 {
            if (b & 1) != 0 { res ^= a }
            let carry = (a & 0x80) != 0
            a = (a << 1) & 0xFF
            if carry { a ^= 0x1D }
            b >>= 1
        }
        return UInt8(res)
    }

    private static func reedSolomonGenerator(degree: Int) -> [UInt8] {
        var poly: [UInt8] = [1]
        var root: UInt8 = 1
        for _ in 0..<degree {
            var next = [UInt8](repeating: 0, count: poly.count + 1)
            for (i, coeff) in poly.enumerated() {
                next[i] ^= coeff
                next[i + 1] ^= gfMul(coeff, root)
            }
            poly = next
            root = gfMul(root, 0x02)
        }
        return poly
    }

    private static func reedSolomonRemainder(data: [UInt8], degree: Int) -> [UInt8] {
        let gen = reedSolomonGenerator(degree: degree)
        var rem = [UInt8](repeating: 0, count: degree)
        for byte in data {
            let factor = byte ^ rem[0]
            rem.removeFirst()
            rem.append(0)
            for j in 0..<degree {
                rem[j] ^= gfMul(gen[j + 1], factor)
            }
        }
        return rem
    }
}

