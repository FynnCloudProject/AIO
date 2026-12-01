import Foundation

/// Evaluates standard 5-field POSIX cron expressions (`minute hour dom month dow`).
/// Supports `*`, `*/step`, single values, ranges (`a-b`, `a-b/step`), comma lists, and Sunday as `0` or `7`.
public enum CronScheduleMatcher {
    public static func matches(cron: String, date: Date = Date(), calendar: Calendar = Calendar(identifier: .gregorian)) -> Bool {
        let fields = cron
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: " ", omittingEmptySubsequences: true)
            .map(String.init)
        guard fields.count == 5 else { return false }

        let comps = calendar.dateComponents([.minute, .hour, .day, .month, .weekday], from: date)
        guard let minute = comps.minute,
              let hour = comps.hour,
              let day = comps.day,
              let month = comps.month,
              let calendarWeekday = comps.weekday
        else {
            return false
        }
        // Gregorian Calendar weekday: 1 = Sunday .. 7 = Saturday -> cron: 0 = Sunday .. 6 = Saturday
        let cronWeekday = (calendarWeekday + 6) % 7

        guard fieldMatches(fields[0], value: minute, min: 0, max: 59),
              fieldMatches(fields[1], value: hour, min: 0, max: 23),
              fieldMatches(fields[3], value: month, min: 1, max: 12)
        else {
            return false
        }

        let domIsWild = fields[2] == "*"
        let dowIsWild = fields[4] == "*"
        let domMatch = fieldMatches(fields[2], value: day, min: 1, max: 31)
        let dowMatch = fieldMatches(fields[4], value: cronWeekday, min: 0, max: 6, normalizeSevenToZero: true)

        if !domIsWild && !dowIsWild {
            // Standard POSIX cron: when both DOM and DOW are constrained, either matching triggers execution.
            return domMatch || dowMatch
        }
        return domMatch && dowMatch
    }

    public static func minuteKey(for date: Date, calendar: Calendar = Calendar(identifier: .gregorian)) -> String {
        let comps = calendar.dateComponents([.year, .month, .day, .hour, .minute], from: date)
        return String(
            format: "%04d-%02d-%02d %02d:%02d",
            comps.year ?? 0,
            comps.month ?? 0,
            comps.day ?? 0,
            comps.hour ?? 0,
            comps.minute ?? 0
        )
    }

    private static func fieldMatches(
        _ rawField: String,
        value: Int,
        min: Int,
        max: Int,
        normalizeSevenToZero: Bool = false
    ) -> Bool {
        let parts = rawField.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
        guard !parts.isEmpty else { return false }

        for part in parts {
            guard !part.isEmpty else { return false }
            let stepSplit = part.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            guard stepSplit.count == 1 || stepSplit.count == 2 else { return false }

            let base = stepSplit[0]
            let step: Int
            if stepSplit.count == 2 {
                guard let parsedStep = Int(stepSplit[1]), parsedStep > 0 else { return false }
                step = parsedStep
            } else {
                step = 1
            }

            if base == "*" {
                if (value - min) % step == 0 { return true }
                continue
            }

            if base.contains("-") {
                let rangeSplit = base.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
                guard rangeSplit.count == 2,
                      var start = Int(rangeSplit[0]),
                      var end = Int(rangeSplit[1])
                else {
                    return false
                }
                if normalizeSevenToZero {
                    if start == 7 { start = 0 }
                    if end == 7 { end = 0 }
                }
                guard start >= min, end <= max else { return false }
                if start <= end {
                    if value >= start && value <= end && (value - start) % step == 0 {
                        return true
                    }
                } else {
                    // Wrap-around weekday range (e.g. 5-1 = Fri..Mon)
                    let spanValue = value >= start ? value : value + (max - min + 1)
                    let spanEnd = end + (max - min + 1)
                    if spanValue >= start && spanValue <= spanEnd && (spanValue - start) % step == 0 {
                        return true
                    }
                }
                continue
            }

            guard var exact = Int(base) else { return false }
            if normalizeSevenToZero && exact == 7 { exact = 0 }
            guard exact >= min, exact <= max else { return false }
            if stepSplit.count == 2 {
                // e.g. `5/15` -> 5, 20, 35, 50
                if value >= exact && (value - exact) % step == 0 {
                    return true
                }
            } else if value == exact {
                return true
            }
        }
        return false
    }
}
