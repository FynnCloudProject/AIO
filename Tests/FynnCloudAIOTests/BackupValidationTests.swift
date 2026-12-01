import Foundation
import Testing
import Vapor
@testable import FynnCloudAIOCore

@Suite("Backup Validation")
struct BackupValidationTests {
    @Test("Blocks restic flag injection in snapshot IDs and SSRF in backup repository URIs")
    func snapshotAndRepositoryValidation() throws {
        #expect(StackInputValidator.isValidSnapshotId("latest"))
        #expect(StackInputValidator.isValidSnapshotId("a1b2c3d4"))
        #expect(StackInputValidator.isValidSnapshotId("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
        #expect(!StackInputValidator.isValidSnapshotId("--password-command=id"))
        #expect(!StackInputValidator.isValidSnapshotId("-o=sftp.command=sh -c id"))
        #expect(!StackInputValidator.isValidSnapshotId("../etc/passwd"))

        _ = try StackInputValidator.validateBackupRepository("/backups/restic", targetType: .local)
        _ = try StackInputValidator.validateBackupRepository("s3:https://s3.eu-central-1.amazonaws.com/fc-backups", targetType: .s3)
        _ = try StackInputValidator.validateBackupRepository("sftp:backup@backup.example.com:/srv/restic", targetType: .sftp)

        let rejectedRepos: [(String, BackupTargetType)] = [
            ("rest:http://169.254.169.254/latest/meta-data", .s3),
            ("s3:http://169.254.169.254/bucket", .s3),
            ("s3:http://fynncloud-server:8080/bucket", .s3),
            ("sftp:user@localhost:/tmp/repo", .sftp),
            ("--option=sftp.command=id", .sftp),
        ]
        for (repo, targetType) in rejectedRepos {
            #expect(throws: Abort.self) {
                _ = try StackInputValidator.validateBackupRepository(repo, targetType: targetType)
            }
        }
    }

    @Test("CronScheduleMatcher evaluates full 5-field POSIX schedules including steps, ranges, lists, and Sunday=0/7")
    func cronScheduleMatching() throws {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!

        func makeDate(year: Int, month: Int, day: Int, hour: Int, minute: Int) -> Date {
            cal.date(from: DateComponents(year: year, month: month, day: day, hour: hour, minute: minute))!
        }

        // 2026-12-06 is a Sunday
        let sun0300 = makeDate(year: 2026, month: 12, day: 6, hour: 3, minute: 0)
        // 2026-12-07 is a Monday
        let mon0300 = makeDate(year: 2026, month: 12, day: 7, hour: 3, minute: 0)
        let mon0630 = makeDate(year: 2026, month: 12, day: 7, hour: 6, minute: 30)

        #expect(CronScheduleMatcher.matches(cron: "0 3 * * *", date: sun0300, calendar: cal))
        #expect(CronScheduleMatcher.matches(cron: "0 3 * * 0", date: sun0300, calendar: cal))
        #expect(CronScheduleMatcher.matches(cron: "0 3 * * 7", date: sun0300, calendar: cal))
        #expect(!CronScheduleMatcher.matches(cron: "0 3 * * 0", date: mon0300, calendar: cal))
        #expect(CronScheduleMatcher.matches(cron: "0 3 * * 1-5", date: mon0300, calendar: cal))
        #expect(!CronScheduleMatcher.matches(cron: "0 3 * * 1-5", date: sun0300, calendar: cal))
        #expect(CronScheduleMatcher.matches(cron: "*/30 */6 * * *", date: mon0630, calendar: cal))
        #expect(!CronScheduleMatcher.matches(cron: "*/30 */6 * * *", date: mon0300, calendar: cal))
        #expect(CronScheduleMatcher.matches(cron: "0 3 6,15 12 *", date: sun0300, calendar: cal))
        #expect(!CronScheduleMatcher.matches(cron: "0 3 15 12 *", date: sun0300, calendar: cal))
        #expect(CronScheduleMatcher.minuteKey(for: mon0630, calendar: cal) == "2026-12-07 06:30")
    }

    @Test("BackupManager clears stale freeze lock files and SecretsManager stores SFTP secrets with 0600 perms")
    func freezeLockAndSftpSecretPermissions() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fynncloud-backup-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let lockPath = tmpDir.appendingPathComponent(BackupManager.backupLockFileName).path
        FileManager.default.createFile(atPath: lockPath, contents: Data("locked".utf8))
        #expect(FileManager.default.fileExists(atPath: lockPath))
        BackupManager.clearStaleFreezeLock(in: tmpDir.path)
        #expect(!FileManager.default.fileExists(atPath: lockPath))

        let secrets = SecretsManager(dataDirectory: tmpDir.path)
        try await secrets.write(.backupSftpPrivateKey, value: "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----")
        try await secrets.write(.backupSftpKnownHosts, value: "backup.example.com ssh-ed25519 AAAAC3NzaTest")
        let audit = await secrets.auditPermissions()
        #expect(audit.allSecure == true)
    }
}
