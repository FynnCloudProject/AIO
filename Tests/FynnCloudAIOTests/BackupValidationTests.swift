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
}
