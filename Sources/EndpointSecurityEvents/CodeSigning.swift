/// The state of a process's code signature.
///
/// Flags without a member here keep their bit in ``rawValue``.
///
/// The corresponding C constants are the `CS_` macros of `kern/cs_blobs.h`.
public struct CodeSigningFlags: OptionSet, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// The signature is valid as far as it has been checked.
    ///
    /// The corresponding C constant is `CS_VALID`.
    public static var valid: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0000_0001)
    }

    /// The program is signed without an identity.
    ///
    /// The corresponding C constant is `CS_ADHOC`.
    public static var adHoc: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0000_0002)
    }

    /// Debuggers may attach.
    ///
    /// The corresponding C constant is `CS_GET_TASK_ALLOW`.
    public static var getTaskAllow: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0000_0004)
    }

    /// Pages that do not match the signature are not loaded.
    ///
    /// The corresponding C constant is `CS_HARD`.
    public static var hard: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0000_0100)
    }

    /// The process is killed when its signature becomes invalid.
    ///
    /// The corresponding C constant is `CS_KILL`.
    public static var kill: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0000_0200)
    }

    /// The dynamic linker ignores `DYLD_` variables.
    ///
    /// The corresponding C constant is `CS_RESTRICT`.
    public static var restricted: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0000_0800)
    }

    /// All executable memory must be signed.
    ///
    /// The corresponding C constant is `CS_ENFORCEMENT`.
    public static var enforcement: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0000_1000)
    }

    /// Only libraries from Apple or the same team are loaded.
    ///
    /// The corresponding C constant is `CS_REQUIRE_LV`.
    public static var requiresLibraryValidation: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0000_2000)
    }

    /// The hardened runtime applies.
    ///
    /// The corresponding C constant is `CS_RUNTIME`.
    public static var hardenedRuntime: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0001_0000)
    }

    /// The linker signed the program while building it.
    ///
    /// The corresponding C constant is `CS_LINKER_SIGNED`.
    public static var linkerSigned: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0002_0000)
    }

    /// The program is part of macOS.
    ///
    /// The corresponding C constant is `CS_PLATFORM_BINARY`.
    public static var platformBinary: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x0400_0000)
    }

    /// The process is or was debugged, so invalid pages are allowed.
    ///
    /// The corresponding C constant is `CS_DEBUGGED`.
    public static var debugged: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x1000_0000)
    }

    /// The process has a signature, which may have become invalid.
    ///
    /// The corresponding C constant is `CS_SIGNED`.
    public static var signed: CodeSigningFlags {
        CodeSigningFlags(rawValue: 0x2000_0000)
    }
}

/// The policy that accepted a program's code signature.
///
/// The corresponding C type is `es_cs_validation_category_t`.
public struct CodeSigningCategory: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// The signature is not valid.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_INVALID`.
    public static var invalid: CodeSigningCategory {
        CodeSigningCategory(rawValue: 0)
    }

    /// The program is part of macOS.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_PLATFORM`.
    public static var platform: CodeSigningCategory {
        CodeSigningCategory(rawValue: 1)
    }

    /// The program came from TestFlight.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_TESTFLIGHT`.
    public static var testFlight: CodeSigningCategory {
        CodeSigningCategory(rawValue: 2)
    }

    /// The program is signed for development.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_DEVELOPMENT`.
    public static var development: CodeSigningCategory {
        CodeSigningCategory(rawValue: 3)
    }

    /// The program came from the App Store.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_APP_STORE`.
    public static var appStore: CodeSigningCategory {
        CodeSigningCategory(rawValue: 4)
    }

    /// The program is signed for distribution within an organization.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_ENTERPRISE`.
    public static var enterprise: CodeSigningCategory {
        CodeSigningCategory(rawValue: 5)
    }

    /// The program is signed with a Developer ID.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_DEVELOPER_ID`.
    public static var developerID: CodeSigningCategory {
        CodeSigningCategory(rawValue: 6)
    }

    /// The program is signed on this Mac.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_LOCAL_SIGNING`.
    public static var localSigning: CodeSigningCategory {
        CodeSigningCategory(rawValue: 7)
    }

    /// The code was translated by Rosetta.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_ROSETTA`.
    public static var rosetta: CodeSigningCategory {
        CodeSigningCategory(rawValue: 8)
    }

    /// The code was compiled at run time by another process.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_OOPJIT`.
    public static var outOfProcessJustInTime: CodeSigningCategory {
        CodeSigningCategory(rawValue: 9)
    }

    /// No policy applied.
    ///
    /// The corresponding C constant is `ES_CS_VALIDATION_CATEGORY_NONE`.
    public static var none: CodeSigningCategory {
        CodeSigningCategory(rawValue: 10)
    }
}
