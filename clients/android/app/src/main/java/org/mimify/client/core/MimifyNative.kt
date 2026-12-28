package org.mimify.client.core

object MimifyNative {
    init {
        System.loadLibrary("mimify_ffi")
    }

    external fun nativeStartTun(fd: Int, config: String): String
    external fun nativeStopTun(): String
    external fun nativeUpdateStrategy(config: String): String
    external fun nativeListStrategies(config: String): String
    external fun nativeListPayloads(): String
    external fun nativeTune(profile: String, config: String): String
    external fun nativeDiagnose(config: String): String
    external fun nativeVersion(): String
    external fun nativeServiceInfo(config: String): String
    external fun nativeStrategyToml(config: String): String
    external fun nativeValidateStrategy(config: String): String
    external fun nativeListProfiles(config: String): String
    external fun nativeSetProtectTarget(service: Any)
    external fun nativeClearProtectTarget()
}
