plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

data class RustAbi(
    val abi: String,
    val triple: String,
    val clangPrefix: String,
)

val abis = listOf(
    RustAbi("arm64-v8a", "aarch64-linux-android", "aarch64-linux-android"),
    RustAbi("armeabi-v7a", "armv7-linux-androideabi", "armv7a-linux-androideabi"),
    RustAbi("x86_64", "x86_64-linux-android", "x86_64-linux-android"),
)

val repoRoot = rootProject.projectDir.parentFile.parentFile
val rustJniOutputDir = layout.buildDirectory.dir("generated/rustJniLibs")
val minAndroidApi = 24

android {
    namespace = "org.mimify.client"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "org.mimify.client"
        minSdk = minAndroidApi
        targetSdk = 35
        versionCode = 1
        versionName = "0.0.1"
        ndk {
            abiFilters.addAll(abis.map { it.abi })
        }
    }

    buildFeatures {
        compose = true
    }

    val releaseKeystore = System.getenv("MIMIFY_KEYSTORE")
    signingConfigs {
        if (!releaseKeystore.isNullOrBlank()) {
            create("release") {
                storeFile = file(releaseKeystore)
                storePassword = System.getenv("MIMIFY_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("MIMIFY_KEY_ALIAS")
                keyPassword = System.getenv("MIMIFY_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDirs(rustJniOutputDir)
        }
    }
}

val rustTasks = abis.map { target ->
    val suffix = target.abi.split('-', '_').joinToString("") { it.replaceFirstChar(Char::uppercaseChar) }
    tasks.register<Exec>("buildRust$suffix") {
        group = "rust"
        description = "Builds libmimify_ffi.so for ${target.abi}"
        workingDir = repoRoot
        inputs.dir(repoRoot.resolve("crates"))
        inputs.file(repoRoot.resolve("Cargo.toml"))

        val cargo = File(System.getProperty("user.home"), ".cargo/bin/cargo")
            .takeIf { it.isFile }?.absolutePath ?: "cargo"
        val targetDir = rootProject.layout.buildDirectory.dir("rust-target/${target.abi}")

        doFirst {
            environment("RUSTFLAGS", "-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384")
            environment("CARGO_TARGET_DIR", targetDir.get().asFile.absolutePath)
            val ndkPrebuilt = android.ndkDirectory
                .resolve("toolchains/llvm/prebuilt")
                .listFiles()
                ?.firstOrNull { it.resolve("bin").isDirectory }
                ?: throw GradleException("Android NDK prebuilt toolchain not found")
            val binDir = ndkPrebuilt.resolve("bin")
            val linker = binDir.resolve("${target.clangPrefix}${minAndroidApi}-clang")
            if (!linker.isFile) {
                throw GradleException("NDK linker not found: ${linker.absolutePath}")
            }
            val envVar = "CARGO_TARGET_${target.triple.replace('-', '_').uppercase()}_LINKER"
            environment(envVar, linker.absolutePath)
            val clang = binDir.resolve("${target.clangPrefix}${minAndroidApi}-clang")
            environment("CC_${target.triple}", clang.absolutePath)
            environment("CXX_${target.triple}", binDir.resolve("${target.clangPrefix}${minAndroidApi}-clang++").absolutePath)
            environment("AR_${target.triple}", binDir.resolve("llvm-ar").absolutePath)
            environment("CC_${target.triple.replace('-', '_')}", clang.absolutePath)
            environment("CXX_${target.triple.replace('-', '_')}", binDir.resolve("${target.clangPrefix}${minAndroidApi}-clang++").absolutePath)
            environment("AR_${target.triple.replace('-', '_')}", binDir.resolve("llvm-ar").absolutePath)
        }

        executable = cargo
        args(
            "build",
            "--release",
            "--target",
            target.triple,
            "-p",
            "mimify-ffi",
            "--lib",
        )

        doLast {
            val built = targetDir.get().asFile
                .resolve("${target.triple}/release/libmimify_ffi.so")
            if (!built.isFile) {
                throw GradleException("Expected native library missing: ${built.absolutePath}")
            }
            val staged = rustJniOutputDir.get().dir(target.abi).file("libmimify_ffi.so").asFile
            staged.parentFile.mkdirs()
            built.copyTo(staged, overwrite = true)
        }
    }
}

val buildRustAll = tasks.register("buildRustAll") {
    group = "rust"
    dependsOn(rustTasks)
}

tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }
    .configureEach { dependsOn(buildRustAll) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.05.00"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}
