import com.android.build.api.variant.ApplicationAndroidComponentsExtension
import org.gradle.process.ExecOperations
import javax.inject.Inject

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val repoDir: File = rootProject.projectDir.parentFile

// The app's version is kpa's: the workspace's, in the root Cargo.toml.
val kpaVersion: String = Regex("""(?m)^version = "([^"]+)"""")
    .find(File(repoDir, "Cargo.toml").readText())!!.groupValues[1]

// The ABIs the library is built for (docs/android.md § 8): phones and the
// emulator on Apple silicon, and the emulator on CI's Linux runners.
val targetAbis: List<String> = (findProperty("kpa.abis") as String? ?: "arm64-v8a,x86_64").split(",")

// The dev build's key lives on the developer's machine, outside the
// repository. `android/dev key` makes it. The password guards nothing the
// file's permissions don't: anyone who reads the file has the key.
val devKeystore: File = File(
    System.getenv("KPA_ANDROID_DEV_KEYSTORE")
        ?: "${System.getenv("XDG_DATA_HOME") ?: "${System.getProperty("user.home")}/.local/share"}/kpa/android/dev.keystore"
)

/**
 * Builds `kpa-android` with cargo-ndk for every ABI, and generates the Kotlin
 * side of its API with UniFFI from the library it built.
 */
abstract class BuildKpaLibrary @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Input abstract val release: Property<Boolean>

    @get:Input abstract val abis: ListProperty<String>

    @get:Input abstract val minSdk: Property<Int>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val rustSources: ConfigurableFileCollection

    @get:Internal abstract val repoRoot: DirectoryProperty

    @get:OutputDirectory abstract val jniLibs: DirectoryProperty

    @get:OutputDirectory abstract val kotlinBindings: DirectoryProperty

    @TaskAction
    fun build() {
        // The newest platform the NDK has libraries to link against (NDK 29 stops
        // at 35). The library calls nothing newer, so on a newer minSdk it links
        // against this one.
        val ndkNewestPlatform = 35
        val root = repoRoot.get().asFile
        val profile = if (release.get()) listOf("--release") else emptyList()
        exec.exec {
            workingDir = root
            commandLine(
                listOf("cargo", "ndk") +
                    abis.get().flatMap { listOf("--target", it) } +
                    listOf("--platform", minOf(minSdk.get(), ndkNewestPlatform).toString(), "--output-dir", jniLibs.get().asFile.path) +
                    listOf("build", "--locked", "--package", "kpa-android") + profile
            )
        }
        val library = jniLibs.get().asFile.resolve("${abis.get().first()}/libkpa_android.so")
        exec.exec {
            workingDir = root
            commandLine(
                listOf("cargo", "run", "--locked", "--quiet", "--package", "kpa-android", "--features", "bindgen",
                    "--bin", "uniffi-bindgen", "--", "generate", "--language", "kotlin", "--no-format",
                    "--library", library.path, "--out-dir", kotlinBindings.get().asFile.path)
            )
        }
    }
}

android {
    namespace = "fr.gnab.kpa"
    compileSdk = 37

    defaultConfig {
        // The release's id; the debug and dev builds add a suffix.
        applicationId = "fr.gnab.kpa"
        // Android 17 is the only Android kpa runs on.
        minSdk = 37
        targetSdk = 37
        versionName = kpaVersion
        versionCode = kpaVersion.split(".").let { (major, minor, patch) ->
            major.toInt() * 10000 + minor.toInt() * 100 + patch.toInt()
        }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        buildConfig = true
        resValues = true
        compose = true
    }

    signingConfigs {
        create("dev") {
            storeFile = devKeystore
            storePassword = "kpa-dev"
            keyAlias = "kpa-dev"
            keyPassword = "kpa-dev"
        }
    }

    // Three builds (docs/android.md § 8). The release is signed in CI, with
    // kpa's release key, which the release workflow adds; built here it is
    // unsigned.
    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            resValue("string", "app_name", "kpa debug")
        }
        create("dev") {
            initWith(getByName("release"))
            applicationIdSuffix = ".dev"
            signingConfig = signingConfigs.getByName("dev")
            resValue("string", "app_name", "kpa dev")
            isDebuggable = false
        }
        release {
            resValue("string", "app_name", "kpa")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
    }
}

kotlin {
    jvmToolchain(17)
}

extensions.getByType<ApplicationAndroidComponentsExtension>().onVariants { variant ->
    val name = variant.name.replaceFirstChar { it.uppercase() }
    val build = tasks.register<BuildKpaLibrary>("buildKpaLibrary$name") {
        release.set(variant.buildType != "debug")
        abis.set(targetAbis)
        minSdk.set(variant.minSdk.apiLevel)
        repoRoot.set(repoDir)
        rustSources.from(
            File(repoDir, "crates"),
            File(repoDir, "Cargo.toml"),
            File(repoDir, "Cargo.lock"),
        )
    }
    variant.sources.jniLibs!!.addGeneratedSourceDirectory(build, BuildKpaLibrary::jniLibs)
    variant.sources.kotlin!!.addGeneratedSourceDirectory(build, BuildKpaLibrary::kotlinBindings)
}

dependencies {
    // Compose releases after this one need platform 37.1, and the SDK has 37.0.
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.material3:material3")
    // The UniFFI bindings load the library through JNA.
    implementation("net.java.dev.jna:jna:5.19.1@aar")

    androidTestImplementation(platform("androidx.compose:compose-bom:2026.09.00"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    // 3.7 is the first to run on API 37.
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
    // Drives the system's document picker.
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.3.0")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
