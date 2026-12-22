import java.security.KeyStore
import java.security.MessageDigest
import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}


// The upgrade alias only applies to the original app. The separate parallel
// ID has an independent update history under each certificate.
val smartvpnParallel = providers.gradleProperty("smartvpnParallel").map { it.toBooleanStrict() }.getOrElse(false)
val smartvpnDev50Upgrade = providers.gradleProperty("smartvpnDev50Upgrade").map { it.toBooleanStrict() }.getOrElse(false)
val smartvpnSigningProfile = providers.gradleProperty("smartvpnSigningProfile").orElse("dev50").get()
require(!smartvpnDev50Upgrade || (!smartvpnParallel && smartvpnSigningProfile == "dev50")) {
    "The dev.50 upgrade must use the original application ID and certificate."
}
val smartvpnSigner = Properties().apply {
    file("release-signers.properties").reader(Charsets.UTF_8).use { load(it) }
}.getProperty(smartvpnSigningProfile)
    ?.takeIf { it.matches(Regex("[a-f0-9]{64}")) }
    ?: error("Unknown or invalid SmartVPN signing profile: $smartvpnSigningProfile")
val localSigning = Properties().apply {
    val path = rootProject.file("key.properties")
    if (path.isFile) path.reader(Charsets.UTF_8).use { load(it) }
}
val smartvpnSigningStore = providers.environmentVariable("SMARTVPN_SIGNING_STORE").orNull
    ?.takeIf { it.isNotBlank() }?.let { file(it) }
    ?: localSigning.getProperty("$smartvpnSigningProfile.storeFile")?.takeIf { it.isNotBlank() }
        ?.let { rootProject.file(it) }

// The Go rollback package supplies an explicit false value.
val smartvpnRustCoreEnabled = providers.gradleProperty("smartvpnRustCoreEnabled")
    .map { value ->
        require(value == "true" || value == "false") {
            "smartvpnRustCoreEnabled must be true or false"
        }
        value.toBoolean()
    }.orElse(true)

android {
    providers.gradleProperty("smartvpnNativeDir").orNull?.let {
        sourceSets.getByName("main").jniLibs.setSrcDirs(listOf(it))
    }
    buildFeatures { buildConfig = true }
    namespace = "com.smartvpn.client"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = "27.2.12479018"

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = if (smartvpnParallel) "com.smartvpn.client.parallel" else "com.smartvpn.client"
        manifestPlaceholders["appLabel"] = if (smartvpnParallel) "SmartVPN 并行版" else "SmartVPN"
        buildConfigField("boolean", "SMARTVPN_RUST_CORE_ENABLED", smartvpnRustCoreEnabled.get().toString())
        // The kernel is built against API 26 (see the arm64 build of
        // libsmartvpn.so), and 26 is also where the notification channel and
        // foreground service rules this app relies on begin.
        minSdk = 26
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName

        ndk {
            val abis = providers.gradleProperty("smartvpnAndroidAbi").orElse("arm64-v8a").get().split(",")
            require(abis.all { it in setOf("arm64-v8a", "x86_64") }) { "Unsupported SmartVPN ABIs: $abis" }
            abiFilters.clear()
            abiFilters.addAll(abis)
        }
    }

    packaging {
        jniLibs {
            // The kernel is compressed in the package and unpacked when the app
            // is installed. It is loaded as a library rather than executed, so
            // it does not have to be mapped straight out of the APK, and the
            // download is less than half the size because of it.
            useLegacyPackaging = true
        }
    }

    if (smartvpnSigningStore != null) {
        // The supplied Android Studio debug keystore uses the standard AGP
        // credentials. Keep all explicit overrides in the process environment.
        val defaults = signingConfigs.getByName("debug")
        signingConfigs.create("distribution") {
            storeFile = smartvpnSigningStore
            storePassword = providers.environmentVariable("SMARTVPN_STORE_PASSWORD").orNull ?: defaults.storePassword
            keyAlias = providers.environmentVariable("SMARTVPN_KEY_ALIAS").orNull ?: defaults.keyAlias
            keyPassword = providers.environmentVariable("SMARTVPN_KEY_PASSWORD").orNull ?: defaults.keyPassword
        }
    }
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName(if (smartvpnSigningStore == null) "debug" else "distribution")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
}


val verifySmartVpnSigner = tasks.register("verifySmartVpnSigner") {
    val profile = android.buildTypes.getByName("release").signingConfig!!
    val source = profile.storeFile
    val alias = profile.keyAlias
    val secret = profile.storePassword
    val expected = smartvpnSigner
    val identity = smartvpnSigningProfile
    doLast {
        val file = requireNotNull(source) { "Missing SmartVPN signing store" }
        require(file.isFile) { "Previous signing store unavailable. Restore it before publishing." }
        val password = requireNotNull(secret).toCharArray()
        try {
            val keys = KeyStore.getInstance(file, password)
            require(keys.isKeyEntry(alias)) { "Missing signing key" }
            val actual = MessageDigest.getInstance("SHA-256")
                .digest(keys.getCertificate(alias).encoded).joinToString("") { "%02x".format(it) }
            require(actual == expected) { "Signing certificate mismatch for $identity. Refusing an incompatible update." }
        } finally {
            password.fill('\u0000')
        }
    }
}
tasks.matching { it.name == "preReleaseBuild" || it.name == "packageRelease" }
    .configureEach { dependsOn(verifySmartVpnSigner) }

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}
