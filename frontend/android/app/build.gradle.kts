import java.security.KeyStore
import java.security.MessageDigest

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}


// Version 0.5.4-dev.51 established the current test distribution identity.
// Never let Gradle silently substitute a newly generated local certificate.
val smartvpnParallel = providers.gradleProperty("smartvpnParallel").map { it.toBooleanStrict() }.getOrElse(false)
val smartvpnDev50Upgrade = providers.gradleProperty("smartvpnDev50Upgrade").map { it.toBooleanStrict() }.getOrElse(false)
require(!(smartvpnDev50Upgrade && smartvpnParallel)) { "The dev.50 upgrade must use the original application ID." }
val smartvpnSigningStore = providers.environmentVariable("SMARTVPN_SIGNING_STORE").orNull
val smartvpnSigner = "d9786fcc67494c7e958726da3c18930ec1fa34c45b35e3b2701b284482cdb6d4"
val smartvpnDev50Signer = "6b1f5a9eb54a297b5f0074969696b4d4ead62e41e63ca61b5217b873e60ed061"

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
        signingConfigs.create("distribution") {
            storeFile = file(smartvpnSigningStore)
            storePassword = providers.environmentVariable("SMARTVPN_STORE_PASSWORD").get()
            keyAlias = providers.environmentVariable("SMARTVPN_KEY_ALIAS").get()
            keyPassword = providers.environmentVariable("SMARTVPN_KEY_PASSWORD").get()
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
    val expected = if (smartvpnDev50Upgrade) smartvpnDev50Signer else smartvpnSigner
    val source = profile.storeFile
    val alias = profile.keyAlias
    val secret = profile.storePassword
    doLast {
        val file = requireNotNull(source) { "Missing SmartVPN signing store" }
        require(file.isFile) { "Previous signing store unavailable. Restore it before publishing." }
        val password = requireNotNull(secret).toCharArray()
        try {
            val keys = KeyStore.getInstance(file, password)
            require(keys.isKeyEntry(alias)) { "Missing signing key" }
            val actual = MessageDigest.getInstance("SHA-256")
                .digest(keys.getCertificate(alias).encoded).joinToString("") { "%02x".format(it) }
            require(actual == expected) { "Signing certificate mismatch. Refusing an incompatible update." }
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
