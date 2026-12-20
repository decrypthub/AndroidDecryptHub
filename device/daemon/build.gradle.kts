plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.adh.daemon"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.adh.daemon"
        minSdk = 26
        targetSdk = 34
        versionCode = 44
        versionName = "3.2.2"
        buildConfigField(
            "String",
            "MANAGER_CERT_SHA256",
            "\"${providers.gradleProperty("adhManagerCertSha256").orElse("").get()}\"",
        )
        buildConfigField("String", "ROOT_WATCH_SHA256", "\"${providers.gradleProperty("adhRootWatchSha256").orElse("").get()}\"")
    }

    val releaseKeystorePath = providers.gradleProperty("adhKeystoreFile")
        .orElse(providers.environmentVariable("ADH_KEYSTORE_FILE"))
        .orNull?.trim().orEmpty()
    val hasExplicitReleaseKeystore = releaseKeystorePath.isNotEmpty()

    signingConfigs {
        if (hasExplicitReleaseKeystore) {
            create("release") {
                storeFile = file(releaseKeystorePath)
                storePassword = providers.gradleProperty("adhKeystorePassword")
                    .orElse(providers.environmentVariable("ADH_KEYSTORE_PASSWORD"))
                    .orNull ?: error("ADH_KEYSTORE_PASSWORD is required when ADH_KEYSTORE_FILE is set")
                keyAlias = providers.gradleProperty("adhKeyAlias")
                    .orElse(providers.environmentVariable("ADH_KEY_ALIAS"))
                    .orNull ?: error("ADH_KEY_ALIAS is required when ADH_KEYSTORE_FILE is set")
                keyPassword = providers.gradleProperty("adhKeyPassword")
                    .orElse(providers.environmentVariable("ADH_KEY_PASSWORD"))
                    .orNull ?: error("ADH_KEY_PASSWORD is required when ADH_KEYSTORE_FILE is set")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (hasExplicitReleaseKeystore) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    buildFeatures {
        buildConfig = true
    }
    if(providers.gradleProperty("adhP5Sandbox").orNull=="true") sourceSets["debug"].java.srcDir("src/p5Fixture/java")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(project(":core"))
    testImplementation(libs.junit)
    testImplementation(libs.org.json)
}

// Explicit host-only interoperability fixture. No APK install, app_process or device command.
tasks.register("writeDeviceRpcFixtureClasspath") {
    val unitTest = tasks.named<Test>("testDebugUnitTest").get()
    val runtimeClasspath = unitTest.classpath + unitTest.testClassesDirs
    dependsOn(runtimeClasspath)
    doLast {
        val files = runtimeClasspath.files.map { it.absolutePath }
        val output = layout.buildDirectory.file("device-rpc-fixture-classpath.json").get().asFile
        output.parentFile.mkdirs()
        output.writeText(files.joinToString(",", "[", "]") { "\"" + it.replace("\\", "\\\\").replace("\"", "\\\"") + "\"" })
    }
}
