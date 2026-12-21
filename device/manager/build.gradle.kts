plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.adh.manager"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.adh.manager"
        minSdk = 26
        targetSdk = 34
        versionCode = 47
        versionName = "3.2.5"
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
        debug { isDebuggable = true }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            // Use explicit release keystore when provided (CI/managed release); otherwise preserve the
            // local signing identity so published users can upgrade in place without signature mismatch.
            signingConfig = if (hasExplicitReleaseKeystore) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions { jvmTarget = "17" }

    buildFeatures {
        compose = true
        buildConfig = true
    }
}

dependencies {
    implementation(project(":core"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.material)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)

    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons)
    debugImplementation(libs.compose.ui.tooling)
    testImplementation(libs.org.json)
    testImplementation(libs.junit)
}
