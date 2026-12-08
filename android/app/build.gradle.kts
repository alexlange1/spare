plugins {
    id("com.android.application")
}

android {
    namespace = "network.spare.agent"
    compileSdk = 36

    defaultConfig {
        applicationId = "network.spare.agent"
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
    }
}

dependencies {
    // Unit tests only; the APK itself has no dependencies.
    testImplementation("junit:junit:4.13.2")
}

// The repository's shared golden vectors (tests/protocol/golden_vectors.json) pin the Kotlin preimages and
// canonical JSON to the Python reference; SharedGoldenVectorsTest reads them from this path.
val sharedGoldenVectors: File = rootDir.resolve("../tests/protocol/golden_vectors.json").normalize()

tasks.withType<Test>().configureEach {
    systemProperty("spare.sharedGoldenVectors", sharedGoldenVectors.absolutePath)
    inputs.file(sharedGoldenVectors).withPropertyName("sharedGoldenVectors").withPathSensitivity(PathSensitivity.NONE)
}
