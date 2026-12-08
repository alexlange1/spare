// AGP 9 compiles Kotlin itself (built-in Kotlin): do not apply org.jetbrains.kotlin.android.
plugins {
    id("com.android.application") version "9.5.3" apply false
}
