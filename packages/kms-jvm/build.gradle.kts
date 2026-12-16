plugins {
    java
    kotlin("jvm") version "2.4.21"
}

group = "io.krustykms"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation(kotlin("stdlib"))
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    // Parse the same public JSON fixtures as the other bindings using Gradle's Groovy.
    testImplementation(localGroovy())
}

tasks.test {
    useJUnitPlatform()
    providers.environmentVariable("KMS_JNI_DIR").orNull?.let { dir ->
        systemProperty("java.library.path", dir)
        jvmArgs("-Xcheck:jni")
        testLogging.showStandardStreams = true
    }
}
