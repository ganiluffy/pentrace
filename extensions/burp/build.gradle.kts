plugins {
    java
}

repositories {
    mavenCentral()
}

dependencies {
    // Burp supplies the API at runtime; it is only needed to compile.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.7")
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

tasks.jar {
    archiveFileName = "pentrace-burp.jar"
}
