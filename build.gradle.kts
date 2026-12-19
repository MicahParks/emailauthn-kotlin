import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.5.0"
    `java-library`
    `maven-publish`
    signing
}

group = "com.emailauthn"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    api("com.connectrpc:connect-kotlin:0.10.0")
    api("com.google.protobuf:protobuf-java:4.37.0")
    api("com.google.protobuf:protobuf-kotlin:4.37.0")
    api("com.google.api.grpc:proto-google-common-protos:2.84.0")
    api("com.squareup.okhttp3:okhttp:5.5.1")
    implementation("com.connectrpc:connect-kotlin-okhttp:0.10.0")
    implementation("com.connectrpc:connect-kotlin-google-java-ext:0.10.0")
    implementation("com.google.protobuf:protobuf-java-util:4.37.0")
    implementation("org.bitbucket.b_c:jose4j:0.9.7")

    testImplementation(kotlin("test"))
    testImplementation("com.squareup.okhttp3:mockwebserver3:5.5.1")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testRuntimeOnly("org.slf4j:slf4j-nop:2.0.20")
}

sourceSets {
    main {
        java.srcDir("src/gen/java")
        kotlin.srcDir("src/gen/kotlin")
    }
}

java {
    withJavadocJar()
    withSourcesJar()
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_11
        freeCompilerArgs.add("-Xjdk-release=11")
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 11
}

tasks.withType<Jar>().configureEach {
    metaInf.from("LICENSE")
}

tasks.javadoc {
    (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:none", true)
}

tasks.test {
    useJUnitPlatform()
    val live = System.getenv("EMAILAUTHN_API_KEY") != null
    outputs.upToDateWhen { !live }
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = live
    }
}

val bundleDirectory = layout.buildDirectory.dir("bundle")

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            pom {
                name = "EmailAuthn"
                description =
                    "Kotlin and Java SDK for EmailAuthn: email codes and links, passwords, passkeys, social sign-in, " +
                    "authenticator apps, users, sessions, and groups."
                url = "https://emailauthn.com"
                licenses {
                    license {
                        name = "Apache-2.0"
                        url = "https://www.apache.org/licenses/LICENSE-2.0"
                    }
                }
                developers {
                    developer {
                        name = "Hypoxia, LLC"
                        organization = "Hypoxia, LLC"
                        organizationUrl = "https://emailauthn.com"
                    }
                }
                scm {
                    connection = "scm:git:https://github.com/MicahParks/emailauthn-kotlin.git"
                    developerConnection = "scm:git:ssh://git@github.com/MicahParks/emailauthn-kotlin.git"
                    url = "https://github.com/MicahParks/emailauthn-kotlin"
                }
                issueManagement {
                    system = "GitHub"
                    url = "https://github.com/MicahParks/emailauthn-kotlin/issues"
                }
            }
        }
    }
    repositories {
        maven {
            name = "bundle"
            url = uri(bundleDirectory)
        }
    }
}

System.getenv("MAVEN_SIGNING_KEY_FILE")?.let { keyFile ->
    signing {
        useInMemoryPgpKeys(file(keyFile).readText(), System.getenv("MAVEN_SIGNING_KEY_PASSPHRASE"))
        sign(publishing.publications["maven"])
    }
}

val clearBundle by tasks.registering(Delete::class) {
    delete(bundleDirectory)
}

tasks.withType<PublishToMavenRepository>().configureEach {
    dependsOn(clearBundle)
}

tasks.register<Zip>("centralBundle") {
    dependsOn("publishMavenPublicationToBundleRepository")
    from(bundleDirectory)
    exclude("**/maven-metadata.xml*")
    archiveFileName = "central-bundle.zip"
    destinationDirectory = layout.buildDirectory
}
