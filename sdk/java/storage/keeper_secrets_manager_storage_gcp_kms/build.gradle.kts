import org.gradle.api.publish.maven.MavenPublication
import org.gradle.kotlin.dsl.`maven-publish`

group = "com.keepersecurity.secrets-manager"

// During publishing, If version ends with '-SNAPSHOT' then it will be published to Maven snapshot repository
version = "1.1.0"

plugins {
    `java-library`
    `maven-publish`
    id("org.jreleaser") version "1.27.0"
    id("org.cyclonedx.bom") version "3.6.1"
}

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
    withJavadocJar()
    withSourcesJar()
}

tasks.withType<JavaCompile>().configureEach {
    javaCompiler.set(javaToolchains.compilerFor {
        languageVersion.set(JavaLanguageVersion.of(8))
    })
}


repositories {
    // Use Maven Central for resolving dependencies.
    mavenCentral()
}

dependencies {
    // Core Keeper Secrets Manager dependency
    // api: GcpKeyValueStorage implements core's KeyValueStorage, so consumers compile against core
    api("com.keepersecurity.secrets-manager:core:18.0.0")
    
    // Google Cloud KMS dependencies
    implementation("com.google.cloud:google-cloud-kms:2.109.0")
    implementation("com.google.auth:google-auth-library-oauth2-http:1.61.0")
    
    // JSON processing
    implementation("com.fasterxml.jackson.core:jackson-databind:2.23.1")
    implementation("com.fasterxml.jackson.core:jackson-core:2.23.1")
    
    // Logging - Only API for library consumers
    implementation("org.slf4j:slf4j-api:1.7.36") {
        exclude("org.slf4j:slf4j-log4j12")
    }

    // Test dependencies. Stay on JUnit 5: JUnit 6 needs Java 17, and the tests also run on Java 8.
    testImplementation("org.junit.jupiter:junit-jupiter:5.14.5")
    testImplementation("org.junit.jupiter:junit-jupiter-api:5.14.5")
    testImplementation("org.junit.jupiter:junit-jupiter-engine:5.14.5")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.14.5")
}

tasks.jar {
    manifest {
        attributes(
            "Implementation-Title" to "Keeper Secrets Manager GCP KMS Storage",
            "Implementation-Version" to archiveVersion
        )
    }
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = project.rootProject.name
            from(components["java"])
            
            pom {
                name.set("Keeper Secrets Manager GCP KMS Storage")
                description.set("GCP KMS storage provider for Keeper Secrets Manager. " +
                        "Provides secure storage of KSM configuration using Google Cloud Key Management Service. " +
                        "Supports symmetric, asymmetric, and raw symmetric encryption.")
                url.set("https://github.com/Keeper-Security/secrets-manager")
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
                developers {
                    developer {
                        id.set("MaksimUstinov")
                        name.set("Maksim Ustinov")
                        email.set("mustinov@keepersecurity.com")
                    }
                }
                scm {
                    connection.set("scm:git:git://github.com/Keeper-Security/secrets-manager.git")
                    url.set("https://github.com/Keeper-Security/secrets-manager")
                }
            }
        }
    }
    
    repositories {
        maven {
            name = "staging"
            url = uri(layout.buildDirectory.dir("staging-deploy"))
        }
    }
}

// Configure JReleaser for Central Portal publishing
configure<org.jreleaser.gradle.plugin.JReleaserExtension> {
    project {
        copyright = "Keeper Security Inc."
        description = "GCP KMS storage provider for Keeper Secrets Manager"
        authors = listOf("Keeper Security Inc.")
        license = "MIT"
        inceptionYear = "2024"
    }
    
    gitRootSearch = true
    
    signing {
        active = org.jreleaser.model.Active.ALWAYS
        armored = true
        mode = org.jreleaser.model.Signing.Mode.FILE
    }
    
    deploy {
        maven {
            mavenCentral {
                create("sonatype") {
                    active = org.jreleaser.model.Active.ALWAYS
                    url = "https://central.sonatype.com/api/v1/publisher"
                    stagingRepository(layout.buildDirectory.dir("staging-deploy").get().asFile.path)
                }
            }
        }
    }
    
    release {
        github {
            enabled = false
        }
    }
}

tasks.javadoc {
    if (JavaVersion.current().isJava9Compatible) {
        (options as StandardJavadocDocletOptions).addBooleanOption("html5", true)
    }
}

val testJavaVersion = providers.gradleProperty("testJavaVersion")
    .map { JavaLanguageVersion.of(it.toInt()) }
    .orElse(JavaLanguageVersion.of(8))

tasks.named<Test>("test") {
    // Use JUnit Platform for unit tests.
    useJUnitPlatform()
    javaLauncher.set(javaToolchains.launcherFor {
        languageVersion.set(testJavaVersion)
    })
    // Show skipped and failed tests in the build log, so a skip is visible in CI.
    testLogging {
        events("skipped", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

tasks.named<org.cyclonedx.gradle.CyclonedxDirectTask>("cyclonedxDirectBom") {
    includeConfigs.set(listOf("runtimeClasspath"))
    includeBuildEnvironment.set(false)
    failOnUnresolvedDependencies.set(true)
    componentName.set("keeper-secrets-manager-storage-gcp-kms")
}

tasks.named<org.cyclonedx.gradle.CyclonedxAggregateTask>("cyclonedxBom") {
    componentName.set("keeper-secrets-manager-storage-gcp-kms")
}
