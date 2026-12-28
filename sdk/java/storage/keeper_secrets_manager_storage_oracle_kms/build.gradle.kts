import org.gradle.api.publish.maven.MavenPublication
import org.gradle.kotlin.dsl.`maven-publish`

group = "com.keepersecurity.secrets-manager"

// During publishing, If version ends with '-SNAPSHOT' then it will be published to Maven snapshot repository
version = "1.0.0"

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
    mavenCentral()
}

dependencies {
    // Core Keeper Secrets Manager dependency
    // api: OracleKeyValueStorage implements core's KeyValueStorage, so consumers compile against core
    api("com.keepersecurity.secrets-manager:core:18.0.0")

    // Oracle KMS dependencies
    implementation("com.oracle.oci.sdk:oci-java-sdk-keymanagement:3.60.0")
    implementation("com.oracle.oci.sdk:oci-java-sdk-common-httpclient-jersey:3.60.0")
    implementation("com.oracle.oci.sdk:oci-java-sdk-common:3.60.0")

    // JSON processing
    implementation("com.google.code.gson:gson:2.12.1")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.23.1")
    implementation("com.fasterxml.jackson.core:jackson-core:2.23.1")

    // Logging - Only API for library consumers
    implementation("org.slf4j:slf4j-api:1.7.32") {
        exclude("org.slf4j:slf4j-log4j12")
    }

    // BouncyCastle for cryptography
    implementation("org.bouncycastle:bc-fips:2.1.3")

    // Test dependencies
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.junit.jupiter:junit-jupiter-api:5.10.2")
    testImplementation("org.junit.jupiter:junit-jupiter-engine:5.10.2")
    testImplementation("org.mockito:mockito-core:5.8.0")
    testImplementation("org.mockito:mockito-junit-jupiter:5.8.0")

    // Logging implementation for tests only
    testImplementation("ch.qos.logback:logback-classic:1.2.6")
    testImplementation("ch.qos.logback:logback-core:1.2.6")
}

tasks.jar {
    manifest {
        attributes(
            "Implementation-Title" to "Keeper Secrets Manager Oracle KMS Storage",
            "Implementation-Version" to archiveVersion,
            "Implementation-Vendor" to "Keeper Security Inc.",
            "Bundle-License" to "MIT",
            "Bundle-Vendor" to "Keeper Security Inc."
        )
    }
}

tasks.register<Copy>("copyDependencies") {
    dependsOn(tasks.jar)
    from(configurations.runtimeClasspath)
    from(tasks.jar)
    into(layout.buildDirectory.dir("sbom-deps"))
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = project.rootProject.name
            from(components["java"])

            pom {
                name.set("Keeper Secrets Manager Oracle KMS Storage")
                description.set("Oracle Key Vault storage provider for Keeper Secrets Manager. " +
                        "Provides secure storage of KSM configuration using Oracle Key Vault.")
                url.set("https://github.com/Keeper-Security/secrets-manager")
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
                developers {
                    developer {
                        id.set("KeeperSecurity")
                        name.set("Keeper Security Inc.")
                        email.set("info@keepersecurity.com")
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
        description = "Oracle Key Vault storage provider for Keeper Secrets Manager"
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
    useJUnitPlatform()
    javaLauncher.set(javaToolchains.launcherFor {
        languageVersion.set(testJavaVersion)
    })
}

tasks.named<org.cyclonedx.gradle.CyclonedxDirectTask>("cyclonedxDirectBom") {
    includeConfigs.set(listOf("runtimeClasspath"))
    includeBuildEnvironment.set(false)
    failOnUnresolvedDependencies.set(true)
    componentName.set("keeper-secrets-manager-storage-oracle-kms")
}

tasks.named<org.cyclonedx.gradle.CyclonedxAggregateTask>("cyclonedxBom") {
    componentName.set("keeper-secrets-manager-storage-oracle-kms")
}
