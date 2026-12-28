# AWS KMS Integration

Protect Secrets Manager connection details with AWS KMS

Keeper Secrets Manager integrates with AWS KMS in order to provide protection for Keeper Secrets Manager configuration files. With this integration, you can protect connection details on your machine while taking advantage of Keeper's zero-knowledge encryption of all your secret credentials.

# Features

* Encrypt and Decrypt your Keeper Secrets Manager configuration files with AWS KMS (Symmetric/Asymmetric Key) 
* Protect against unauthorized access to your Secrets Manager connections
* Requires only minor changes to code for immediate protection. Works with all Keeper Secrets Manager Java/Kotlin SDK functionality

# Prerequisites

* Supports the Java/Kotlin Secrets Manager SDK.
* Requires Aws packages: awssdk-auth and aaswdsdk-kms.
* Key needs `Encrypt` and `Decrypt` permissions.

# Download and Installation
**Install With Gradle or Maven**
 <details>
  <summary>Gradle</summary>
  
  ```
  repositories {
    mavenCentral()
}

dependencies {
    implementation("com.keepersecurity.secrets-manager:core:17.0.0")
	implementation ("software.amazon.awssdk:kms:2.20.28")
    implementation ("software.amazon.awssdk:auth:2.20.28")
	implementation("com.fasterxml.jackson.core:jackson-databind:2.18.2")
	implementation("com.fasterxml.jackson.core:jackson-core:2.18.2")
	implementation("com.google.code.gson:gson:2.12.1")
    implementation("org.slf4j:slf4j-api:1.7.32"){
        exclude("org.slf4j:slf4j-log4j12")
    }
	implementation("ch.qos.logback:logback-classic:1.2.6")
	implementation("ch.qos.logback:logback-core:1.2.6")
	implementation("org.bouncycastle:bc-fips:1.0.2.4")
}
```

  </details> 
  <details> <summary>Maven</summary>

 ```
 
 <!-- KMS-core -->
 <dependency>
  <groupId>com.keepersecurity.secrets-manager</groupId>
  <artifactId>core</artifactId>
  <version>[17.0.0,)</version>
</dependency>

<!-- aws-kms -->
		<dependency>
			<groupId>software.amazon.awssdk</groupId>
			<artifactId>kms</artifactId>
			<version>2.20.28</version>
		</dependency>
			
		<!-- aws-auth -->
		<dependency>
			<groupId>software.amazon.awssdk</groupId>
			<artifactId>auth</artifactId>
			<version>2.20.28</version>
		</dependency>
		
		<!--gson -->
		<dependency>
		    <groupId>com.google.code.gson</groupId>
		    <artifactId>gson</artifactId>
		    <version>2.12.1</version>
		</dependency>

		<!--jackson-core -->
		<dependency>
			<groupId>com.fasterxml.jackson.core</groupId>
			<artifactId>jackson-core</artifactId>
			<version>2.18.2</version>
		</dependency>
		
		<!--jackson-databind -->
		<dependency>
			<groupId>com.fasterxml.jackson.core</groupId>
			<artifactId>jackson-core</artifactId>
			<version>2.18.2</version>
		</dependency>
		
		<!-- slf4j-api -->
		<dependency>
			<groupId>org.slf4j</groupId>
			<artifactId>slf4j-api</artifactId>
			<version>1.7.32</version>
			<scope>runtime</scope>
		</dependency>

		<!-- logback-classic -->
		<dependency>
			<groupId>ch.qos.logback</groupId>
			<artifactId>logback-classic</artifactId>
			<version>1.2.6</version>
			<scope>compile</scope>
		</dependency>

		<!-- logback-core -->
		<dependency>
			<groupId>ch.qos.logback</groupId>
			<artifactId>logback-core</artifactId>
			<version>1.2.6</version>
			<scope>compile</scope>
		</dependency>
		
		<!-- bc-fips -->
		<dependency>
    		<groupId>org.bouncycastle</groupId>
    		<artifactId>bc-fips</artifactId>
    		<version>1.0.2.4</version>
		</dependency>
		

```
   </details> 
  
  
# Configure AWS Connection

**Initializes AwsKeyValueStorage**

Configuration variables can be provided as 

    key_id URI of the master key - if missing read from env AWS_KMS_KEY_ID
    The keyId must be exported like "export AWS_KMS_KEY_ID = <Key Id>"
    The master key needs encrypt, decrypt privileges ```
    
     config_file_location provides keeper secret manager config file location - if missing read from env param KSM_CONFIG_FILE
     It can be export like "export KSM_CONFIG_FILE = <Config File location>"
    
 Ensure that you have valid AWS credentials. You can configure AWS credentials in the following ways:
 
  1 : If you would like to specify the connection details, the two configuration files located at `~/.aws/config` and `~/.aws/credentials` can be manually edited.

See the AWS documentation for more information on setting up an AWS session: https://docs.aws.amazon.com/cli/latest/reference/configure/

  2 : Alternatively, configuration variables can be provided explicitly as an access key using the AwsSessionConfig data class and providing `awsAccessKeyId`,  `awsSecretAccessKey` and `region` variables.

You will need to generate access key ID and secret access key. For more information on Permissions see the AWS documentation: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
                

```
   import com.keepersecurity.secretmanager.aws.kms.AwsKeyValueStorage;
   import com.keepersecurity.secretmanager.aws.kms.AwsSessionConfig;
    
     String awsAccessKeyId = "<AWS Access Id>";
	 String awsSecretAccessKey = "<AWS Access Secret Key>";
	 
    AwsSessionConfig sessionConfig = new AwsSessionConfig(awsAccessKeyId, awsSecretAccessKey);
```

# Add AWS KMS Storage to Your Code

Now that the AWS connection has been configured, you need to tell the Secrets Manager SDK to utilize the KMS as storage.

To do this, use AwsKeyValueStorage as your Secrets Manager storage in the SecretsManager constructor.

The storage will require an AWS Key ID, as well as the name of the Secrets Manager configuration file which will be encrypted by AWS KMS. Below is the sample Test class

```
import com.keepersecurity.secretmanager.aws.kms.AwsKeyValueStorage;
import com.keepersecurity.secretmanager.aws.kms.AwsSessionConfig;
import com.keepersecurity.secretsManager.core.KeeperSecrets;
import com.keepersecurity.secretsManager.core.SecretsManager;
import com.keepersecurity.secretsManager.core.SecretsManagerOptions;
import static com.keepersecurity.secretsManager.core.SecretsManager.initializeStorage;
import software.amazon.awssdk.regions.Region;

public class AWSTest {
    public static void main(String args[]) {
		// arn:<partition>:kms:<region>:<account-id>:key/<key_id>
        String keyId = "key_id";
        String awsAccessKeyId = "client_id";
        String awsSecretAccessKey = "client_secret";
        String oneTimeToken = "one_time_token";
        Region region = Region.cloud_region;
        String updateKeyId = "key_id";
        String profile = null; // OR "DEFAULT"; // set profile (ex. DEFUALT/UAT/PROD) if ~/.aws/config is set
        String configFileLocation = "client_config_test.json";
        try {
            AwsSessionConfig sessionConfig = new AwsSessionConfig(awsAccessKeyId, awsSecretAccessKey);
            AwsKeyValueStorage awskvstorage = new AwsKeyValueStorage(keyId, configFileLocation, profile, sessionConfig, region);
            initializeStorage(awskvstorage, oneTimeToken);
            SecretsManagerOptions options = new SecretsManagerOptions(awskvstorage);
            KeeperSecrets secrets = SecretsManager.getSecrets(options);
            System.out.println(secrets.getRecords());
            boolean isChanged = awskvstorage.changeKey(updateKeyId);
            System.out.println("Key changed: " + isChanged);
            String decryptConfig = awskvstorage.decryptConfig(true);
            System.out.println("Decrypt config: " + decryptConfig);
            // getSecrets(OPTIONS);
        } catch (Exception e) {
            System.out.println(e.getMessage());
        }
    }
}	
```

# Change Log

## 1.0.0
- KSM-2123 - For asymmetric KMS keys, each save encrypts the config with a new random AES-256-GCM key and nonce. Only that data key is encrypted with the KMS key. Symmetric KMS keys encrypt the config with KMS directly.
- KSM-2123 - Configuration and KMS responses are not logged, and `toString()` returns the config file location only.
- KSM-2123 - A failure to encrypt or save the config throws `IllegalStateException`.
- KSM-2123 - On Linux and macOS, the config file is readable and writable by the owner only. It is written to a temporary file that replaces it, or in place when the config file is a mount point or its directory is read-only. A symbolic link is followed. On Windows, the file keeps the permissions of its directory.
- Requires core 18.0.0. Uses AWS SDK 2.61.7 and Jackson 2.23.1. Built with Gradle 8.14.8 on Java 17. Supports Java 8 and later.
