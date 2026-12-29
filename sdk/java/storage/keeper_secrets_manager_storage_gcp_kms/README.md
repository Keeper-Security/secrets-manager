# GCP KMS Integration

Protect Secrets Manager connection details with GCP KMS

Keeper Secrets Manager integrates with GCP KMS in order to provide protection for Keeper Secrets Manager configuration files. With this integration, you can protect connection details on your machine while taking advantage of Keeper's zero-knowledge encryption of all your secret credentials.

# Features

* Encrypt and Decrypt your Keeper Secrets Manager configuration files with GCP KMS (Symmetric/Asymmetric Key) 
* Protect against unauthorized access to your Secrets Manager connections
* Requires only minor changes to code for immediate protection. Works with all Keeper Secrets Manager Java/Kotlin SDK functionality

# Prerequisites

* Supports the Java/Kotlin Secrets Manager SDK.
* Requires GCP package: google-cloud-kms.
* Key needs `Encrypt` and `Decrypt` permissions.

# Set Up Authentication
Before using Google Cloud APIs, you must authenticate your Java application. The easiest way to do this is by setting up a service account and downloading a service account key file (JSON). This service account should have the appropriate permissions to interact with the KMS API.

* Go to the Google Cloud Console. 
* Navigate to IAM & Admin → Service Accounts. 
* Create a new service account or select an existing one. 
* Assign the necessary permissions (e.g., Cloud KMS Admin, or Cloud KMS CryptoKey Encrypter/Decrypter). 
* Download the private key JSON file.

You can also set the GOOGLE_APPLICATION_CREDENTIALS environment variable to point to the path of the downloaded key file:

`export GOOGLE_APPLICATION_CREDENTIALS="/path/to/your-service-account-file.json"`

For more detail: https://cloud.google.com/kms/docs/iam

# Permissions
Make sure that the service account you're using has appropriate permissions. Typically, you'll need:

Cloud KMS CryptoKey Encrypter/Decrypter permission for encrypting and decrypting data.
Cloud KMS Key Viewer permission to fetch key details. You can assign these roles via IAM in the Google Cloud Console or using gcloud.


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
	
	implementation ("com.google.cloud:google-cloud-kms:2.62.0")
	implementation ("com.google.auth:google-auth-library-oauth2-http:1.33.1")
	    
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

<!-- gcp-kms -->

	 <dependency>
    	<groupId>com.google.cloud</groupId>
   		 <artifactId>google-cloud-kms</artifactId>
    	<version>2.62.0</version>
	 </dependency>
	 
	<!-- gcp auth -->
	<dependency>
	    <groupId>com.google.auth</groupId>
	    <artifactId>google-auth-library-oauth2-http</artifactId>
	    <version>1.33.1</version>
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
  
  
**Configure GCP Connection**

**Initializes GcpKeyValueStorage**

Configuration variables can be provided as 

    config_file_location provides keeper secret manager config file location - if missing read from env param KSM_CONFIG_FILE
    It can be export like "export KSM_CONFIG_FILE = <Config File location>"
     

GCPSessionConfig is needed to initialize GCPKeyValueStorage. To initialize GCPSessionConfig, You will need an GCP ProjectId, location, KeyRing, keyId and keyVersion to use the GCP KMS integration.
        
```
String projectId = "<GCP project id>";
String location = "<GCP cloud Location>";
String keyRing = "<Key Ring>>";
String keyId = "<Key ID>";  //Symmetric or Asymmetric
String keyVersion ="<Key Version>";
String credentialsPaths = "<credential.json path>";
GcpSessionConfig sessionConfig = new GcpSessionConfig(projectId, location, keyRing, keyId, keyVersion, credentialsPaths);
```
For more information on GCP Configuration see the GCP documentation: https://cloud.google.com/kms/docs/reference/libraries#client-libraries-install-java
 OR
For more information on GCP KMS parameter see the documentation: https://cloud.google.com/kms/docs/resource-hierarchy

**Add GCP KMS Storage to Your Code**

Now that the GCP connection has been configured, you need to tell the Secrets Manager SDK to utilize the KMS as storage.

To do this, use GcpKeyValueStorage as your Secrets Manager storage in the SecretsManager constructor.

The storage will require an GCP KeyId and KeyVersion, as well as the name of the Secrets Manager configuration file which will be encrypted by GCP KMS. Below is the sample Test class

```
import java.security.Security;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import static com.keepersecurity.secretsManager.core.SecretsManager.initializeStorage;
import com.keepersecurity.secretsmanager.gcp.GcpKeyValueStorage;
import com.keepersecurity.secretsmanager.gcp.GcpSessionConfig;
import com.keepersecurity.secretsManager.core.SecretsManagerOptions;

public class Test {
	public static void main(String args[]){
			
	    String oneTimeToken = "One_Time_Token";
	    String projectId = "projectId";
	    String location = "cloud_region";
	    String keyRing = "key_ring_name";
	    String keyId = "key_id";  //Symmetric or Asymmetric
	    String keyVersion = "key_version";
	    String configFileLocation = "client_config_test.json";
	    String credentialFileLocation = "path_of_gcp_cred_file.json";
	   // Used for change_key 
          String updatedKeyId = "updated_key_id"; 
	   Security.addProvider(new BouncyCastleFipsProvider());
		try{
				GcpSessionConfig sessionConfig = new GcpSessionConfig(projectId, location, keyRing, updatedKeyId, keyVersion, credentialFileLocation);
				GcpKeyValueStorage storage = new GcpKeyValueStorage(configFileLocation, sessionConfig);
				initializeStorage(storage, oneTimeToken);
				SecretsManagerOptions options = new SecretsManagerOptions(storage);	
				boolean isChanged = storage.changeKey(keyId);
				System.out.println("Key Changed: "+isChanged);
				
				String plaintext = storage.decryptConfig(false);
				System.out.println(plaintext);

				System.out.println("Saving the decrypt config into file");
				String plainText = storage.decryptConfig(true);
				
				//getSecrets(OPTIONS);
		}catch (Exception e) {
				  System.out.println(e.getMessage());
		}
	}
}
			
```

# Windows

On Windows, the owner-only file mode from the change log (KSM-1472) does not apply. A new config file gets the access list of its directory. A save replaces the config file with a new file, so an access list that was set on the config file itself is replaced by the access list of the directory. Limit access on the directory instead. For example, to allow only the account that runs your application, SYSTEM, and Administrators, run this once in an elevated PowerShell:

```powershell
$account = "DOMAIN\app-account"
New-Item -ItemType Directory -Path C:\keeper\config | Out-Null
icacls C:\keeper\config /inheritance:r /grant:r "${account}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

`*S-1-5-18` is SYSTEM and `*S-1-5-32-544` is Administrators. Then put the config file in that directory, for example `C:\keeper\config\client-config.json`.

# Change Log

## 1.1.0
- KSM-1506 - Fix the data key encryption for asymmetric (RSA) and raw symmetric KMS keys. Each save now uses a new random AES-256-GCM key and nonce. Config files written by 1.0.0 are still read and are re-encrypted in the new format when they are loaded. After that, version 1.0.0 can no longer read them. A 1.0.0 file that is not writable is read but not re-encrypted, and the storage logs a warning. Make the file writable for the first load, or create a new config with 1.1.0. Symmetric KMS keys are not affected.
- KSM-1506 - Stop printing the encrypted config to standard output.
- KSM-1462 - Stop logging raw KMS encrypt and decrypt responses at debug level.
- KSM-2035 - `toString()` returns the config file location only, not the config.
- KSM-1504 - A failure to encrypt or save the config now throws `IllegalStateException` instead of only being logged. This includes encrypting a plain JSON config when the storage is created. The service account therefore needs encrypt permission for symmetric and raw symmetric keys, and permission to read the public key for RSA keys, because RSA encryption runs locally. On a read-only file system, a plain JSON config now makes the constructor throw. An encrypted config still loads there, but a later save throws. For a Kubernetes Secret volume, see KSM-1549.
- KSM-1472 - On Linux and macOS, write the config file readable and writable by the owner only. The data goes to a temporary file in the same directory, which then replaces the config file. An existing file gets the new permissions at the next save, if the group and other users do not have write access to it. On Windows, see [Windows](#windows).
- KSM-1503 - If a save cannot complete, the config file does not change and the save throws. This can occur on a full disk, in a read-only directory, or when the config file is a mount point. On Windows, it can also occur when another program has the config file open. If the application saves the config in a container, mount a writable directory that contains the config file. Do not mount the config file itself. A config file that is not writable does not change, and the save throws. A read-only config must also be updated when the Keeper server key changes. The storage cannot save the new key ID, so the first `getSecrets` call in each new process throws until the config file contains it.
- KSM-1549 - The storage refuses a config file that is a symbolic link, also when the link target does not exist. It also refuses a config path that is not a regular file, for example a directory. On Linux and macOS, the user that runs the application, or root, must own the config file. The group and other users must not have write access to it. Version 1.0.0 created the file with the mode from the umask, for example `664`. Before you upgrade, run `chmod 600` on the file as the user that runs the application. Some file systems, such as a Windows drive in WSL, can show every file as writable by all users. Keep the config file on a different file system. A Kubernetes Secret or ConfigMap volume supplies each file as a symbolic link. To read the config from such a volume, mount the config file with `subPath`. Such a file is read-only, so it must contain an encrypted config. A save to it throws. For example, an application that runs as root in a container refuses a config file that a host user owns. Run `chown` on the file so that the user that runs the application owns it.
- KSM-1551 - An empty config file, or a config file with only the JSON value `null`, makes the storage throw. The storage does not change the file. Restore the file from a backup, or delete it to create a new configuration.
- KSM-1505 - Compare the config hashes by value when the storage saves the config.
- KSM-856 - Close the GCP credentials file after the storage reads it.
- Update the core dependency to 18.0.0, Jackson to 2.23.1, google-cloud-kms to 2.109.0 and google-auth-library-oauth2-http to 1.61.0. This also updates Guava to 33.8.0 and gRPC to 1.85.1. Core is now a compile-scope dependency, because `GcpKeyValueStorage` implements its `KeyValueStorage` interface.
- KSM-1272 - Update slf4j-api to 1.7.36 and JUnit to 5.14.5. Remove an unused Gradle version catalog, and the unused Mockito and Logback test dependencies.
- Build with Gradle 8.14.8 on Java 17. The library still supports Java 8 and later.

## 1.0.0
- Initial release.
