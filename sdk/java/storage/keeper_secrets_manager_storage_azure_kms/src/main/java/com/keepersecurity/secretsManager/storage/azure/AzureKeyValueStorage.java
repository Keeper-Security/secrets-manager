package com.keepersecurity.secretsManager.storage.azure;

/*
*  _  __
* | |/ /___ ___ _ __  ___ _ _ (R)
* | ' </ -_) -_) '_ \/ -_) '_|
* |_|\_\___\___| .__/\___|_|
*              |_|
*
* Keeper Secrets Manager
* Copyright 2025 Keeper Security Inc.
* Contact: sm@keepersecurity.com
*/

import com.azure.core.credential.TokenCredential;
import com.azure.identity.ClientSecretCredentialBuilder;
import com.azure.security.keyvault.keys.KeyClient;
import com.azure.security.keyvault.keys.cryptography.CryptographyClient;
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder;
import com.azure.security.keyvault.keys.cryptography.models.KeyWrapAlgorithm;
import com.azure.security.keyvault.keys.cryptography.models.UnwrapResult;
import com.keepersecurity.secretsManager.core.KeyValueStorage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;

/**
 * The {@code AzureKeyValueStorage} class provides an implementation of the
 * {@code KeyValueStorage} interface that provides methods for storing and
 * retrieving key-value pairs using the Azure Key Vault (AKV).
 */
public class AzureKeyValueStorage implements KeyValueStorage {

	final static Logger logger = LoggerFactory.getLogger(AzureKeyValueStorage.class);

	private String defaultConfigFileLocation = "client-config.json";
	/**
	 * The {@code KeyClient} instance used to interact with the Azure Key Vault.
	 */
	public KeyClient keyClient;
	/**
	 * The KeyId of the master key used for encryption and decryption.
	 */
	public String keyId;
	private CryptographyClient cryptoClient;
	private KeyWrapper keyWrapper;
	private static final SecureRandom RANDOM = new SecureRandom();
	private TokenCredential tokencredential;
	private String lastSavedConfigHash, updateConfigHash;
	private String configFileLocation;
	Map<String, Object> configMap;

	/**
	 * Constructor for {@code AzureKeyValueStorage} class.
	 * 
	 * @param keyId              URI of the master key - if missing read from env
	 *                           KSM_AZ_KEY_ID, keyId URI may also include version
	 *                           in case key has auto rotate enabled
	 *                           The master key needs WrapKey, UnwrapKey privileges
	 * @param configFileLocation provides custom config file location - if missing
	 *                           read from env KSM_CONFIG_FILE
	 * @param azSessionConfig    optional az session config - if missing use default
	 *                           env variables
	 * @throws Exception Throws Exception, when the AzureKeyValueStorage cannot be
	 *                   created
	 *                   For more details
	 *                   https://learn.microsoft.com/en-us/dotnet/api/azure.identity.environmentcredential
	 */
	public AzureKeyValueStorage(String keyId, String configFileLocation, AzureSessionConfig azSessionConfig)
			throws Exception {
		this.configFileLocation = configFileLocation != null ? configFileLocation
				: System.getenv(Constants.KSM_CONFIG_FILE) != null ? System.getenv(Constants.KSM_CONFIG_FILE)
						: this.defaultConfigFileLocation;
		this.keyId = keyId != null ? keyId : System.getenv(Constants.KSM_AZ_KEY_ID);
		this.configMap = new HashMap<>();
		tokencredential = getSecretCredential(azSessionConfig);
		cryptoClient = getCryptoClient(this.keyId);
		keyWrapper = keyWrapperFor(cryptoClient);
		logger.info("Azure Crypto Client initiated.");
		loadConfig();
	}

	/**
	 * Constructor for tests: uses the given key wrapper instead of Azure Key Vault.
	 */
	AzureKeyValueStorage(String configFileLocation, KeyWrapper keyWrapper) throws Exception {
		this.configFileLocation = configFileLocation;
		this.configMap = new HashMap<>();
		this.keyWrapper = keyWrapper;
		loadConfig();
	}

	/**
	 * Wraps and unwraps the data key with the master key.
	 */
	interface KeyWrapper {
		byte[] wrapKey(byte[] key);

		byte[] unwrapKey(byte[] wrappedKey);
	}

	private static KeyWrapper keyWrapperFor(final CryptographyClient client) {
		return new KeyWrapper() {
			@Override
			public byte[] wrapKey(byte[] key) {
				return client.wrapKey(KeyWrapAlgorithm.RSA_OAEP_256, key).getEncryptedKey();
			}

			@Override
			public byte[] unwrapKey(byte[] wrappedKey) {
				UnwrapResult result = client.unwrapKey(KeyWrapAlgorithm.RSA_OAEP_256, wrappedKey);
				return result.getKey();
			}
		};
	}

	private CryptographyClient getCryptoClient(String keyId) {
		return new CryptographyClientBuilder().credential(tokencredential).keyIdentifier(keyId).buildClient();
	}

	/**
	 * Create and return a new instance of {@code AzureKeyValueStorage}
	 * 
	 * @param keyId              URI of the master key - if missing read from env
	 *                           KSM_AZ_KEY_ID, keyId URI may also include version
	 *                           in case key has auto rotate enabled
	 * @param configFileLocation provides custom config file location - if missing
	 *                           read from env KSM_CONFIG_FILE
	 * @param azSessionConfig    optional az session config - if missing use default
	 *                           env variables
	 * @return A new instance of {@code AzureKeyValueStorage}
	 * @throws Exception Throws Exception, when the AzureKeyValueStorage cannot be
	 *                   created
	 */
	public static AzureKeyValueStorage getInternalStorage(String keyId, String configFileLocation,
			AzureSessionConfig azSessionConfig) throws Exception {
		AzureKeyValueStorage storage = new AzureKeyValueStorage(keyId, configFileLocation, azSessionConfig);
		return storage;
	}

	/**
	 * Creates and returns a {@link TokenCredential} instance using the provided
	 * Azure session configuration.
	 *
	 * @param azSessionConfig The Azure session configuration containing the client
	 *                        ID, client secret,
	 *                        and tenant ID required to authenticate with Azure.
	 * @return A {@link TokenCredential} instance that can be used to authenticate
	 *         with Azure services.
	 */
	private static TokenCredential getSecretCredential(AzureSessionConfig azSessionConfig) {
		return new ClientSecretCredentialBuilder().clientId(azSessionConfig.getClientId())
				.clientSecret(azSessionConfig.getClientSecret()).tenantId(azSessionConfig.getTenantId()).build();
	}

	/**
	 * Change key method used to re-encrypt the config with new Key
	 * 
	 * @param newKeyId new key id to be used for re-encrypting the config
	 * @return true if the key was changed successfully, false otherwise
	 */
	public boolean changeKey(String newKeyId) {
		logger.info("Change Key initiated");
		String configJson = "";
		String oldKey = this.keyId;
		Map<String, Object> oldconfigMap = this.configMap;
		CryptographyClient oldCryptoClient = this.cryptoClient;
		KeyWrapper oldKeyWrapper = this.keyWrapper;

		try {
			this.keyId = newKeyId;
			this.cryptoClient = getCryptoClient(newKeyId);
			this.keyWrapper = keyWrapperFor(this.cryptoClient);
			save(configJson, configMap);
			logger.debug("Encrypted using new KeyId");
			return true;
		} catch (Exception e) {
			this.keyId = oldKey;
			this.cryptoClient = oldCryptoClient;
			this.keyWrapper = oldKeyWrapper;
			this.configMap = oldconfigMap;
			logger.error("Changing the key failed: " + e.getClass().getSimpleName());
		}
		return false;
	}

	/**
	 * Load the configuration for encrypt/decrypt
	 * 
	 * @throws Exception
	 */
	private void loadConfig() throws Exception {
		File file = new File(configFileLocation);
		if (file.exists() && file.length() == 0) {
			logger.info("File is empty");
			return;
		}
		if (!JsonUtils.isValidJsonFile(configFileLocation)) {
			String decryptedContent = decryptBuffer(readEncryptedJsonFile());
			lastSavedConfigHash = calculateMd5(decryptedContent);
			configMap = JsonUtils.convertToMap(decryptedContent);
		} else {
			String configJson = new String(Files.readAllBytes(Paths.get(configFileLocation)), java.nio.charset.StandardCharsets.UTF_8);
			lastSavedConfigHash = calculateMd5(configJson);
			configMap = JsonUtils.convertToMap(configJson);
			saveConfig(configMap);
		}
	}

	/**
	 * Save configuration encrypted configuration
	 * 
	 * @param updatedConfig
	 */
	private void saveConfig(Map<String, Object> updatedConfig) {
		try {
			if (JsonUtils.isValidJsonFile(configFileLocation)) {
				Path path = Paths.get(configFileLocation);
				save(new String(Files.readAllBytes(path), java.nio.charset.StandardCharsets.UTF_8), updatedConfig);
			} else {
				String decryptedContent = decryptBuffer(readEncryptedJsonFile());
				save(decryptedContent, updatedConfig);
			}
		} catch (Exception e) {
			logger.error("Failed to encrypt and save the KSM config: " + e.getClass().getSimpleName());
			throw new IllegalStateException("Failed to encrypt and save the KSM config", e);
		}
	}

	/**
	 * Writes the config file, readable and writable by the owner only on POSIX
	 * systems. The data goes to a temporary file in the same directory, which then
	 * replaces the config file. If that is not possible, for example when the
	 * config file is a mount point or its directory is read-only, the file is
	 * written in place. A symbolic link is followed, not replaced.
	 */
	private void writeConfigFile(byte[] data) throws IOException {
		Path target = Paths.get(configFileLocation).toAbsolutePath();
		if (Files.exists(target)) {
			target = target.toRealPath();
		}
		Path tmp;
		try {
			tmp = Files.createTempFile(target.getParent(), "ksm_", ".tmp");
		} catch (IOException e) {
			writeInPlace(target, data);
			return;
		}
		try {
			restrictToOwner(tmp);
			writeAndSync(tmp, data);
			try {
				Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
			} catch (AtomicMoveNotSupportedException e) {
				Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
			}
		} catch (IOException e) {
			Files.deleteIfExists(tmp);
			logger.debug("Replacing the config file failed, writing it in place: " + e.getClass().getSimpleName());
			writeInPlace(target, data);
		} catch (RuntimeException e) {
			Files.deleteIfExists(tmp);
			throw e;
		}
	}

	private static void writeInPlace(Path target, byte[] data) throws IOException {
		if (!Files.exists(target)) {
			Files.createFile(target);
		}
		restrictToOwner(target);
		writeAndSync(target, data);
	}

	private static void writeAndSync(Path path, byte[] data) throws IOException {
		try (FileChannel channel = FileChannel.open(path, StandardOpenOption.WRITE,
				StandardOpenOption.TRUNCATE_EXISTING)) {
			ByteBuffer buffer = ByteBuffer.wrap(data);
			while (buffer.hasRemaining()) {
				channel.write(buffer);
			}
			channel.force(true);
		}
	}

	private static void restrictToOwner(Path path) {
		try {
			Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
		} catch (UnsupportedOperationException e) {
			File f = path.toFile();
			f.setReadable(false, false);
			f.setWritable(false, false);
			f.setReadable(true, true);
			f.setWritable(true, true);
		} catch (IOException e) {
			logger.warn("Could not restrict the config file permissions: " + e.getClass().getSimpleName());
		}
	}

	private void save(String configJson, Map<String, Object> updatedConfig) throws Exception {
		if (updatedConfig != null && updatedConfig.size() > 0) {
			lastSavedConfigHash = calculateMd5(configJson);
			String updatedConfigJson = JsonUtils.convertToString(updatedConfig);
			updateConfigHash = calculateMd5(updatedConfigJson);
			if (updateConfigHash != lastSavedConfigHash) {
				lastSavedConfigHash = updateConfigHash;
				configJson = updatedConfigJson;
				configMap = JsonUtils.convertToMap(configJson);
			}
			byte[] encryptedData = encryptBuffer(configJson);
			writeConfigFile(encryptedData);
			logger.debug("KSM config saved into file success.");
		}
	}

	/**
	 * Decrypt the encrypted config, autosave=true/false
	 * 
	 * @param autosave Set to {@code true} to save the ksm configuration json file
	 *                 as plaintext, and {@code false} to retrieve only the
	 *                 plaintext of the KSM configuration.
	 * @return The decrypted configuration as a String.
	 * @throws Exception If an error occurs during the decryption process.
	 */
	public String decryptConfig(boolean autosave) throws Exception {
		String decryptedContent = null;
		if (!JsonUtils.isValidJsonFile(configFileLocation)) {
			decryptedContent = decryptBuffer(readEncryptedJsonFile());
			if (autosave) {
				Path path = Paths.get(configFileLocation);
				if (Files.exists(path)) {
					writeConfigFile(decryptedContent.getBytes(StandardCharsets.UTF_8));
					logger.info("Decrypted KSM config saved into file success.");
				}
			}
			return decryptedContent;
		} else {
			logger.debug("KSM config is plain json only.");
			return null;
		}
	}

	private byte[] readEncryptedJsonFile() throws Exception {
		Path path = Paths.get(configFileLocation);
		if (!Files.exists(path)) {
			createConfigFileIfMissing();
		}
		return Files.readAllBytes(path);
	}

	/**
	 * Write the encrypted configuration with key into file
	 * 
	 * @param stream
	 * @param data
	 * @throws IOException
	 */
	private void writeLengthPrefixed(ByteArrayOutputStream stream, byte[] data) throws IOException {
		stream.write((data.length >> 8) & 0xFF);
		stream.write(data.length & 0xFF);
		stream.write(data);
	}

	/**
	 * Generate GCM Cipher
	 * 
	 * @param mode
	 * @param iv
	 * @param key
	 * @return
	 * @throws NoSuchPaddingException
	 * @throws NoSuchAlgorithmException
	 * @throws InvalidAlgorithmParameterException
	 * @throws InvalidKeyException
	 * @throws InvalidKeySpecException
	 */
	private Cipher getGCMCipher(int mode, byte[] iv, byte[] key, int tagLengthBits)
			throws NoSuchPaddingException, NoSuchAlgorithmException,
			InvalidAlgorithmParameterException, InvalidKeyException, InvalidKeySpecException {

		Cipher cipher = Cipher.getInstance(Constants.AES_GCM);
		GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(tagLengthBits, iv);
		SecretKeySpec keySpec = new SecretKeySpec(key, Constants.AES);
		cipher.init(mode, keySpec, gcmParameterSpec);
		return cipher;
	}

	private static byte[] randomBytes(int length) {
		byte[] bytes = new byte[length];
		RANDOM.nextBytes(bytes);
		return bytes;
	}

	/**
	 * Azure Key Vault supports symmetric keys on Managed HSM only, so the config
	 * is encrypted with a new random AES-256-GCM data key, which the master key
	 * wraps. The blob is: header, wrapped key, nonce, tag, ciphertext.
	 * 
	 * @param message
	 * @return
	 * @throws Exception
	 */
	private byte[] encryptBuffer(String message) throws Exception {
		byte[] key = randomBytes(Constants.KEY_SIZE);
		byte[] nonce = randomBytes(Constants.GCM_NONCE_SIZE);
		Cipher cipher = getGCMCipher(Cipher.ENCRYPT_MODE, nonce, key, Constants.GCM_TAG_LENGTH);
		byte[] sealed = cipher.doFinal(message.getBytes(StandardCharsets.UTF_8));
		int tagSize = Constants.GCM_TAG_LENGTH / 8;
		byte[] ciphertext = Arrays.copyOfRange(sealed, 0, sealed.length - tagSize);
		byte[] tag = Arrays.copyOfRange(sealed, sealed.length - tagSize, sealed.length);

		byte[] encryptedKey = keyWrapper.wrapKey(key);

		ByteArrayOutputStream blob = new ByteArrayOutputStream();
		blob.write(Constants.BLOB_HEADER);
		writeLengthPrefixed(blob, encryptedKey);
		writeLengthPrefixed(blob, nonce);
		writeLengthPrefixed(blob, tag);
		writeLengthPrefixed(blob, ciphertext);
		return blob.toByteArray();
	}

	/**
	 * Decrypt the configuration
	 * 
	 * @param encryptedData
	 * @return
	 * @throws Exception
	 */
	private String decryptBuffer(byte[] encryptedData) throws Exception {

		ByteArrayInputStream blobInputStream = new ByteArrayInputStream(encryptedData);
		byte[] header = new byte[Constants.BLOB_HEADER.length];
		blobInputStream.read(header);
		if (!MessageDigest.isEqual(header, Constants.BLOB_HEADER)) {
			throw new IllegalArgumentException("Invalid blob header");
		}
		byte[] encryptedKey = readLengthPrefixed(blobInputStream);
		byte[] nonce = readLengthPrefixed(blobInputStream);
		byte[] tag = readLengthPrefixed(blobInputStream);
		byte[] ciphertext = readLengthPrefixed(blobInputStream);
		if (tag.length != Constants.GCM_TAG_LENGTH / 8) {
			throw new IllegalArgumentException("Invalid blob: unexpected tag length");
		}

		byte[] key = keyWrapper.unwrapKey(encryptedKey);

		Cipher cipher = getGCMCipher(Cipher.DECRYPT_MODE, nonce, key, Constants.GCM_TAG_LENGTH);
		byte[] sealed = new byte[ciphertext.length + tag.length];
		System.arraycopy(ciphertext, 0, sealed, 0, ciphertext.length);
		System.arraycopy(tag, 0, sealed, ciphertext.length, tag.length);
		byte[] decryptedMessage = cipher.doFinal(sealed);
		return new String(decryptedMessage, StandardCharsets.UTF_8);
	}

	/**
	 * 
	 * @param stream
	 * @return
	 * @throws IOException
	 */
	private byte[] readLengthPrefixed(InputStream stream) throws IOException {
		int length = (stream.read() << 8) | stream.read();
		byte[] data = new byte[length];
		stream.read(data);
		return data;
	}

	/**
	 * 
	 * @throws Exception
	 */
	private void createConfigFileIfMissing() throws Exception {
		Path path = Paths.get(configFileLocation);
		if (!Files.exists(path)) {
			writeConfigFile(encryptBuffer("{}"));
		}
	}

	/**
	 * 
	 * @param input
	 * @return
	 * @throws Exception
	 */
	private String calculateMd5(String input) throws Exception {
		if (JsonUtils.isValidJson(input)) {
			MessageDigest md = MessageDigest.getInstance(Constants.MD5);
			byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
			return Base64.getEncoder().encodeToString(digest);
		} else
			return input;
	}

	private byte[] base64ToBytes(String base64String) {
		if (base64String == null || base64String.isEmpty()) {
			return null;
		}
		return Base64.getDecoder().decode(base64String);
	}

	private String bytesToBase64(byte[] data) {
		return Base64.getEncoder().encodeToString(data);
	}

	@Override
	public void delete(String key) {
		if (configMap.isEmpty()) {
			try {
				loadConfig();
			} catch (Exception e) {
				logger.error("Failed to load config file.", e);
			}
		}
		configMap.remove(key);
		saveConfig(configMap);
	}

	@Override
	public byte[] getBytes(String key) {
		if (configMap.get(key) == null)
			return null;
		return base64ToBytes(configMap.get(key).toString());
	}

	@Override
	public String getString(String key) {
		if (configMap.isEmpty()) {
			try {
				loadConfig();
			} catch (Exception e) {
				logger.error("Failed to load config file.", e);
			}
		}
		if (configMap.get(key) == null)
			return null;
		return configMap.get(key).toString();
	}

	@Override
	public void saveBytes(String key, byte[] value) {
		if (configMap.isEmpty()) {
			try {
				loadConfig();
			} catch (Exception e) {
				logger.error("Failed to load config file.", e);
			}
		}
		configMap.put(key, bytesToBase64(value));
		saveConfig(configMap);
	}

	@Override
	public void saveString(String key, String value) {
		if (configMap.isEmpty()) {
			try {
				loadConfig();
			} catch (Exception e) {
				logger.error("Failed to load config file.", e);
			}
		}
		configMap.put(key, value);
		saveConfig(configMap);
	}

	/**
	 * Returns the config file location only. The config itself is not included.
	 */
	@Override
	public String toString() {
		return "AzureKeyValueStorage{configFileLocation=" + configFileLocation + "}";
	}

}
