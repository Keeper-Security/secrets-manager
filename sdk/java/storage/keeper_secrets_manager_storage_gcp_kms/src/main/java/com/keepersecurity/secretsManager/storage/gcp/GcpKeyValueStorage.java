package com.keepersecurity.secretsManager.storage.gcp;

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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystemException;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.StandardOpenOption;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;

import com.google.auth.oauth2.AccessToken;
import com.google.auth.oauth2.GoogleCredentials;
import com.google.protobuf.ByteString;
import com.keepersecurity.secretsManager.core.KeyValueStorage;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.SecretKeySpec;

import org.checkerframework.checker.units.qual.t;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The {@code GcpKeyValueStorage} class provides a {@code KeyValueStorage}
 * interface that provides methods for storing and retrieving key-value pairs
 * using the GCP Key Management Vault.
 */
public class GcpKeyValueStorage implements KeyValueStorage {

	final static Logger logger = LoggerFactory.getLogger(GcpKeyValueStorage.class);
	private String defaultConfigFileLocation = "client-config.json";
	private String lastSavedConfigHash, updateConfigHash;
	private String configFileLocation;
	private Map<String, Object> configMap;
	private GcpSessionConfig sessionConfig;
	private KMSUtils kmsClient;
	private boolean legacyEnvelopeRead;
	private static final SecureRandom RANDOM = new SecureRandom();

	/**
	 * Initialize the GCP Key Management Service Client with the given config and
	 * session config object
	 * 
	 * @param configFileLocation KSM Config file location
	 * @param sessionConfig      GCP Session Config object
	 * @throws Exception Throw Execption, if any error occurs while initializing the
	 *                   client
	 */
	public GcpKeyValueStorage(String configFileLocation, GcpSessionConfig sessionConfig) throws Exception {
		this.configFileLocation = configFileLocation != null ? configFileLocation
				: System.getenv("KSM_CONFIG_FILE") != null ? System.getenv("KSM_CONFIG_FILE")
						: this.defaultConfigFileLocation;
		kmsClient = new KMSUtils(sessionConfig);
		this.sessionConfig = sessionConfig;
		logger.info("GCP Key Management Service Client initiated.");
		loadConfig();
	}

	/**
	 * Constructor for tests: uses the given KMS client instead of creating one.
	 */
	GcpKeyValueStorage(String configFileLocation, GcpSessionConfig sessionConfig, KMSUtils kmsClient)
			throws Exception {
		this.configFileLocation = configFileLocation;
		this.kmsClient = kmsClient;
		this.sessionConfig = sessionConfig;
		loadConfig();
	}

	/**
	 * Returns the OAuth token for raw symmetric KMS calls.
	 */
	String getRawKeyToken() throws IOException {
		return getOAuthToken(sessionConfig.getCredentialsPath(), Constants.CLOUD_API_URL);
	}

	/**
	 * Get the internal storage object with the given config file location and
	 * session config.
	 * 
	 * @param configFileLocation KSM Config file location
	 * @param sessionConfig      GCP Session Config object
	 * @return GcpKeyValueStorage object
	 * @throws Exception Throw Execption, if any error occurs while initializing the
	 *                   {@code GCPKeyValueStorage}.
	 */
	public static GcpKeyValueStorage getInternalStorage(String configFileLocation, GcpSessionConfig sessionConfig)
			throws Exception {
		GcpKeyValueStorage storage = new GcpKeyValueStorage(configFileLocation, sessionConfig);
		return storage;
	}

	/**
	 * Retrieves an OAuth token using the provided credentials file.
	 *
	 * @param credentialFileWithPath The path to the credentials file.
	 * @param cloudApiUrl            The scope for which the token is requested.
	 * @return The OAuth access token as a string.
	 * @throws IOException If an error occurs while reading the credentials file or
	 *                     fetching the token.
	 */
	public static String getOAuthToken(String credentialFileWithPath, String cloudApiUrl) throws IOException {
		// Load the credentials from the file
		GoogleCredentials credentials = GoogleCredentials.fromStream(new FileInputStream(credentialFileWithPath))
				.createScoped(Collections.singleton(cloudApiUrl));

		// Refresh the token to get a new access token
		credentials.refreshIfExpired();
		AccessToken token = credentials.getAccessToken();

		// Return the access token as a string
		return token.getTokenValue();
	}

	/**
	 * Change key method used to re-encrypt the config with new Key
	 * 
	 * @param newKeyId New Key ID for re-encryption
	 * @return {@code true} if the key change was successful, {@code false}
	 *         otherwise.
	 */
	public boolean changeKey(String newKeyId) {
		logger.info("Change Key initiated");
		String oldKey = kmsClient.getKeyId();
		String configJson = "";
		Map<String, Object> oldconfigMap = this.configMap;
		try {
			kmsClient.setKeyId(newKeyId);
			save(configJson, configMap);
			logger.info("Encrypted using newKeyId success.");
			return true;
		} catch (Exception e) {
			kmsClient.setKeyId(oldKey);
			logger.error("Exception: " + e.getMessage());
		}
		return false;
	}

	/**
	 * Load the config from KSM json file
	 * 
	 * @throws Exception
	 */
	private void loadConfig() throws Exception {
		File file = new File(configFileLocation);
		if (file.exists() && file.length() == 0) {
			logger.info("File is empty");
			return;
		}
		if (!JsonUtil.isValidJsonFile(configFileLocation)) {
			logger.debug("loadConfig::File is encryped.");
			String decryptedContent = decryptBuffer(readEncryptedJsonFile());
			lastSavedConfigHash = calculateMd5(decryptedContent);
			configMap = JsonUtil.convertToMap(decryptedContent);
			logger.debug("loadConfig::configMap loaded from file.");
			if (legacyEnvelopeRead) {
				reencryptLegacyConfig(decryptedContent);
			}
		} else {
			logger.debug("loadConfig::File is plain json.");
			String configJson = new String(Files.readAllBytes(Paths.get(configFileLocation)), StandardCharsets.UTF_8);
			lastSavedConfigHash = calculateMd5(configJson);
			configMap = JsonUtil.convertToMap(configJson);
			saveConfig(configMap);
		}
		logger.info("KSM config saved into file success.");
	}

	/**
	 * Rewrites a config file written by version 1.0.0 with a random data key.
	 */
	private void reencryptLegacyConfig(String decryptedContent) {
		try {
			writeConfigFile(encryptBuffer(decryptedContent));
			logger.info("KSM config re-encrypted with a new data key.");
		} catch (Exception e) {
			logger.warn("Could not re-encrypt the KSM config written by an older version: " + e.getMessage());
		}
	}

	private void saveConfig(Map<String, Object> updatedConfig) {
		try {
			if (JsonUtil.isValidJsonFile(configFileLocation)) {
				Path path = Paths.get(configFileLocation);
				save(new String(Files.readAllBytes(path), StandardCharsets.UTF_8), updatedConfig);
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
	 * Writes the config file. On Linux and macOS the file is readable and writable
	 * by the owner only. The data goes to a temporary file in the same directory,
	 * which then replaces the config file. If the temporary file cannot be created
	 * or cannot replace the config file, for example when the config file is a
	 * mount point or its directory is read-only, the file is written in place. If
	 * writing the temporary file fails, the config file is left unchanged and the
	 * error is thrown. A config file that is not writable is not changed. A
	 * symbolic link is followed, also when its target does not exist yet.
	 */
	private void writeConfigFile(byte[] data) throws IOException {
		Path target = resolveLinks(Paths.get(configFileLocation).toAbsolutePath());
		if (Files.exists(target) && !Files.isWritable(target)) {
			throw new AccessDeniedException(target.toString(), null, "The config file is not writable");
		}
		Path tmp;
		try {
			tmp = Files.createTempFile(target.getParent(), "ksm_", ".tmp");
		} catch (IOException e) {
			logger.debug("Creating a temporary config file failed, writing it in place: " + e.getClass().getSimpleName());
			writeInPlace(target, data);
			return;
		}
		try {
			restrictToOwner(tmp);
			writeAndSync(tmp, data);
		} catch (IOException | RuntimeException e) {
			deleteQuietly(tmp);
			throw e;
		}
		try {
			try {
				Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
			} catch (AtomicMoveNotSupportedException e) {
				Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
			}
		} catch (IOException e) {
			deleteQuietly(tmp);
			logger.debug("Replacing the config file failed, writing it in place: " + e.getClass().getSimpleName());
			writeInPlace(target, data);
		} catch (RuntimeException e) {
			deleteQuietly(tmp);
			throw e;
		}
	}

	/**
	 * Follows symbolic links, including a link whose target does not exist yet. A
	 * relative link target resolves against the directory of the link.
	 */
	private static Path resolveLinks(Path path) throws IOException {
		for (int i = 0; i < 40; i++) {
			if (!Files.isSymbolicLink(path)) {
				return Files.exists(path) ? path.toRealPath() : path;
			}
			path = path.getParent().resolve(Files.readSymbolicLink(path));
		}
		throw new FileSystemException(path.toString(), null, "Too many levels of symbolic links");
	}

	private static void deleteQuietly(Path path) {
		try {
			Files.deleteIfExists(path);
		} catch (IOException e) {
			logger.debug("Could not delete the temporary config file: " + e.getClass().getSimpleName());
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

	/**
	 * Sets owner-only permissions on Linux and macOS. On Windows the file keeps the
	 * access list it gets from its directory.
	 */
	private static void restrictToOwner(Path path) {
		try {
			Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
		} catch (UnsupportedOperationException e) {
			// Not a POSIX file system.
		} catch (IOException e) {
			logger.warn("Could not restrict the config file permissions: " + e.getClass().getSimpleName());
		}
	}

	private void save(String configJson, Map<String, Object> updatedConfig) throws Exception {
		if (updatedConfig != null && updatedConfig.size() > 0) {
			lastSavedConfigHash = calculateMd5(configJson);
			String updatedConfigJson = JsonUtil.convertToString(updatedConfig);
			updateConfigHash = calculateMd5(updatedConfigJson);
			if (updateConfigHash != lastSavedConfigHash) {
				lastSavedConfigHash = updateConfigHash;
				configJson = updatedConfigJson;
				configMap = JsonUtil.convertToMap(configJson);
			}
			byte[] encryptedData = encryptBuffer(configJson);
			logger.debug("Encrypted json content.");
			writeConfigFile(encryptedData);
		}
	}

	/**
	 * Decrypt the encrypted config, autosave=true/false
	 * 
	 * @param autosave Set to {@code true} to save the ksm configuration json file
	 *                 as plaintext, and {@code false} to retrieve only the
	 *                 plaintext of the KSM configuration.
	 * @return The decrypted configuration as a String.
	 * @throws Exception Throws Exception, if any error occurs during decryption.
	 */
	public String decryptConfig(boolean autosave) throws Exception {
		String decryptedContent = null;
		if (!JsonUtil.isValidJsonFile(configFileLocation)) {
			decryptedContent = decryptBuffer(readEncryptedJsonFile());
			if (autosave) {
				Path path = Paths.get(configFileLocation);
				if (Files.exists(path))
					writeConfigFile(decryptedContent.getBytes(StandardCharsets.UTF_8));
				logger.info("Decrypted KSM config saved into file success.");
			}
			return decryptedContent;
		} else {
			logger.info("KSM config is plain json only.");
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
	private Cipher getGCMCipher(int mode, byte[] iv, byte[] key, int tagLengthBits) throws NoSuchPaddingException,
			NoSuchAlgorithmException, InvalidAlgorithmParameterException, InvalidKeyException, InvalidKeySpecException {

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
	 * Encrypts the message with a new random AES-256-GCM data key. Returns
	 * {key, nonce, tag, ciphertext}.
	 */
	private byte[][] sealWithDataKey(String message) throws Exception {
		byte[] key = randomBytes(Constants.KEY_SIZE);
		byte[] nonce = randomBytes(Constants.GCM_NONCE_SIZE);
		Cipher cipher = getGCMCipher(Cipher.ENCRYPT_MODE, nonce, key, Constants.GCM_TAG_LENGTH);
		byte[] sealed = cipher.doFinal(message.getBytes(StandardCharsets.UTF_8));
		int tagSize = Constants.GCM_TAG_LENGTH / 8;
		byte[] ciphertext = Arrays.copyOfRange(sealed, 0, sealed.length - tagSize);
		byte[] tag = Arrays.copyOfRange(sealed, sealed.length - tagSize, sealed.length);
		return new byte[][] { key, nonce, tag, ciphertext };
	}

	/**
	 * Decrypts a message sealed with a data key. A tag field of KEY_SIZE bytes
	 * marks a file written by version 1.0.0, which is read with its original
	 * parameters.
	 */
	private byte[] openWithDataKey(byte[] key, byte[] nonce, byte[] tag, byte[] ciphertext) throws Exception {
		if (tag.length == Constants.GCM_TAG_LENGTH / 8) {
			legacyEnvelopeRead = false;
			Cipher cipher = getGCMCipher(Cipher.DECRYPT_MODE, nonce, key, Constants.GCM_TAG_LENGTH);
			byte[] sealed = new byte[ciphertext.length + tag.length];
			System.arraycopy(ciphertext, 0, sealed, 0, ciphertext.length);
			System.arraycopy(tag, 0, sealed, ciphertext.length, tag.length);
			return cipher.doFinal(sealed);
		}
		if (tag.length == Constants.KEY_SIZE) {
			legacyEnvelopeRead = true;
			// Version 1.0.0 passed the key and the nonce to the cipher in swapped order.
			Cipher cipher = getGCMCipher(Cipher.DECRYPT_MODE, key, nonce, Constants.LEGACY_GCM_TAG_LENGTH);
			return cipher.doFinal(ciphertext);
		}
		throw new IllegalArgumentException("Invalid blob: unexpected tag length");
	}

	private byte[] encryptBuffer(String message) throws Exception {
		if (kmsClient.isSymmetricKey()) {
			byte[] encrypted = kmsClient.encryptSymmetric(message).toByteArray();
			ByteArrayOutputStream blob = new ByteArrayOutputStream();
			writeLengthPrefixed(blob, encrypted);
			return blob.toByteArray();
		}
		byte[][] sealed = sealWithDataKey(message);
		byte[] key = sealed[0];
		ByteArrayOutputStream blob = new ByteArrayOutputStream();
		blob.write(Constants.BLOB_HEADER);
		if (kmsClient.isKeyRAWSymmteric()) {
			EncryptResponse encryptedRawResponse = kmsClient.encryptRawSymmetric(this.sessionConfig, key,
					getRawKeyToken());
			writeLengthPrefixed(blob, encryptedRawResponse.getCiphertext().getBytes());
			writeLengthPrefixed(blob, encryptedRawResponse.getInitializeVector().getBytes());
		} else {
			writeLengthPrefixed(blob, kmsClient.encryptAsymmetricRsa(key));
		}
		writeLengthPrefixed(blob, sealed[1]);
		writeLengthPrefixed(blob, sealed[2]);
		writeLengthPrefixed(blob, sealed[3]);
		return blob.toByteArray();
	}

	/**
	 * 
	 * @param encryptedData
	 * @return
	 * @throws Exception
	 */
	private String decryptBuffer(byte[] encryptedData) throws Exception {
		legacyEnvelopeRead = false;
		ByteArrayInputStream blobInputStream = new ByteArrayInputStream(encryptedData);
		if (kmsClient.isSymmetricKey()) {
			byte[] encrypted = readLengthPrefixed(blobInputStream);
			return kmsClient.decryptSymmetric(ByteString.copyFrom(encrypted));
		}
		byte[] header = new byte[Constants.BLOB_HEADER.length];
		blobInputStream.read(header);
		if (!MessageDigest.isEqual(header, Constants.BLOB_HEADER)) {
			throw new IllegalArgumentException("Invalid blob header");
		}
		byte[] key;
		if (kmsClient.isKeyRAWSymmteric()) {
			byte[] encryptedKey = readLengthPrefixed(blobInputStream);
			byte[] initializationVector = readLengthPrefixed(blobInputStream);
			key = kmsClient.decryptRawSymmetric(this.sessionConfig, encryptedKey, initializationVector,
					getRawKeyToken());
		} else {
			key = kmsClient.decryptAsymmetricRsa(readLengthPrefixed(blobInputStream));
		}
		byte[] nonce = readLengthPrefixed(blobInputStream);
		byte[] tag = readLengthPrefixed(blobInputStream);
		byte[] ciphertext = readLengthPrefixed(blobInputStream);
		return new String(openWithDataKey(key, nonce, tag, ciphertext), StandardCharsets.UTF_8);
	}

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

	private String calculateMd5(String input) throws Exception {
		MessageDigest md = MessageDigest.getInstance("MD5");
		byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
		return Base64.getEncoder().encodeToString(digest);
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
		return "GcpKeyValueStorage{configFileLocation=" + configFileLocation + "}";
	}

}