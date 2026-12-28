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
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.OpenOption;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.StandardOpenOption;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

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
	/** The user id of this process on Linux and macOS, or null if it is not known. */
	private static final Long PROCESS_UID = processUid();
	/** The number of reads before the storage refuses a config file that changes during each read. */
	private static final int READ_ATTEMPTS = 3;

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
		GoogleCredentials credentials;
		try (InputStream credentialsStream = new FileInputStream(credentialFileWithPath)) {
			credentials = GoogleCredentials.fromStream(credentialsStream)
					.createScoped(Collections.singleton(cloudApiUrl));
		}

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
		byte[] content = readEncryptedJsonFile();
		String text = new String(content, StandardCharsets.UTF_8);
		if (!JsonUtil.isValidJson(text)) {
			logger.debug("loadConfig::File is encryped.");
			String decryptedContent = decryptBuffer(content);
			lastSavedConfigHash = calculateMd5(decryptedContent);
			configMap = toConfigMap(decryptedContent);
			logger.debug("loadConfig::configMap loaded from file.");
			if (legacyEnvelopeRead) {
				reencryptLegacyConfig(decryptedContent);
			}
		} else {
			logger.debug("loadConfig::File is plain json.");
			lastSavedConfigHash = calculateMd5(text);
			configMap = toConfigMap(text);
			saveConfig(configMap);
		}
		logger.info("KSM config saved into file success.");
	}

	/**
	 * Converts the config JSON to a map. This method refuses the JSON value null,
	 * because the storage cannot use a config without a JSON object.
	 */
	private Map<String, Object> toConfigMap(String json) throws IOException {
		Map<String, Object> map = JsonUtil.convertToMap(json);
		if (map == null) {
			throw new IOException("Config file " + configFileLocation + " does not contain a JSON object. "
					+ "Restore it from a backup, or delete it to create a new configuration.");
		}
		return map;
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
			byte[] content = readEncryptedJsonFile();
			String text = new String(content, StandardCharsets.UTF_8);
			if (JsonUtil.isValidJson(text)) {
				save(text, updatedConfig);
			} else {
				save(decryptBuffer(content), updatedConfig);
			}
		} catch (Exception e) {
			logger.error("Failed to encrypt and save the KSM config: " + e.getClass().getSimpleName());
			throw new IllegalStateException("Failed to encrypt and save the KSM config", e);
		}
	}

	/**
	 * Writes the config file. The data goes to a temporary file in the same
	 * directory. The temporary file then replaces the config file. On Linux and
	 * macOS, only the owner can read and write the file. If a step fails, the
	 * config file does not change and this method throws. A step can fail on a
	 * full disk, in a read-only directory, or when the config file is a mount
	 * point. This method also throws, and does not change the file, if the config
	 * file is a symbolic link or is not writable. After the move, this method
	 * writes the directory to disk.
	 */
	private void writeConfigFile(byte[] data) throws IOException {
		Path target = Paths.get(configFileLocation).toAbsolutePath();
		if (Files.isSymbolicLink(target)) {
			throw new IOException(symbolicLinkRefusal(target));
		}
		if (Files.exists(target, LinkOption.NOFOLLOW_LINKS) && !Files.isWritable(target)) {
			throw new AccessDeniedException(target.toString(), null, "The config file is not writable");
		}
		Path directory = target.getParent();
		Path tmp = writeTempFile(directory, data);
		try {
			Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
		} catch (IOException | RuntimeException e) {
			deleteQuietly(tmp);
			throw e;
		}
		syncDirectory(directory);
	}

	/**
	 * Creates a new temporary file in the directory, and writes the data to disk
	 * through the same channel. On Linux and macOS, only the owner can read and
	 * write the file from the start. This method does not open a file that exists,
	 * and it does not follow a symbolic link. If the write fails, this method
	 * deletes the temporary file and throws.
	 */
	static Path writeTempFile(Path directory, byte[] data) throws IOException {
		Set<OpenOption> options = new HashSet<>(
				Arrays.asList(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS));
		FileAttribute<?>[] attributes = directory.getFileSystem().supportedFileAttributeViews().contains("posix")
				? new FileAttribute<?>[] { PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")) }
				: new FileAttribute<?>[0];
		for (int attempt = 1;; attempt++) {
			Path tmp = directory.resolve("ksm_" + Long.toUnsignedString(RANDOM.nextLong()) + ".tmp");
			FileChannel channel;
			try {
				channel = FileChannel.open(tmp, options, attributes);
			} catch (FileAlreadyExistsException e) {
				if (attempt < 10) {
					continue;
				}
				throw e;
			}
			try (FileChannel open = channel) {
				ByteBuffer buffer = ByteBuffer.wrap(data);
				while (buffer.hasRemaining()) {
					open.write(buffer);
				}
				open.force(true);
			} catch (IOException | RuntimeException e) {
				deleteQuietly(tmp);
				throw e;
			}
			return tmp;
		}
	}

	private static void deleteQuietly(Path path) {
		try {
			Files.deleteIfExists(path);
		} catch (IOException e) {
			logger.debug("Could not delete the temporary config file: " + e.getClass().getSimpleName());
		}
	}

	/**
	 * Writes the directory to disk, so that the new config file stays after a power
	 * loss. Windows cannot open a directory for this. A failure here does not fail
	 * the save, because the move already replaced the config file.
	 */
	private static void syncDirectory(Path directory) {
		try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
			channel.force(true);
		} catch (IOException | RuntimeException e) {
			logger.debug("Could not write the config directory to disk: " + e.getClass().getSimpleName());
		}
	}

	private void save(String configJson, Map<String, Object> updatedConfig) throws Exception {
		if (updatedConfig != null && updatedConfig.size() > 0) {
			lastSavedConfigHash = calculateMd5(configJson);
			String updatedConfigJson = JsonUtil.convertToString(updatedConfig);
			updateConfigHash = calculateMd5(updatedConfigJson);
			if (!updateConfigHash.equals(lastSavedConfigHash)) {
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
		byte[] content = readEncryptedJsonFile();
		if (!JsonUtil.isValidJson(new String(content, StandardCharsets.UTF_8))) {
			decryptedContent = decryptBuffer(content);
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

	/**
	 * Reads the config file, plain or encrypted. If there is no file, this method
	 * first creates a file with an empty encrypted config.
	 */
	private byte[] readEncryptedJsonFile() throws Exception {
		createConfigFileIfMissing();
		return readConfigFile();
	}

	/**
	 * Reads the config file. This method refuses a symbolic link, and any other
	 * path that is not a regular file. On Linux and macOS, this process or root
	 * must own the file. The group and other users must not have
	 * write access to it. This method refuses an empty file, because an
	 * interrupted write or a corrupted file can leave it empty. This method does
	 * not change a refused file. A save by another instance can replace the file
	 * during the read. Then this method checks and reads the new file.
	 */
	byte[] readConfigFile() throws IOException {
		for (int attempt = 1;; attempt++) {
			byte[] data = readConfigFileOnce();
			if (data != null) {
				return data;
			}
			if (attempt == READ_ATTEMPTS) {
				throw new IOException("Refusing to use " + Paths.get(configFileLocation).toAbsolutePath()
						+ ": it was replaced while it was read.");
			}
			logger.debug("The config file was replaced during the read. Reading it again.");
		}
	}

	/**
	 * Runs one checked read of the config file. Returns null if a different file
	 * replaced the config file during the read.
	 */
	private byte[] readConfigFileOnce() throws IOException {
		Path path = Paths.get(configFileLocation).toAbsolutePath();
		BasicFileAttributes attributes = Files.readAttributes(path, BasicFileAttributes.class,
				LinkOption.NOFOLLOW_LINKS);
		if (attributes.isSymbolicLink()) {
			throw new IOException(symbolicLinkRefusal(path));
		}
		if (!attributes.isRegularFile()) {
			throw new IOException("Refusing to use " + path + ": it is not a regular file.");
		}
		checkOwnerAndMode(path);
		byte[] data;
		try (InputStream in = Files.newInputStream(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
			data = readAll(in);
		} catch (IOException e) {
			if (Files.isSymbolicLink(path)) {
				throw new IOException(symbolicLinkRefusal(path), e);
			}
			throw e;
		}
		// Java cannot read the attributes of an open file. Compare the file identity
		// before and after the read, to make sure that this method read the file
		// that it checked. Windows supplies no file identity, so this check does
		// not run there.
		Object fileKey = attributes.fileKey();
		if (fileKey != null && !fileKey.equals(
				Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey())) {
			return null;
		}
		if (data.length == 0) {
			logger.error("Config file " + configFileLocation
					+ " is empty, which indicates an interrupted write or a corrupted file");
			throw new IOException("Config file " + configFileLocation
					+ " is empty and may be corrupted. Restore it from a backup, or delete it to create a new configuration.");
		}
		return data;
	}

	/**
	 * Refuses a config file if its owner is not this process or root, or if the
	 * group or other users can write it. If the user id of this process is not
	 * known, this method checks only the mode. Windows has no POSIX owner and mode,
	 * so this check runs on Linux and macOS only.
	 */
	private static void checkOwnerAndMode(Path path) throws IOException {
		if (!path.getFileSystem().supportedFileAttributeViews().contains("unix")) {
			return;
		}
		Map<String, Object> attributes = Files.readAttributes(path, "unix:uid,mode", LinkOption.NOFOLLOW_LINKS);
		String problem = ownershipProblem(path.toString(), (Integer) attributes.get("uid"),
				(Integer) attributes.get("mode"), PROCESS_UID);
		if (problem != null) {
			throw new IOException(problem);
		}
	}

	/**
	 * Returns the reason to refuse a config file with this owner and mode, or null
	 * if the storage can use the file. If the user id of the process is not known,
	 * this method checks only the mode.
	 */
	static String ownershipProblem(String location, int fileUid, int mode, Long processUid) {
		long owner = Integer.toUnsignedLong(fileUid);
		if (processUid != null && owner != processUid && owner != 0) {
			return "Refusing to use " + location + ": it is owned by uid " + owner + ", neither this process (uid "
					+ processUid + ") nor root.";
		}
		if ((mode & 0022) != 0) {
			return String.format("Refusing to use %s: its permissions (%03o) allow group or world write access.",
					location, mode & 0777);
		}
		return null;
	}

	private static String symbolicLinkRefusal(Path path) {
		return "Refusing to use " + path + ": it is a symbolic link, not the config file itself. "
				+ "Point the config file location, or KSM_CONFIG_FILE, at the real file.";
	}

	private static byte[] readAll(InputStream in) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		byte[] buffer = new byte[8192];
		int count;
		while ((count = in.read(buffer)) != -1) {
			out.write(buffer, 0, count);
		}
		return out.toByteArray();
	}

	/**
	 * Returns the user id of this process, or null if it is not known. The first
	 * source is a JDK class that exists only on Unix systems, and on Java 9 and
	 * later only with the jdk.security.auth module. The second source is the owner
	 * of a new temporary file.
	 */
	static Long processUid() {
		try {
			Class<?> unixSystem = Class.forName("com.sun.security.auth.module.UnixSystem");
			return (Long) unixSystem.getMethod("getUid").invoke(unixSystem.getConstructor().newInstance());
		} catch (ReflectiveOperationException | LinkageError | RuntimeException e) {
			// Use the second source.
		}
		if (!FileSystems.getDefault().supportedFileAttributeViews().contains("unix")) {
			return null;
		}
		Long uid = ownerOfNewTempFile();
		if (uid == null) {
			logger.warn("The user id of this process is not known. The storage checks the config file mode, "
					+ "but not its owner.");
		}
		return uid;
	}

	/**
	 * Returns the user id that owns a new temporary file, or null if this method
	 * cannot create the file or read its owner.
	 */
	static Long ownerOfNewTempFile() {
		Path file = null;
		try {
			file = Files.createTempFile("ksm_uid_", ".tmp");
			return Integer.toUnsignedLong((Integer) Files.getAttribute(file, "unix:uid", LinkOption.NOFOLLOW_LINKS));
		} catch (IOException | RuntimeException e) {
			return null;
		} finally {
			if (file != null) {
				try {
					Files.deleteIfExists(file);
				} catch (IOException e) {
					logger.debug("Could not delete a temporary file: " + e.getClass().getSimpleName());
				}
			}
		}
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
	 * If there is no file, creates the config file with an empty encrypted config.
	 * This method refuses a symbolic link, also if the link target does not exist.
	 *
	 * @throws Exception
	 */
	private void createConfigFileIfMissing() throws Exception {
		Path path = Paths.get(configFileLocation).toAbsolutePath();
		try {
			if (Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).isSymbolicLink()) {
				throw new IOException(symbolicLinkRefusal(path));
			}
			return;
		} catch (NoSuchFileException e) {
			// There is no file at this path.
		}
		writeConfigFile(encryptBuffer("{}"));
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