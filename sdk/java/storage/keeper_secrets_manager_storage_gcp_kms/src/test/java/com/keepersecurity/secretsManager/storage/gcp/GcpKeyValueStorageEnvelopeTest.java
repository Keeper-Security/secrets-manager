package com.keepersecurity.secretsManager.storage.gcp;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tests the envelope encryption used for asymmetric (RSA) and raw symmetric
 * KMS keys. KMS is replaced by a reversible fake wrap.
 */
class GcpKeyValueStorageEnvelopeTest {

	private static final String CONFIG = "{\"clientId\":\"client-id\",\"appKey\":\"app-key\",\"privateKey\":\"private-key\",\"hostname\":\"keepersecurity.com\"}";
	private static final byte WRAP = (byte) 0x5A;

	@TempDir
	Path dir;

	private final GcpSessionConfig sessionConfig = new GcpSessionConfig("project", "location", "ring", "key", "1", "");

	private static byte[] fakeWrap(byte[] data) {
		byte[] out = data.clone();
		for (int i = 0; i < out.length; i++)
			out[i] ^= WRAP;
		return out;
	}

	/** KMS stand-in: "wraps" keys with a reversible XOR and records each data key. */
	private class FakeKms extends KMSUtils {
		final boolean raw;
		final List<byte[]> wrappedKeys = new ArrayList<>();
		boolean failWrap;

		FakeKms(boolean raw) {
			super(sessionConfig);
			this.raw = raw;
		}

		@Override
		public boolean isSymmetricKey() {
			return false;
		}

		@Override
		public boolean isKeyRAWSymmteric() {
			return raw;
		}

		@Override
		public byte[] encryptAsymmetricRsa(byte[] key) {
			if (failWrap)
				throw new IllegalStateException("KMS unavailable");
			wrappedKeys.add(key.clone());
			return fakeWrap(key);
		}

		@Override
		public byte[] decryptAsymmetricRsa(byte[] wrapped) {
			return fakeWrap(wrapped);
		}

		@Override
		public EncryptResponse encryptRawSymmetric(GcpSessionConfig config, byte[] key, String token) {
			wrappedKeys.add(key.clone());
			Base64.Encoder b64 = Base64.getEncoder();
			return new EncryptResponse(b64.encodeToString(fakeWrap(key)), b64.encodeToString(new byte[12]));
		}

		@Override
		public byte[] decryptRawSymmetric(GcpSessionConfig config, byte[] ciphertext, byte[] iv, String token) {
			return fakeWrap(Base64.getDecoder().decode(new String(ciphertext, StandardCharsets.US_ASCII)));
		}
	}

	private GcpKeyValueStorage open(Path file, KMSUtils kms) throws Exception {
		return new GcpKeyValueStorage(file.toString(), sessionConfig, kms) {
			@Override
			String getRawKeyToken() {
				return "token";
			}
		};
	}

	private static byte[] readPart(ByteArrayInputStream in) {
		int length = (in.read() << 8) | in.read();
		byte[] data = new byte[length];
		in.read(data, 0, length);
		return data;
	}

	/** Splits an envelope into its parts, after the 2-byte header. */
	private static List<byte[]> parts(byte[] blob) {
		ByteArrayInputStream in = new ByteArrayInputStream(blob);
		in.skip(2);
		List<byte[]> parts = new ArrayList<>();
		while (in.available() > 0)
			parts.add(readPart(in));
		return parts;
	}

	private static void writePart(ByteArrayOutputStream out, byte[] data) {
		out.write((data.length >> 8) & 0xFF);
		out.write(data.length & 0xFF);
		out.write(data, 0, data.length);
	}

	/** Builds a config file exactly as version 1.0.0 wrote it for an RSA key. */
	private static byte[] legacyRsaBlob(String json) throws Exception {
		byte[] nonce = new byte[16];
		byte[] key = new byte[32];
		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(nonce, "AES"), new GCMParameterSpec(96, key));
		byte[] ciphertext = cipher.doFinal(json.getBytes(StandardCharsets.UTF_8));
		ByteArrayOutputStream blob = new ByteArrayOutputStream();
		blob.write(0xFF);
		blob.write(0xFF);
		writePart(blob, fakeWrap(key));
		writePart(blob, nonce);
		writePart(blob, cipher.getIV());
		writePart(blob, ciphertext);
		return blob.toByteArray();
	}

	/**
	 * Tries the attacks that work on 1.0.0 files: the 1.0.0 zero parameters, and
	 * an all-zero AES-256 key with the stored nonce. Both must fail.
	 */
	private static void assertZeroKeyCannotDecrypt(byte[] nonce, byte[] tag, byte[] ciphertext) {
		byte[] sealed = new byte[ciphertext.length + tag.length];
		System.arraycopy(ciphertext, 0, sealed, 0, ciphertext.length);
		System.arraycopy(tag, 0, sealed, ciphertext.length, tag.length);
		assertThrows(Exception.class, () -> {
			Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
			cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(new byte[32], "AES"), new GCMParameterSpec(128, nonce));
			cipher.doFinal(sealed);
		});
		assertThrows(Exception.class, () -> {
			Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
			cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), new GCMParameterSpec(96, new byte[32]));
			cipher.doFinal(sealed);
		});
	}

	/** Builds a config file exactly as version 1.0.0 wrote it for a raw AES key. */
	private static byte[] legacyRawBlob(String json) throws Exception {
		byte[] nonce = new byte[16];
		byte[] key = new byte[32];
		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(nonce, "AES"), new GCMParameterSpec(96, key));
		byte[] ciphertext = cipher.doFinal(json.getBytes(StandardCharsets.UTF_8));
		Base64.Encoder b64 = Base64.getEncoder();
		ByteArrayOutputStream blob = new ByteArrayOutputStream();
		blob.write(0xFF);
		blob.write(0xFF);
		writePart(blob, b64.encodeToString(fakeWrap(key)).getBytes(StandardCharsets.US_ASCII));
		writePart(blob, b64.encodeToString(new byte[12]).getBytes(StandardCharsets.US_ASCII));
		writePart(blob, nonce);
		writePart(blob, cipher.getIV());
		writePart(blob, ciphertext);
		return blob.toByteArray();
	}

	private static void createSymbolicLinkOrSkip(Path link, Path target) {
		try {
			Files.createSymbolicLink(link, target);
		} catch (UnsupportedOperationException | java.io.IOException e) {
			org.junit.jupiter.api.Assumptions.abort("Symbolic links are not available: " + e.getMessage());
		}
	}

	private static boolean runningAsRoot() {
		return "root".equals(System.getProperty("user.name"));
	}

	private static boolean allZero(byte[] data) {
		for (byte b : data)
			if (b != 0)
				return false;
		return true;
	}

	@Test
	void rsaConfigUsesRandomKeyAndNonce() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		List<byte[]> wrappedKeys = kms.wrappedKeys;

		GcpKeyValueStorage storage = open(file, kms);
		byte[] first = Files.readAllBytes(file);
		storage.saveString("hostname", "keepersecurity.eu");
		byte[] second = Files.readAllBytes(file);

		assertEquals(2, wrappedKeys.size());
		for (byte[] key : wrappedKeys) {
			assertEquals(32, key.length);
			assertFalse(allZero(key));
		}
		assertFalse(java.util.Arrays.equals(wrappedKeys.get(0), wrappedKeys.get(1)));

		List<byte[]> p1 = parts(first);
		List<byte[]> p2 = parts(second);
		assertEquals(4, p1.size());
		assertEquals(12, p1.get(1).length);
		assertEquals(16, p1.get(2).length);
		assertFalse(allZero(p1.get(1)));
		assertFalse(java.util.Arrays.equals(p1.get(1), p2.get(1)));
		assertZeroKeyCannotDecrypt(p1.get(1), p1.get(2), p1.get(3));
		assertFalse(new String(first, StandardCharsets.ISO_8859_1).contains("private-key"));
	}

	@Test
	void rsaConfigRoundTrips() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		open(file, kms).saveString("extra", "value");

		GcpKeyValueStorage reopened = open(file, kms);
		assertEquals("private-key", reopened.getString("privateKey"));
		assertEquals("value", reopened.getString("extra"));
	}

	@Test
	void rawSymmetricConfigUsesRandomKeyAndRoundTrips() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(true);
		List<byte[]> wrappedKeys = kms.wrappedKeys;

		open(file, kms);
		byte[] blob = Files.readAllBytes(file);
		List<byte[]> p = parts(blob);
		assertEquals(5, p.size());
		assertEquals(12, p.get(2).length);
		assertEquals(16, p.get(3).length);
		assertFalse(allZero(wrappedKeys.get(0)));
		assertZeroKeyCannotDecrypt(p.get(2), p.get(3), p.get(4));

		assertEquals("app-key", open(file, kms).getString("appKey"));
	}

	@Test
	void legacyRsaConfigIsReadAndReencrypted() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, legacyRsaBlob(CONFIG));
		FakeKms kms = new FakeKms(false);
		List<byte[]> wrappedKeys = kms.wrappedKeys;

		GcpKeyValueStorage storage = open(file, kms);
		assertEquals("private-key", storage.getString("privateKey"));

		List<byte[]> p = parts(Files.readAllBytes(file));
		assertEquals(16, p.get(2).length, "file should be rewritten with a real GCM tag");
		assertEquals(1, wrappedKeys.size());
		assertFalse(allZero(wrappedKeys.get(0)));
		assertZeroKeyCannotDecrypt(p.get(1), p.get(2), p.get(3));

		assertEquals("client-id", open(file, kms).getString("clientId"));
	}

	@Test
	void legacyConfigStillReadsWhenRewriteFails() throws Exception {
		Path file = dir.resolve("config.json");
		byte[] legacy = legacyRsaBlob(CONFIG);
		Files.write(file, legacy);
		FakeKms kms = new FakeKms(false);
		kms.failWrap = true;

		GcpKeyValueStorage storage = open(file, kms);
		assertEquals("private-key", storage.getString("privateKey"));
		assertArrayEquals(legacy, Files.readAllBytes(file));
	}

	@Test
	void tamperedTagIsRejected() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		open(file, kms);
		byte[] blob = Files.readAllBytes(file);
		List<byte[]> p = parts(blob);
		// header, then 2-byte length + wrapped key, 2 + nonce, 2 + tag: flip the first tag byte
		int tagOffset = 2 + 2 + p.get(0).length + 2 + p.get(1).length + 2;
		blob[tagOffset] ^= 1;
		Files.write(file, blob);

		assertThrows(Exception.class, () -> open(file, kms).decryptConfig(false));
	}

	@Test
	void configFileIsOwnerOnly() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeTrue(
				java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
		FakeKms kms = new FakeKms(false);

		GcpKeyValueStorage storage = open(file, kms);
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));

		storage.decryptConfig(true);
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
	}

	@Test
	void failedEncryptOfPlainConfigIsReported() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		kms.failWrap = true;

		assertThrows(IllegalStateException.class, () -> open(file, kms));
	}

	@Test
	void failedSaveIsReported() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		byte[] before = Files.readAllBytes(file);
		kms.failWrap = true;

		assertThrows(IllegalStateException.class, () -> storage.saveString("hostname", "keepersecurity.eu"));
		assertArrayEquals(before, Files.readAllBytes(file));
	}

	@Test
	void toStringDoesNotIncludeConfig() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		String text = open(file, new FakeKms(false)).toString();

		assertFalse(text.contains("private-key"));
		assertFalse(text.contains("app-key"));
		assertTrue(text.contains("config.json"));
	}

	@Test
	void legacyRawConfigIsReadAndReencrypted() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, legacyRawBlob(CONFIG));
		FakeKms kms = new FakeKms(true);

		assertEquals("app-key", open(file, kms).getString("appKey"));
		List<byte[]> p = parts(Files.readAllBytes(file));
		assertEquals(16, p.get(3).length, "file should be rewritten with a real GCM tag");
		assertFalse(allZero(kms.wrappedKeys.get(0)));
		assertZeroKeyCannotDecrypt(p.get(2), p.get(3), p.get(4));
		assertEquals("private-key", open(file, kms).getString("privateKey"));
	}

	@Test
	void symlinkedConfigIsRefused() throws Exception {
		Path real = dir.resolve("real-config.json");
		Files.write(real, CONFIG.getBytes(StandardCharsets.UTF_8));
		Path link = dir.resolve("config.json");
		createSymbolicLinkOrSkip(link, real);
		FakeKms kms = new FakeKms(false);

		Exception e = assertThrows(java.io.IOException.class, () -> open(link, kms));
		assertTrue(e.getMessage().contains("it is a symbolic link"), e.getMessage());
		assertTrue(Files.isSymbolicLink(link));
		assertArrayEquals(CONFIG.getBytes(StandardCharsets.UTF_8), Files.readAllBytes(real));
		assertTrue(kms.wrappedKeys.isEmpty(), "a refused file must not be encrypted");
	}

	@Test
	void configReplacedByASymlinkIsNotWritten() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		Path other = dir.resolve("other.json");
		Files.write(other, "other".getBytes(StandardCharsets.UTF_8));
		Files.delete(file);
		createSymbolicLinkOrSkip(file, other);

		assertThrows(IllegalStateException.class, () -> storage.saveString("extra", "value"));
		assertTrue(Files.isSymbolicLink(file));
		assertArrayEquals("other".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(other));
	}

	/** changeKey writes without a read, so only the write itself can refuse the link. */
	@Test
	void changeKeyOnASymlinkedConfigIsRefused() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		Path other = dir.resolve("other.json");
		Files.write(other, "other".getBytes(StandardCharsets.UTF_8));
		Files.delete(file);
		createSymbolicLinkOrSkip(file, other);
		String keyId = kms.getKeyId();

		assertFalse(storage.changeKey("2"));
		assertEquals(keyId, kms.getKeyId(), "a failed key change must restore the key id");
		assertTrue(Files.isSymbolicLink(file));
		assertArrayEquals("other".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(other));
	}

	/** The link appears after the missing-file check, so only the read itself can refuse it. */
	@Test
	void readConfigFileRefusesASymlinkByItself() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		GcpKeyValueStorage storage = open(file, new FakeKms(false));
		Path other = dir.resolve("other.json");
		Files.write(other, "other".getBytes(StandardCharsets.UTF_8));
		Files.delete(file);
		createSymbolicLinkOrSkip(file, other);

		Exception e = assertThrows(java.io.IOException.class, storage::readConfigFile);
		assertTrue(e.getMessage().contains("it is a symbolic link"), e.getMessage());
	}

	@Test
	void configInReadOnlyDirectoryIsNotChanged() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeFalse(runningAsRoot(), "root ignores directory permissions");
		org.junit.jupiter.api.Assumptions.assumeTrue(
				java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
		Path sub = Files.createDirectory(dir.resolve("ro"));
		Path file = sub.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		byte[] before = Files.readAllBytes(file);
		Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("r-x------"));
		try {
			assertThrows(IllegalStateException.class, () -> storage.saveString("extra", "value"));
			assertArrayEquals(before, Files.readAllBytes(file));
			assertEquals("private-key", open(file, kms).getString("privateKey"));
		} finally {
			Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("rwx------"));
		}
	}

	/**
	 * macOS only: an access list entry that denies delete makes the move onto the
	 * config file fail, but a write into the file still works. The save must throw
	 * and must not write the file in place.
	 */
	@Test
	void failedMoveKeepsTheOldConfig() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeTrue(System.getProperty("os.name").toLowerCase().contains("mac"),
				"needs macOS access lists");
		org.junit.jupiter.api.Assumptions.assumeFalse(runningAsRoot(), "root ignores access lists");
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		byte[] before = Files.readAllBytes(file);
		assertEquals(0, new ProcessBuilder("chmod", "+a", "everyone deny delete", file.toString()).inheritIO()
				.start().waitFor());
		try {
			assertThrows(IllegalStateException.class, () -> storage.saveString("extra", "value"));
			assertArrayEquals(before, Files.readAllBytes(file));
		} finally {
			new ProcessBuilder("chmod", "-N", file.toString()).inheritIO().start().waitFor();
		}
		try (java.util.stream.Stream<Path> files = Files.list(dir)) {
			assertEquals(0, files.filter(f -> f.getFileName().toString().endsWith(".tmp")).count());
		}
	}

	@Test
	void saveReplacesTheFileThroughATemporaryFile() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		Path hardLink = dir.resolve("hard-link.json");
		try {
			Files.createLink(hardLink, file);
		} catch (UnsupportedOperationException | java.io.IOException e) {
			org.junit.jupiter.api.Assumptions.abort("Hard links are not available: " + e.getMessage());
		}
		byte[] before = Files.readAllBytes(hardLink);

		storage.saveString("extra", "value");
		// An in-place write would change the hard link too; a replaced file does not.
		assertArrayEquals(before, Files.readAllBytes(hardLink));
		assertFalse(java.util.Arrays.equals(before, Files.readAllBytes(file)));
		try (java.util.stream.Stream<Path> files = Files.list(dir)) {
			assertEquals(0, files.filter(f -> f.getFileName().toString().endsWith(".tmp")).count());
		}
	}

	@Test
	void readOnlyConfigFileIsNotChanged() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeFalse(runningAsRoot(), "root can write read-only files");
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		byte[] before = Files.readAllBytes(file);
		assertTrue(file.toFile().setWritable(false, false));
		try {
			assertThrows(IllegalStateException.class, () -> storage.saveString("extra", "value"));
			assertArrayEquals(before, Files.readAllBytes(file));
		} finally {
			file.toFile().setWritable(true, true);
		}
	}

	@Test
	void danglingSymlinkIsRefused() throws Exception {
		Path real = dir.resolve("real-config.json");
		Path link = dir.resolve("config.json");
		createSymbolicLinkOrSkip(link, dir.relativize(real));
		FakeKms kms = new FakeKms(false);

		Exception e = assertThrows(java.io.IOException.class, () -> open(link, kms));
		assertTrue(e.getMessage().contains("it is a symbolic link"), e.getMessage());
		assertTrue(Files.isSymbolicLink(link));
		assertFalse(Files.exists(real, java.nio.file.LinkOption.NOFOLLOW_LINKS));
		assertTrue(kms.wrappedKeys.isEmpty(), "a refused file must not be encrypted");
	}

	@Test
	void groupOrWorldWritableConfigIsRefused() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeTrue(
				java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("unix"));
		FakeKms kms = new FakeKms(false);
		for (String mode : new String[] { "rw--w----", "rw-----w-", "rw-rw-rw-" }) {
			Path file = dir.resolve("config-" + mode.replace('-', '_') + ".json");
			Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
			Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(mode));

			Exception e = assertThrows(java.io.IOException.class, () -> open(file, kms), mode);
			assertTrue(e.getMessage().contains("allow group or world write access"), e.getMessage());
			assertArrayEquals(CONFIG.getBytes(StandardCharsets.UTF_8), Files.readAllBytes(file));
			assertEquals(mode, PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
		}
		assertTrue(kms.wrappedKeys.isEmpty(), "a refused file must not be encrypted");
	}

	@Test
	void ownerAndModeRules() {
		assertNull(GcpKeyValueStorage.ownershipProblem("c.json", 501, 0100600, 501L));
		assertNull(GcpKeyValueStorage.ownershipProblem("c.json", 501, 0100644, 501L));
		assertNull(GcpKeyValueStorage.ownershipProblem("c.json", 0, 0100644, 501L), "a root-owned file is accepted");
		assertNull(GcpKeyValueStorage.ownershipProblem("c.json", 502, 0100600, null),
				"with no process uid only the mode is checked");
		assertNull(GcpKeyValueStorage.ownershipProblem("c.json", -2, 0100600, 4294967294L),
				"a uid above 2^31 compares as unsigned");
		assertEquals("Refusing to use c.json: it is owned by uid 502, neither this process (uid 501) nor root.",
				GcpKeyValueStorage.ownershipProblem("c.json", 502, 0100600, 501L));
		assertEquals("Refusing to use c.json: its permissions (620) allow group or world write access.",
				GcpKeyValueStorage.ownershipProblem("c.json", 501, 0100620, 501L));
		assertEquals("Refusing to use c.json: its permissions (602) allow group or world write access.",
				GcpKeyValueStorage.ownershipProblem("c.json", 0, 0100602, 501L));
		assertNotNull(GcpKeyValueStorage.ownershipProblem("c.json", 502, 0100666, null));
	}

	@Test
	void processUidIsTheOwnerOfANewFile() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeTrue(
				java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("unix"));
		Path file = Files.createFile(dir.resolve("owner.txt"));
		Long expected = Integer.toUnsignedLong((Integer) Files.getAttribute(file, "unix:uid"));

		assertEquals(expected, GcpKeyValueStorage.processUid());
		assertEquals(expected, GcpKeyValueStorage.ownerOfNewTempFile(), "the second source must agree");
	}

	@Test
	void emptyConfigIsRefusedAndNotChanged() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, new byte[0]);
		FakeKms kms = new FakeKms(false);

		Exception e = assertThrows(java.io.IOException.class, () -> open(file, kms));
		assertTrue(e.getMessage().contains("is empty and may be corrupted"), e.getMessage());
		assertTrue(e.getMessage().contains(file.toString()), e.getMessage());
		assertEquals(0, Files.size(file));
		assertTrue(kms.wrappedKeys.isEmpty(), "an empty file must not be encrypted");
	}

	@Test
	void nullConfigIsRefusedAndNotChanged() throws Exception {
		String[] contents = { "null", " null\n" };
		for (int i = 0; i < contents.length; i++) {
			Path file = dir.resolve("config-" + i + ".json");
			Files.write(file, contents[i].getBytes(StandardCharsets.UTF_8));
			FakeKms kms = new FakeKms(false);

			Exception e = assertThrows(java.io.IOException.class, () -> open(file, kms));
			assertTrue(e.getMessage().contains("does not contain a JSON object"), e.getMessage());
			assertEquals(contents[i], new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
			assertTrue(kms.wrappedKeys.isEmpty(), "a refused file must not be encrypted");
		}
		Path encrypted = dir.resolve("encrypted.json");
		byte[] blob = legacyRsaBlob("null");
		Files.write(encrypted, blob);

		Exception e = assertThrows(java.io.IOException.class, () -> open(encrypted, new FakeKms(false)));
		assertTrue(e.getMessage().contains("does not contain a JSON object"), e.getMessage());
		assertArrayEquals(blob, Files.readAllBytes(encrypted));
	}

	@Test
	void configPathThatIsADirectoryIsRefused() throws Exception {
		Path directory = Files.createDirectory(dir.resolve("config.json"));
		FakeKms kms = new FakeKms(false);

		Exception e = assertThrows(java.io.IOException.class, () -> open(directory, kms));
		assertTrue(e.getMessage().contains("it is not a regular file"), e.getMessage());
		assertTrue(Files.isDirectory(directory));
		assertTrue(kms.wrappedKeys.isEmpty(), "a refused path must not be encrypted");
	}

	/** A FIFO must be refused before the open, because an open of a FIFO blocks. */
	@Test
	void fifoAtTheConfigPathIsRefused() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeTrue(
				java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("unix"));
		Path fifo = dir.resolve("config.json");
		int exit;
		try {
			exit = new ProcessBuilder("mkfifo", fifo.toString()).inheritIO().start().waitFor();
		} catch (java.io.IOException e) {
			exit = -1;
		}
		org.junit.jupiter.api.Assumptions.assumeTrue(exit == 0, "mkfifo is not available");
		FakeKms kms = new FakeKms(false);

		Exception e = assertTimeoutPreemptively(java.time.Duration.ofSeconds(20),
				() -> assertThrows(java.io.IOException.class, () -> open(fifo, kms)));
		assertTrue(e.getMessage().contains("it is not a regular file"), e.getMessage());
		assertTrue(kms.wrappedKeys.isEmpty(), "a refused path must not be encrypted");
	}

	@Test
	void tempFileIsNewAndOwnerOnly() throws Exception {
		byte[] data = "data".getBytes(StandardCharsets.UTF_8);

		Path first = GcpKeyValueStorage.writeTempFile(dir, data);
		Path second = GcpKeyValueStorage.writeTempFile(dir, data);
		assertNotEquals(first, second);
		assertTrue(first.getFileName().toString().matches("ksm_[0-9]+\\.tmp"), first.toString());
		assertArrayEquals(data, Files.readAllBytes(first));
		if (java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
			assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(first)));
		}
	}

	@Test
	void truncatedConfigIsNotOverwritten() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		Files.write(file, new byte[0]);

		IllegalStateException e = assertThrows(IllegalStateException.class,
				() -> storage.saveString("extra", "value"));
		assertTrue(e.getCause().getMessage().contains("is empty"), e.getCause().getMessage());
		assertThrows(java.io.IOException.class, () -> storage.decryptConfig(true));
		assertEquals(0, Files.size(file));
	}

	@Test
	void unchangedSaveKeepsTheLoadedConfig() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		java.lang.reflect.Field field = GcpKeyValueStorage.class.getDeclaredField("configMap");
		field.setAccessible(true);
		Object loaded = field.get(storage);
		int wraps = kms.wrappedKeys.size();
		byte[] before = Files.readAllBytes(file);

		storage.saveString("hostname", "keepersecurity.com");
		assertSame(loaded, field.get(storage), "a save with no change must keep the loaded config");
		assertEquals(wraps + 1, kms.wrappedKeys.size(), "a save with no change still writes the file");
		assertFalse(java.util.Arrays.equals(before, Files.readAllBytes(file)));
		storage.saveString("hostname", "keepersecurity.eu");
		assertNotSame(loaded, field.get(storage));
		assertEquals("keepersecurity.eu", open(file, kms).getString("hostname"));
	}

	@Test
	void saveRecreatesADeletedConfigFile() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		Files.delete(file);

		storage.saveString("hostname", "keepersecurity.com");
		assertEquals("private-key", open(file, kms).getString("privateKey"));
	}

	/**
	 * Runs only when KSM_TEST_SMALL_FS names a directory on a small file system,
	 * for example a 256 KB tmpfs. A save that does not fit must leave the old config.
	 */
	@Test
	void failedWriteOnAFullDiskKeepsTheOldConfig() throws Exception {
		String small = System.getenv("KSM_TEST_SMALL_FS");
		org.junit.jupiter.api.Assumptions.assumeTrue(small != null && !small.isEmpty(), "KSM_TEST_SMALL_FS is not set");
		Path sub = Files.createTempDirectory(Paths.get(small), "ksm-full-");
		Path file = sub.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		byte[] before = Files.readAllBytes(file);
		Path filler = sub.resolve("filler");
		long free = Files.getFileStore(sub).getUsableSpace();
		Files.write(filler, new byte[(int) Math.max(0, free - 16 * 1024)]);
		char[] big = new char[200 * 1024];
		java.util.Arrays.fill(big, 'x');

		assertThrows(IllegalStateException.class, () -> storage.saveString("extra", new String(big)));
		assertArrayEquals(before, Files.readAllBytes(file));
		Files.delete(filler);
		assertEquals("private-key", open(file, kms).getString("privateKey"));
	}

	/**
	 * Runs only when KSM_TEST_SMALL_FS is set. The test fills the file system until
	 * no new file fits. Then the storage cannot create or write the temporary file.
	 * The old config must stay.
	 */
	@Test
	void completelyFullDiskKeepsTheOldConfig() throws Exception {
		String small = System.getenv("KSM_TEST_SMALL_FS");
		org.junit.jupiter.api.Assumptions.assumeTrue(small != null && !small.isEmpty(), "KSM_TEST_SMALL_FS is not set");
		Path sub = Files.createTempDirectory(Paths.get(small), "ksm-full-");
		Path file = sub.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKms kms = new FakeKms(false);
		GcpKeyValueStorage storage = open(file, kms);
		byte[] before = Files.readAllBytes(file);
		List<Path> fillers = new ArrayList<>();
		java.util.Random random = new java.util.Random();
		try {
			boolean full = false;
			// Random bytes, because a file system that compresses data never fills with zeros.
			for (int i = 0; i < 10000 && !full; i++) {
				Path filler = sub.resolve("filler" + i);
				fillers.add(filler);
				long free = Files.getFileStore(sub).getUsableSpace();
				byte[] data = new byte[(int) Math.max(1, Math.min(free, 1 << 20))];
				random.nextBytes(data);
				try {
					Files.write(filler, data);
				} catch (java.io.IOException e) {
					full = true;
				}
			}
			org.junit.jupiter.api.Assumptions.assumeTrue(full, "the file system did not fill");

			assertThrows(IllegalStateException.class, () -> storage.saveString("extra", "value"));
			assertArrayEquals(before, Files.readAllBytes(file));
		} finally {
			for (Path filler : fillers)
				Files.deleteIfExists(filler);
		}
		assertEquals("private-key", open(file, kms).getString("privateKey"));
	}
}
