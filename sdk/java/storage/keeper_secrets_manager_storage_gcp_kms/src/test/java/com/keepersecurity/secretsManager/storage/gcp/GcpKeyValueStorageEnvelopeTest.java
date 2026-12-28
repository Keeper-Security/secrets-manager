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
	void symlinkedConfigIsWrittenThroughTheLink() throws Exception {
		Path real = dir.resolve("real-config.json");
		Files.write(real, CONFIG.getBytes(StandardCharsets.UTF_8));
		Path link = dir.resolve("config.json");
		createSymbolicLinkOrSkip(link, real);
		FakeKms kms = new FakeKms(false);

		open(link, kms).saveString("extra", "value");
		assertTrue(Files.isSymbolicLink(link));
		assertEquals("value", open(real, kms).getString("extra"));
	}

	@Test
	void configInReadOnlyDirectoryIsWrittenInPlace() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeFalse(runningAsRoot(), "root ignores directory permissions");
		org.junit.jupiter.api.Assumptions.assumeTrue(
				java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
		Path sub = Files.createDirectory(dir.resolve("ro"));
		Path file = sub.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("r-x------"));
		try {
			FakeKms kms = new FakeKms(false);
			open(file, kms).saveString("extra", "value");
			assertEquals("value", open(file, kms).getString("extra"));
			assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
		} finally {
			Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("rwx------"));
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
	void danglingSymlinkCreatesItsTarget() throws Exception {
		Path real = dir.resolve("real-config.json");
		Path link = dir.resolve("config.json");
		createSymbolicLinkOrSkip(link, dir.relativize(real));
		FakeKms kms = new FakeKms(false);

		open(link, kms).saveString("extra", "value");
		assertTrue(Files.isSymbolicLink(link));
		assertTrue(Files.isRegularFile(real));
		assertEquals("value", open(real, kms).getString("extra"));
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
}
