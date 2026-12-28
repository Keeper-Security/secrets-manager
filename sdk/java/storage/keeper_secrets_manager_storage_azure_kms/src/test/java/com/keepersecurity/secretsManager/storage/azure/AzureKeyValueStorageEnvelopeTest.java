package com.keepersecurity.secretsManager.storage.azure;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tests the envelope encryption of the config. Azure Key Vault is replaced by a
 * reversible fake wrap.
 */
class AzureKeyValueStorageEnvelopeTest {

	private static final String CONFIG = "{\"clientId\":\"client-id\",\"appKey\":\"app-key\",\"privateKey\":\"private-key\",\"hostname\":\"keepersecurity.com\"}";
	private static final byte WRAP = (byte) 0x5A;

	@TempDir
	Path dir;

	private static byte[] fakeWrap(byte[] data) {
		byte[] out = data.clone();
		for (int i = 0; i < out.length; i++)
			out[i] ^= WRAP;
		return out;
	}

	/** Key Vault stand-in: "wraps" keys with a reversible XOR and records each data key. */
	private static class FakeKeyWrapper implements AzureKeyValueStorage.KeyWrapper {
		final List<byte[]> wrappedKeys = new ArrayList<>();
		boolean failWrap;

		@Override
		public byte[] wrapKey(byte[] key) {
			if (failWrap)
				throw new IllegalStateException("Key Vault unavailable");
			wrappedKeys.add(key.clone());
			return fakeWrap(key);
		}

		@Override
		public byte[] unwrapKey(byte[] wrappedKey) {
			return fakeWrap(wrappedKey);
		}
	}

	private AzureKeyValueStorage open(Path file, FakeKeyWrapper wrapper) throws Exception {
		return new AzureKeyValueStorage(file.toString(), wrapper);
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

	/**
	 * Tries the attacks that worked before the fix: the old all-zero parameters,
	 * and an all-zero AES-256 key with the stored nonce. Both must fail.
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

	private static boolean allZero(byte[] data) {
		for (byte b : data)
			if (b != 0)
				return false;
		return true;
	}

	private static boolean runningAsRoot() {
		return "root".equals(System.getProperty("user.name"));
	}

	private static boolean posix() {
		return java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
	}

	@Test
	void configUsesRandomKeyAndNonce() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKeyWrapper wrapper = new FakeKeyWrapper();

		AzureKeyValueStorage storage = open(file, wrapper);
		byte[] first = Files.readAllBytes(file);
		storage.saveString("hostname", "keepersecurity.eu");
		byte[] second = Files.readAllBytes(file);

		assertEquals(2, wrapper.wrappedKeys.size());
		for (byte[] key : wrapper.wrappedKeys) {
			assertEquals(32, key.length);
			assertFalse(allZero(key));
		}
		assertFalse(Arrays.equals(wrapper.wrappedKeys.get(0), wrapper.wrappedKeys.get(1)));

		List<byte[]> p1 = parts(first);
		List<byte[]> p2 = parts(second);
		assertEquals(4, p1.size());
		assertEquals(12, p1.get(1).length);
		assertEquals(16, p1.get(2).length);
		assertFalse(allZero(p1.get(1)));
		assertFalse(Arrays.equals(p1.get(1), p2.get(1)));
		assertZeroKeyCannotDecrypt(p1.get(1), p1.get(2), p1.get(3));
		assertFalse(new String(first, StandardCharsets.ISO_8859_1).contains("private-key"));
	}

	@Test
	void configRoundTrips() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKeyWrapper wrapper = new FakeKeyWrapper();
		open(file, wrapper).saveString("extra", "value");

		AzureKeyValueStorage reopened = open(file, wrapper);
		assertEquals("private-key", reopened.getString("privateKey"));
		assertEquals("value", reopened.getString("extra"));
		assertTrue(reopened.decryptConfig(false).contains("\"extra\":\"value\""));
	}

	@Test
	void tamperedTagIsRejected() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKeyWrapper wrapper = new FakeKeyWrapper();
		open(file, wrapper);
		byte[] blob = Files.readAllBytes(file);
		List<byte[]> p = parts(blob);
		// header, then 2-byte length + wrapped key, 2 + nonce, 2 + tag: flip the first tag byte
		int tagOffset = 2 + 2 + p.get(0).length + 2 + p.get(1).length + 2;
		blob[tagOffset] ^= 1;
		Files.write(file, blob);

		assertThrows(Exception.class, () -> open(file, wrapper).decryptConfig(false));
	}

	@Test
	void unexpectedTagLengthIsRejected() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKeyWrapper wrapper = new FakeKeyWrapper();
		open(file, wrapper);
		List<byte[]> p = parts(Files.readAllBytes(file));
		java.io.ByteArrayOutputStream blob = new java.io.ByteArrayOutputStream();
		blob.write(0xFF);
		blob.write(0xFF);
		byte[][] fields = { p.get(0), p.get(1), new byte[32], p.get(3) };
		for (byte[] f : fields) {
			blob.write((f.length >> 8) & 0xFF);
			blob.write(f.length & 0xFF);
			blob.write(f, 0, f.length);
		}
		Files.write(file, blob.toByteArray());

		assertThrows(IllegalArgumentException.class, () -> open(file, wrapper).decryptConfig(false));
	}

	@Test
	void configFileIsOwnerOnly() throws Exception {
		Assumptions.assumeTrue(posix());
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));

		AzureKeyValueStorage storage = open(file, new FakeKeyWrapper());
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));

		storage.decryptConfig(true);
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
	}

	@Test
	void failedEncryptOfPlainConfigIsReported() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKeyWrapper wrapper = new FakeKeyWrapper();
		wrapper.failWrap = true;

		assertThrows(IllegalStateException.class, () -> open(file, wrapper));
	}

	@Test
	void failedSaveIsReported() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeKeyWrapper wrapper = new FakeKeyWrapper();
		AzureKeyValueStorage storage = open(file, wrapper);
		byte[] before = Files.readAllBytes(file);
		wrapper.failWrap = true;

		assertThrows(IllegalStateException.class, () -> storage.saveString("hostname", "keepersecurity.eu"));
		assertArrayEquals(before, Files.readAllBytes(file));
	}

	@Test
	void toStringDoesNotIncludeConfig() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		String text = open(file, new FakeKeyWrapper()).toString();

		assertFalse(text.contains("private-key"));
		assertFalse(text.contains("app-key"));
		assertTrue(text.contains("config.json"));
	}

	@Test
	void symlinkedConfigIsWrittenThroughTheLink() throws Exception {
		Path real = dir.resolve("real-config.json");
		Files.write(real, CONFIG.getBytes(StandardCharsets.UTF_8));
		Path link = dir.resolve("config.json");
		Files.createSymbolicLink(link, real);
		FakeKeyWrapper wrapper = new FakeKeyWrapper();

		open(link, wrapper).saveString("extra", "value");
		assertTrue(Files.isSymbolicLink(link));
		assertEquals("value", open(real, wrapper).getString("extra"));
	}

	@Test
	void configInReadOnlyDirectoryIsWrittenInPlace() throws Exception {
		Assumptions.assumeFalse(runningAsRoot(), "root ignores directory permissions");
		Assumptions.assumeTrue(posix());
		Path sub = Files.createDirectory(dir.resolve("ro"));
		Path file = sub.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("r-x------"));
		try {
			FakeKeyWrapper wrapper = new FakeKeyWrapper();
			open(file, wrapper).saveString("extra", "value");
			assertEquals("value", open(file, wrapper).getString("extra"));
			assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
		} finally {
			Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("rwx------"));
		}
	}
}
