package com.keepersecurity.secretsManager.storage.oracle;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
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

import com.oracle.bmc.Region;

/**
 * Tests the envelope encryption used for asymmetric (RSA) OCI keys. OCI KMS is
 * replaced by a reversible fake wrap.
 */
class OracleKeyValueStorageEnvelopeTest {

	private static final String CONFIG = "{\"clientId\":\"client-id\",\"appKey\":\"app-key\",\"privateKey\":\"private-key\",\"hostname\":\"keepersecurity.com\"}";
	private static final byte WRAP = (byte) 0x5A;

	@TempDir
	Path dir;

	private static final OracleSessionConfig SESSION_CONFIG = new OracleSessionConfig("oci-config", "https://crypto.example",
			"https://management.example", "vault", "key", "1", Region.US_ASHBURN_1);

	private static byte[] fakeWrap(byte[] data) {
		byte[] out = data.clone();
		for (int i = 0; i < out.length; i++)
			out[i] ^= WRAP;
		return out;
	}

	/** OCI stand-in: "wraps" keys with a reversible XOR and records each data key. */
	private static class FakeOci extends OracleKeyVaultConnector {
		final List<byte[]> wrappedKeys = new ArrayList<>();
		boolean failWrap;

		FakeOci() {
			super(SESSION_CONFIG, "DEFAULT");
		}

		@Override
		public boolean isSymmetricKey(String keyId) {
			return false;
		}

		@Override
		public byte[] encryptRSA(byte[] key) {
			if (failWrap)
				throw new IllegalStateException("KMS unavailable");
			wrappedKeys.add(key.clone());
			return fakeWrap(key);
		}

		@Override
		public byte[] decryptRSA(byte[] wrapped) {
			return fakeWrap(wrapped);
		}
	}

	private OracleKeyValueStorage open(Path file, FakeOci oci) throws Exception {
		return new OracleKeyValueStorage(file.toString(), SESSION_CONFIG, oci);
	}

	private static List<byte[]> parts(byte[] blob) {
		ByteArrayInputStream in = new ByteArrayInputStream(blob);
		in.skip(2);
		List<byte[]> parts = new ArrayList<>();
		while (in.available() > 0) {
			int length = (in.read() << 8) | in.read();
			byte[] data = new byte[length];
			in.read(data, 0, length);
			parts.add(data);
		}
		return parts;
	}

	/**
	 * Tries the attacks that work against an all-zero data key: the old zero
	 * parameters, and an all-zero AES-256 key with the stored nonce. Both must fail.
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

	private static boolean posix() {
		return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
	}

	@Test
	void envelopeUsesRandomKeyAndNonce() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeOci oci = new FakeOci();

		OracleKeyValueStorage storage = open(file, oci);
		byte[] first = Files.readAllBytes(file);
		storage.saveString("hostname", "keepersecurity.eu");
		byte[] second = Files.readAllBytes(file);

		assertEquals(2, oci.wrappedKeys.size());
		for (byte[] key : oci.wrappedKeys) {
			assertEquals(32, key.length);
			assertFalse(allZero(key));
		}
		assertFalse(Arrays.equals(oci.wrappedKeys.get(0), oci.wrappedKeys.get(1)));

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
	void envelopeRoundTrips() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeOci oci = new FakeOci();
		open(file, oci).saveString("extra", "value");

		OracleKeyValueStorage reopened = open(file, oci);
		assertEquals("private-key", reopened.getString("privateKey"));
		assertEquals("value", reopened.getString("extra"));
	}

	@Test
	void tamperedTagIsRejected() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeOci oci = new FakeOci();
		open(file, oci);
		byte[] blob = Files.readAllBytes(file);
		List<byte[]> p = parts(blob);
		// header, then 2-byte length + wrapped key, 2 + nonce, 2 + tag: flip the first tag byte
		int tagOffset = 2 + 2 + p.get(0).length + 2 + p.get(1).length + 2;
		blob[tagOffset] ^= 1;
		Files.write(file, blob);

		assertThrows(Exception.class, () -> open(file, oci).decryptConfig(false));
	}

	@Test
	void unexpectedTagLengthIsRejected() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeOci oci = new FakeOci();
		open(file, oci);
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

		assertThrows(IllegalArgumentException.class, () -> open(file, oci).decryptConfig(false));
	}

	@Test
	void configFileIsOwnerOnly() throws Exception {
		Assumptions.assumeTrue(posix());
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
		OracleKeyValueStorage storage = open(file, new FakeOci());
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));

		storage.decryptConfig(true);
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
	}

	@Test
	void failedEncryptOfPlainConfigIsReported() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeOci oci = new FakeOci();
		oci.failWrap = true;

		assertThrows(IllegalStateException.class, () -> open(file, oci));
	}

	@Test
	void failedSaveIsReported() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		FakeOci oci = new FakeOci();
		OracleKeyValueStorage storage = open(file, oci);
		byte[] before = Files.readAllBytes(file);
		oci.failWrap = true;

		assertThrows(IllegalStateException.class, () -> storage.saveString("hostname", "keepersecurity.eu"));
		assertArrayEquals(before, Files.readAllBytes(file));
	}

	@Test
	void toStringDoesNotIncludeConfig() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		String text = open(file, new FakeOci()).toString();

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
		FakeOci oci = new FakeOci();

		open(link, oci).saveString("extra", "value");
		assertTrue(Files.isSymbolicLink(link));
		assertEquals("value", open(real, oci).getString("extra"));
	}

	@Test
	void configInReadOnlyDirectoryIsWrittenInPlace() throws Exception {
		Assumptions.assumeFalse("root".equals(System.getProperty("user.name")), "root ignores directory permissions");
		Assumptions.assumeTrue(posix());
		Path sub = Files.createDirectory(dir.resolve("ro"));
		Path file = sub.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("r-x------"));
		try {
			FakeOci oci = new FakeOci();
			open(file, oci).saveString("extra", "value");
			assertEquals("value", open(file, oci).getString("extra"));
			assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
		} finally {
			Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("rwx------"));
		}
	}
}
