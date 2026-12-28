package com.keepersecurity.secretsManager.storage.aws;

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

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;

/**
 * Tests the envelope encryption used for asymmetric KMS keys. KMS is replaced
 * by a reversible fake wrap.
 */
class AwsKeyValueStorageEnvelopeTest {

	private static final String CONFIG = "{\"clientId\":\"client-id\",\"appKey\":\"app-key\",\"privateKey\":\"private-key\",\"hostname\":\"keepersecurity.com\"}";
	private static final byte WRAP = (byte) 0x5A;
	private static final String KEY_ID = "test-key";

	@TempDir
	Path dir;

	private static byte[] fakeWrap(byte[] data) {
		byte[] out = data.clone();
		for (int i = 0; i < out.length; i++)
			out[i] ^= WRAP;
		return out;
	}

	/** KMS stand-in for an asymmetric key: records each data key it wraps. */
	private static class FakeKms extends AWSKMSClient {
		final List<byte[]> wrappedKeys = new ArrayList<>();
		boolean failWrap;

		FakeKms() {
			super("default", Region.US_EAST_1);
		}

		@Override
		public boolean isSymmetricKey(String keyId) {
			return false;
		}

		@Override
		public byte[] encrypt(SdkBytes message, String keyId) {
			if (failWrap)
				throw new IllegalStateException("KMS unavailable");
			byte[] key = message.asByteArray();
			wrappedKeys.add(key.clone());
			return fakeWrap(key);
		}

		@Override
		public SdkBytes decrypt(byte[] ciphertext, String keyId) {
			return SdkBytes.fromByteArray(fakeWrap(ciphertext));
		}
	}

	private AwsKeyValueStorage open(Path file, FakeKms kms) throws Exception {
		return new AwsKeyValueStorage(KEY_ID, file.toString(), kms);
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

	private static boolean allZero(byte[] data) {
		for (byte b : data)
			if (b != 0)
				return false;
		return true;
	}

	/** An all-zero key with the stored nonce, and the old zero parameters, must both fail. */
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

	private Path plainConfig() throws Exception {
		Path file = dir.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		return file;
	}

	@Test
	void configUsesRandomKeyAndNonce() throws Exception {
		Path file = plainConfig();
		FakeKms kms = new FakeKms();

		AwsKeyValueStorage storage = open(file, kms);
		byte[] first = Files.readAllBytes(file);
		storage.saveString("hostname", "keepersecurity.eu");
		byte[] second = Files.readAllBytes(file);

		assertEquals(2, kms.wrappedKeys.size());
		for (byte[] key : kms.wrappedKeys) {
			assertEquals(32, key.length);
			assertFalse(allZero(key));
		}
		assertFalse(Arrays.equals(kms.wrappedKeys.get(0), kms.wrappedKeys.get(1)));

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
		Path file = plainConfig();
		FakeKms kms = new FakeKms();
		open(file, kms).saveString("extra", "value");

		AwsKeyValueStorage reopened = open(file, kms);
		assertEquals("private-key", reopened.getString("privateKey"));
		assertEquals("value", reopened.getString("extra"));
	}

	@Test
	void tamperedTagIsRejected() throws Exception {
		Path file = plainConfig();
		FakeKms kms = new FakeKms();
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
	void unexpectedTagLengthIsRejected() throws Exception {
		Path file = plainConfig();
		FakeKms kms = new FakeKms();
		open(file, kms);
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

		assertThrows(IllegalArgumentException.class, () -> open(file, kms).decryptConfig(false));
	}

	@Test
	void configFileIsOwnerOnly() throws Exception {
		Assumptions.assumeTrue(java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
		Path file = plainConfig();
		Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
		FakeKms kms = new FakeKms();

		AwsKeyValueStorage storage = open(file, kms);
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));

		storage.decryptConfig(true);
		assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
	}

	@Test
	void failedEncryptOfPlainConfigIsReported() throws Exception {
		Path file = plainConfig();
		FakeKms kms = new FakeKms();
		kms.failWrap = true;

		assertThrows(IllegalStateException.class, () -> open(file, kms));
	}

	@Test
	void failedSaveIsReported() throws Exception {
		Path file = plainConfig();
		FakeKms kms = new FakeKms();
		AwsKeyValueStorage storage = open(file, kms);
		byte[] before = Files.readAllBytes(file);
		kms.failWrap = true;

		assertThrows(IllegalStateException.class, () -> storage.saveString("hostname", "keepersecurity.eu"));
		assertArrayEquals(before, Files.readAllBytes(file));
	}

	@Test
	void toStringDoesNotIncludeConfig() throws Exception {
		Path file = plainConfig();
		String text = open(file, new FakeKms()).toString();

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
		FakeKms kms = new FakeKms();

		open(link, kms).saveString("extra", "value");
		assertTrue(Files.isSymbolicLink(link));
		assertEquals("value", open(real, kms).getString("extra"));
	}

	@Test
	void configInReadOnlyDirectoryIsWrittenInPlace() throws Exception {
		Assumptions.assumeFalse("root".equals(System.getProperty("user.name")), "root ignores directory permissions");
		Assumptions.assumeTrue(java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
		Path sub = Files.createDirectory(dir.resolve("ro"));
		Path file = sub.resolve("config.json");
		Files.write(file, CONFIG.getBytes(StandardCharsets.UTF_8));
		Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("r-x------"));
		try {
			FakeKms kms = new FakeKms();
			open(file, kms).saveString("extra", "value");
			assertEquals("value", open(file, kms).getString("extra"));
			assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
		} finally {
			Files.setPosixFilePermissions(sub, PosixFilePermissions.fromString("rwx------"));
		}
	}
}
