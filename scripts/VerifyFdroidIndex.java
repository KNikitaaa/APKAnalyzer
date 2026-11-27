import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.jar.JarFile;

/** Reads every signed entry before trusting its certificate. Never accepts an unsigned payload. */
class VerifyFdroidIndex {
    public static void main(String[] args) throws Exception {
        String pin = "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab";
        try (var jar = new JarFile(args[0], true)) {
            var entry = jar.getJarEntry(args.length > 2 ? args[2] : "entry.json");
            if (entry == null || entry.getSize() < 0 || entry.getSize() > 16 * 1024 * 1024) throw new SecurityException("Invalid index size");
            if (jar.stream().filter(e -> e.getName().equals(entry.getName())).count() != 1)
                throw new SecurityException("Duplicate signed payload");
            byte[] bytes;
            try (var input = jar.getInputStream(entry)) { bytes = input.readAllBytes(); }
            var signers = entry.getCodeSigners();
            if (signers == null || signers.length != 1) throw new SecurityException("Index must have one authenticated signer");
            var cert = signers[0].getSignerCertPath().getCertificates().get(0);
            var fingerprint = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
            if (!pin.equals(fingerprint)) throw new SecurityException("F-Droid signer pin mismatch: " + fingerprint);
            Files.write(Path.of(args[1]), bytes);
            System.out.println("Verified F-Droid index: " + fingerprint);
        }
    }
}
