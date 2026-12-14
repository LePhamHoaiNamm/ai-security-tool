/**
 * Kịch bản 15 (Java - Safe / False-Positive Trap):
 * Dùng PreparedStatement, InetAddress.isReachable, MessageDigest SHA-256, AES/GCM
 * và bẫy trong comment.
 * Kỳ vọng: 0 lỗ hổng (An toàn tuyệt đối).
 */
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import javax.crypto.Cipher;

class SafeOrderService {

    // Bẫy comment (KHÔNG được cảnh báo):
    // Runtime.getRuntime().exec("cmd /c " + userArg);
    // stmt.executeQuery("SELECT * FROM orders WHERE code = '" + orderCode + "'");

    public boolean checkHostReachable(String host) throws Exception {
        if (!host.matches("^[a-zA-Z0-9.-]{1,64}$")) {
            throw new IllegalArgumentException("Invalid host");
        }
        return InetAddress.getByName(host).isReachable(2000);
    }

    public ResultSet findOrderSafe(Connection conn, String orderCode) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT id, code, total FROM orders WHERE code = ?");
        ps.setString(1, orderCode);
        return ps.executeQuery();
    }

    public byte[] digestSha256(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(value.getBytes(StandardCharsets.UTF_8));
    }

    public Cipher createStrongCipher() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
